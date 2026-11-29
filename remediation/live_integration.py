"""Local E reservation journal and verified D ReportStore handoff."""

from copy import deepcopy
from hashlib import sha256
import json
import os
from pathlib import Path
from tempfile import NamedTemporaryFile
from uuid import UUID, uuid5

from .contract import timestamp, validate_report
from .engine import digest
from .live_ssh01 import ApprovalBinding, RecheckObservation


class FileReservationStore:
    """One private, shared root per E deployment, on a local filesystem.

    Each approval is consumed durably across processes and restarts, even if
    the caller proposes a fresh execution ID. No record is released for retry.
    """

    def __init__(self, root):
        self.root = Path(root).absolute()
        if self.root.resolve() != self.root:
            raise ValueError("reservation root cannot use symlinks")
        self.root.mkdir(mode=0o700, exist_ok=True)
        if not self.root.is_dir() or (os.name == "posix" and self.root.stat().st_mode & 0o077):
            raise PermissionError("reservation root must be private")

    def _publish(self, name, value, *, replace=False):
        path = self.root / name
        temp = None
        try:
            with NamedTemporaryFile(mode="w", encoding="utf-8", dir=self.root,
                                    delete=False) as stream:
                temp = Path(stream.name)
                json.dump(value, stream, allow_nan=False)
                stream.flush()
                os.fsync(stream.fileno())
            if replace:
                os.replace(temp, path)
            else:
                os.link(temp, path)
            if os.name == "posix":
                directory = os.open(self.root, os.O_RDONLY | os.O_DIRECTORY)
                try:
                    os.fsync(directory)
                finally:
                    os.close(directory)
        finally:
            if temp is not None:
                temp.unlink(missing_ok=True)

    def reserve(self, record):
        execution = record["execution_id"]
        approval = record["approval_id"]
        plan = record["plan_id"]
        if (str(UUID(execution)) != execution or any(
                not isinstance(value, str) or not value.strip() for value in (approval, plan))):
            raise ValueError("canonical execution ID, approval ID, and plan ID required")
        name = "approval-" + sha256(approval.encode("utf-8")).hexdigest() + ".json"
        plan_name = "plan-" + sha256(plan.encode("utf-8")).hexdigest() + ".json"
        entry = dict(record, state="execution_uncertain")
        self._publish(name, entry)
        # An incomplete reservation never releases an approval or plan for retry.
        self._publish(plan_name, entry)
        self._publish(execution + ".json", entry)
        return execution

    def read(self, execution):
        if str(UUID(execution)) != execution:
            raise ValueError("canonical execution ID required")
        path = self.root / (execution + ".json")
        if path.is_symlink():
            raise ValueError("reservation symlink")
        record = json.loads(path.read_text(encoding="utf-8"))
        if record["execution_id"] != execution:
            raise ValueError("reservation identity mismatch")
        return record

    def claim_phase(self, execution, phase, scan_id):
        record = self.read(execution)
        if record["state"] != "execution_uncertain" or phase not in {
            "after", "post_restore", "post_rollback"
        } or scan_id != str(uuid5(UUID(execution), phase)):
            raise ValueError("phase reservation binding mismatch")
        self._publish(execution + "." + phase + ".json",
                      {"execution_id": execution, "phase": phase, "scan_id": scan_id})
        return record

    def finish(self, reservation, record):
        existing = self.read(reservation)
        if existing["state"] != "execution_uncertain" or any(
            existing[key] != record[key] for key in
            ("execution_id", "approval_id", "plan_id", "target_id", "check_id", "before_scan_id")
        ):
            raise ValueError("reservation result binding mismatch")
        # Only publish terminal state once. If publication of the index fails,
        # the original record remains conservative and cannot reopen the action.
        final = dict(existing, state="terminal", result=dashboard_record(record))
        self._publish(reservation + ".terminal.json", final)
        self._publish(reservation + ".json", final, replace=True)


def dashboard_record(result):
    """Read-only projection. D diagnosis rows remain in ReportStore."""
    keys = ("execution_id", "target_id", "check_id", "before_scan_id",
            "after_scan_id", "post_rollback_scan_id", "outcome", "action_status",
            "restore_status", "rollback", "final_security_status", "final_security_verified",
            "failed_stage", "failure_reason", "recovery_required")
    attempt_keys = ("phase", "scan_id", "save_status", "load_status", "report_verified",
                    "failure_stage", "failure_reason", "diagnosis_status")
    view = {key: result.get(key) for key in keys}
    view["recheck_attempts"] = [
        {key: attempt.get(key) for key in attempt_keys}
        for attempt in result.get("recheck_attempts", ())
    ]
    return view


class CollectorReport:
    """Adapt one authenticated B or C CLI result to an unsaved D v1.2 report."""

    def __init__(self, collect):
        self.collect = collect

    def __call__(self, target_id, os_name, check_id, phase, scan_id):
        from core.main import DiagnosisAggregator
        from core.remote_result import parse_result_json

        if check_id not in {"SSH-01", "FILE-01"}:
            raise ValueError("unsupported live diagnostic check")
        receipt = self.collect(target_id, os_name, check_id, phase)
        if (receipt["target_id"], receipt["os"], receipt["check_id"]) != (
                target_id, os_name, check_id):
            raise ValueError("collector identity mismatch")
        item = parse_result_json(receipt["stdout"], exit_code=receipt["exit_code"],
                                 execution_succeeded=receipt["execution_succeeded"],
                                 schema_version="1.2")
        if item["check_id"] != check_id:
            raise ValueError("collector check mismatch")
        account, system = ([item], []) if check_id == "SSH-01" else ([], [item])
        return DiagnosisAggregator.from_results(
            account, system, target_id=target_id, os=os_name, scan_id=scan_id,
            scanned_at=receipt["scanned_at"], schema_version="1.2").get_report()


class ReportStoreRecheck:
    """Accept a trusted read-only diagnostic callback and own all D writes."""

    def __init__(self, store, diagnose, *, reservations=None):
        self.store = store
        self.diagnose = diagnose
        self.reservations = reservations

    def verify_before(self, before):
        loaded = self.store.load(before["target_id"], before["scan_id"])
        validate_report(loaded)
        if before["schema_version"] != "1.2" or digest(loaded) != digest(before):
            raise ValueError("before report does not match D ReportStore")

    def recheck(self, before, phase, execution_id, binding, attempt):
        if phase not in {"after", "post_restore", "post_rollback"}:
            raise ValueError("unknown recheck phase")
        # The producer must use this ID in the unsaved report. Derivation makes
        # a repeat of the same phase collide in D instead of silently appending.
        scan_id = str(uuid5(UUID(execution_id), phase))
        stage = "phase_reservation"
        try:
            if self.reservations is not None:
                record = self.reservations.read(execution_id)
                if (record["target_id"], record["check_id"], record["plan_id"],
                    record["before_scan_id"]) != (
                    before["target_id"], binding.check_id, binding.plan_id, before["scan_id"]
                ):
                    raise ValueError("phase approval context mismatch")
                if type(binding) is ApprovalBinding and (
                    record.get("os"), record.get("approval_id"), record.get("snapshot_digest"),
                    before["target_id"], before["os"], before["scan_id"],
                ) != (
                    binding.os, binding.approval_id, binding.snapshot_digest,
                    binding.target_id, binding.os, binding.before_scan_id,
                ):
                    raise ValueError("SSH-01 phase execution binding mismatch")
                self.reservations.claim_phase(execution_id, phase, scan_id)
                attempt["reserved_scan_id"] = scan_id
            stage = "diagnose"
            candidate = deepcopy(self.diagnose(before["target_id"], before["os"],
                                               binding.check_id, phase, scan_id))
            stage = "validate"
            validate_report(candidate)
            if any(candidate[key] != before[key] for key in ("target_id", "os", "schema_version")):
                raise ValueError("diagnosis identity mismatch")
            if (candidate["scan_id"] != scan_id or scan_id == before["scan_id"]
                    or timestamp(candidate["scanned_at"]) < max(
                        timestamp(before["scanned_at"]),
                        timestamp(attempt.get("not_before", before["scanned_at"])))):
                raise ValueError("invalid phase scan identity or time")
            item = next(row for row in candidate["results"] if row["check_id"] == binding.check_id)
            attempt.update(scan_id=scan_id, scanned_at=candidate["scanned_at"],
                           diagnosis_status=item["status"])
            stage = "save"
            attempt["save_status"] = "attempted"
            self.store.save(candidate)
            attempt["save_status"] = "success"
            stage = "load"
            attempt["load_status"] = "attempted"
            loaded = self.store.load(before["target_id"], scan_id)
            attempt["load_status"] = "success"
            stage = "validate_loaded"
            validate_report(loaded)
            if digest(loaded) != digest(candidate):
                raise ValueError("D report readback differs")
            return RecheckObservation(loaded, "success", "success", True)
        except Exception as exc:
            if stage == "save":
                attempt["save_status"] = "unconfirmed"
            if stage == "load":
                attempt["load_status"] = "failed"
            attempt.update(failure_stage=stage, failure_reason=type(exc).__name__)
            raise


def run_ssh01_pilot(*, store, target_adapter, collect, reservations, history,
                    approval, binding, verify_approval, verify_binding, verify_preflight,
                    post_rollback_recheck=False):
    """Use an existing D before report and the reviewed A/B SSH-01 read path."""
    from .engine import Remediator, build_plan
    from .live_ssh01 import LiveSSH01Backend
    from .ssh01_transport import SSH01TargetAdapter

    if type(target_adapter) is not SSH01TargetAdapter:
        raise TypeError("bound SSH-01 target adapter required")
    if not callable(collect):
        raise TypeError("SSH-01 read-only collector callback required")
    if any(not callable(getattr(store, method, None)) for method in ("load", "save")):
        raise TypeError("SSH-01 ReportStore load/save interface incomplete")
    if any(not callable(getattr(reservations, method, None)) for method in ("read", "claim_phase")):
        raise TypeError("SSH-01 phase reservation interface incomplete")
    if (approval.target_id, approval.scan_id, approval.plan_id) != (
            target_adapter.transport.target_id, binding.before_scan_id, binding.plan_id):
        raise PermissionError("approved SSH-01 target or D scan mismatch")
    before = store.load(approval.target_id, approval.scan_id)
    if before["schema_version"] != "1.2":
        raise ValueError("SSH-01 pilot requires a D v1.2 report")
    plan = build_plan(before, "SSH-01")
    recheck = ReportStoreRecheck(store, CollectorReport(collect), reservations=reservations)
    backend = LiveSSH01Backend(
        snapshot_provider=target_adapter, operation_executor=target_adapter,
        reservation_store=reservations, recheck_adapter=recheck,
        approval_binding_verifier=verify_binding, preflight_verifier=verify_preflight,
        execution_history_store=history)
    engine = Remediator(allowed_targets={target_adapter.transport.target_id},
                        allowed_checks={"SSH-01"}, verify_approval=verify_approval)
    return engine.run_live(before, plan, backend=backend, approval=approval,
                           binding=binding, post_rollback_recheck=post_rollback_recheck)
