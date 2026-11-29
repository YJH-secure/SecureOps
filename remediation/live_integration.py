"""Local E reservation journal and verified D ReportStore handoff."""

from copy import deepcopy
from datetime import datetime, timezone
from hashlib import sha256
import json
import math
import os
from pathlib import Path
from tempfile import NamedTemporaryFile
import time
from types import MappingProxyType
from uuid import UUID, uuid5

from .contract import timestamp, validate_report
from .engine import digest
from .live_ssh01 import ApprovalBinding, RecheckObservation


def _freeze(value):
    """Recursively expose persisted reservation data without mutable containers."""
    if isinstance(value, dict):
        return MappingProxyType({key: _freeze(item) for key, item in value.items()})
    if isinstance(value, list):
        return tuple(_freeze(item) for item in value)
    return value


class _PrivateJSONDirectory:
    def __init__(self, root, *, require_posix_privacy=False):
        if require_posix_privacy and os.name != "posix":
            raise PermissionError("use an approved private evidence sink on non-POSIX systems")
        self.root = Path(root).absolute()
        if self.root.resolve() != self.root:
            raise ValueError("reservation root cannot use symlinks")
        self.root.mkdir(mode=0o700, exist_ok=True)
        if not self.root.is_dir() or (os.name == "posix" and self.root.stat().st_mode & 0o077):
            raise PermissionError("reservation root must be private")
        if require_posix_privacy and self.root.stat().st_uid != os.geteuid():
            raise PermissionError("evidence root must be owned by the execution account")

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


class PrivateRecheckEvidence(_PrivateJSONDirectory):
    """Write once under a private POSIX directory outside shared report and log roots."""

    def __init__(self, root):
        super().__init__(root, require_posix_privacy=True)

    def __call__(self, record):
        execution, phase = record["execution_id"], record["phase"]
        if (str(UUID(execution)) != execution or phase not in {"after", "post_rollback"}
                or record["scan_id"] != str(uuid5(UUID(execution), phase))):
            raise ValueError("invalid SSH-01 evidence identity")
        self._publish(execution + "." + phase + ".save-failure.json", record)


class ManualRecheckTimeout(TimeoutError):
    """No D-validated manual diagnostic was ready before the configured deadline."""


class ManualRecheckGate:
    """Dispatch a bound manual-recheck request, then call D once after its readiness signal.

    The request publisher and readiness probe must be non-blocking. The D readiness
    signal means the real operator/B evidence has been checked and staged by D; it
    is not itself a scan receipt or a diagnosis result. The D callback then reads
    that staged evidence and must not perform another unbounded manual wait.
    """

    REQUIRED_EVIDENCE = (
        "raw_stdout", "raw_stderr", "exit_code", "started_at", "finished_at",
        "target_id", "os", "execution_id", "phase", "reserved_scan_id",
        "official_ssh01_source_sha256", "ssh01_policy_sha256", "stdout_sha256",
        "a_execution_provenance", "b_source_and_result_provenance",
        "original_diagnostic_id",
    )

    def __init__(self, publish_request, submission_ready, *, timeout_seconds,
                 poll_interval_seconds=0.25, monotonic=time.monotonic, sleep=time.sleep):
        if not callable(publish_request) or not callable(submission_ready):
            raise TypeError("manual recheck publisher and readiness probe are required")
        if (isinstance(timeout_seconds, bool) or not isinstance(timeout_seconds, (int, float))
                or not math.isfinite(timeout_seconds) or timeout_seconds <= 0):
            raise ValueError("manual recheck timeout must be a finite positive number")
        if (isinstance(poll_interval_seconds, bool)
                or not isinstance(poll_interval_seconds, (int, float))
                or not math.isfinite(poll_interval_seconds) or poll_interval_seconds <= 0):
            raise ValueError("manual recheck poll interval must be a finite positive number")
        if not callable(monotonic) or not callable(sleep):
            raise TypeError("manual recheck clock functions must be callable")
        self.publish_request = publish_request
        self.submission_ready = submission_ready
        self.timeout_seconds = float(timeout_seconds)
        self.poll_interval_seconds = float(poll_interval_seconds)
        self.monotonic = monotonic
        self.sleep = sleep

    def request_and_diagnose(self, *, execution_id, before, phase, binding, scan_id,
                             readiness, diagnose):
        if not callable(diagnose):
            raise TypeError("D diagnose callback is required")
        if phase == "after":
            if (not isinstance(readiness, dict)
                    or readiness.get("signal") != "after_ready"
                    or readiness.get("action_status") != "success"
                    or readiness.get("configuration_verified") is not True):
                raise PermissionError("after diagnosis requires verified action and configuration")
        elif phase == "post_rollback":
            if (not isinstance(readiness, dict)
                    or readiness.get("signal") != "post_rollback_ready"
                    or readiness.get("restore_status") != "verified"
                    or readiness.get("rollback") != "verified"
                    or readiness.get("fresh_observation_required") is not True):
                raise PermissionError("post_rollback diagnosis requires verified restore and fresh observation")
        elif phase == "post_restore":
            if (not isinstance(readiness, dict)
                    or readiness.get("signal") != "post_restore_ready"
                    or readiness.get("restore_status") != "verified"
                    or readiness.get("fresh_observation_required") is not True):
                raise PermissionError("post_restore diagnosis requires verified restore and fresh observation")
        else:
            raise ValueError("unsupported manual recheck phase")
        correlation = {"execution_id": execution_id, "phase": phase, "scan_id": scan_id}
        request_id = sha256(json.dumps(correlation, sort_keys=True, separators=(",", ":"))
                            .encode("utf-8")).hexdigest()
        request = {
            "request_id": request_id,
            **correlation,
            "reserved_scan_id": scan_id,
            "target_id": before["target_id"],
            "os": before["os"],
            "check_id": binding.check_id,
            "plan_id": binding.plan_id,
            "approval_id": binding.approval_id,
            "before_scan_id": before["scan_id"],
            "requested_at": datetime.now(timezone.utc).isoformat(),
            "timeout_seconds": self.timeout_seconds,
            "readiness": deepcopy(readiness),
            "fresh_observation_required": phase in {"post_restore", "post_rollback"},
            "required_evidence": list(self.REQUIRED_EVIDENCE),
        }
        deadline = self.monotonic() + self.timeout_seconds
        self.publish_request(deepcopy(request))
        while True:
            if deadline - self.monotonic() <= 0:
                raise ManualRecheckTimeout("manual recheck evidence was not ready before timeout")
            ready = self.submission_ready(deepcopy(request))
            if deadline - self.monotonic() <= 0:
                raise ManualRecheckTimeout("manual recheck evidence was not ready before timeout")
            if type(ready) is not bool:
                raise TypeError("manual submission readiness must be boolean")
            if ready:
                # Preserve the agreed D callback signature and call it exactly once.
                return diagnose(before["target_id"], before["os"], binding.check_id,
                                phase, scan_id)
            remaining = deadline - self.monotonic()
            if remaining <= 0:
                raise ManualRecheckTimeout("manual recheck evidence was not ready before timeout")
            self.sleep(min(self.poll_interval_seconds, remaining))


class FileReservationStore(_PrivateJSONDirectory):
    """One private, shared root per E deployment on a local filesystem.

    Each approval is consumed durably across processes and restarts, even if
    the caller proposes a fresh execution ID. No record is released for retry.
    """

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
        phase_record = dict(record, phase=phase, scan_id=scan_id)
        # The phase record is immutable and written once before D is notified.
        self._publish(execution + "." + phase + ".json", phase_record)
        scan_name = "scan-" + sha256(scan_id.encode("ascii")).hexdigest() + ".json"
        self._publish(scan_name, phase_record)
        return record

    def read_phase_by_scan_id(self, scan_id):
        """Read a phase reservation by E-issued scan_id as recursively immutable data.

        D may use this read-only lookup to bind its manual submission to the
        approved E execution context. It never creates or changes a reservation.
        """
        if str(UUID(scan_id)) != scan_id:
            raise ValueError("canonical reserved scan ID required")
        name = "scan-" + sha256(scan_id.encode("ascii")).hexdigest() + ".json"
        path = self.root / name
        if path.is_symlink():
            raise ValueError("phase reservation symlink")
        record = json.loads(path.read_text(encoding="utf-8"))
        execution, phase = record.get("execution_id"), record.get("phase")
        if (phase not in {"after", "post_restore", "post_rollback"}
                or record.get("scan_id") != scan_id
                or str(UUID(execution)) != execution
                or scan_id != str(uuid5(UUID(execution), phase))):
            raise ValueError("phase reservation identity mismatch")
        return _freeze(record)

    def read_execution_state(self, execution_id, phase, scan_id):
        """Return D's live phase state; invalid or missing evidence raises."""
        record = self.read_phase_by_scan_id(scan_id)
        if (record["execution_id"], record["phase"]) != (execution_id, phase):
            raise ValueError("phase state binding mismatch")
        execution = self.read(execution_id)
        for key in ("target_id", "os", "check_id", "approval_id", "plan_id",
                    "before_scan_id", "snapshot_digest"):
            if key in record and record[key] != execution.get(key):
                raise ValueError("phase and execution binding mismatch")
        # The terminal marker is authoritative even if replacing the index failed.
        terminal = self.root / (execution_id + ".terminal.json")
        if terminal.is_symlink():
            raise ValueError("terminal reservation symlink")
        if terminal.exists() or execution["state"] == "terminal":
            return "terminal"
        closed = self.root / (execution_id + "." + phase + ".closed.json")
        if closed.is_symlink():
            raise ValueError("phase completion symlink")
        try:
            state = json.loads(closed.read_text(encoding="utf-8"))
        except FileNotFoundError:
            if execution["state"] != "execution_uncertain":
                raise ValueError("unknown execution state")
            return "execution_uncertain"
        if state not in (
            {"scan_id": scan_id, "state": "phase_closed"},
            {"scan_id": scan_id, "state": "cancelled"},
        ):
            raise ValueError("invalid phase completion record")
        return state["state"]

    def finish_phase(self, execution_id, phase, scan_id, *, cancelled):
        """Close one phase without releasing its reservation for reuse."""
        if self.read_execution_state(execution_id, phase, scan_id) != "execution_uncertain":
            raise ValueError("phase is not active")
        self._publish(execution_id + "." + phase + ".closed.json",
                      {"scan_id": scan_id, "state": "cancelled" if cancelled else "phase_closed"})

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

    def __init__(self, store, diagnose, *, reservations=None, save_failure_evidence=None,
                 manual_gate=None):
        self.store = store
        self.diagnose = diagnose
        self.reservations = reservations
        self.save_failure_evidence = save_failure_evidence
        self.manual_gate = manual_gate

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
        claimed_manual_phase = False
        completed = False
        cancelled = True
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
                claimed_manual_phase = self.manual_gate is not None
                attempt["reserved_scan_id"] = scan_id
            stage = "diagnose"
            if self.manual_gate is None:
                candidate = deepcopy(self.diagnose(before["target_id"], before["os"],
                                                   binding.check_id, phase, scan_id))
            else:
                candidate = deepcopy(self.manual_gate.request_and_diagnose(
                    execution_id=execution_id, before=before, phase=phase, binding=binding,
                    scan_id=scan_id, readiness=deepcopy(attempt.get("readiness")),
                    diagnose=self.diagnose))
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
            self.store.save(deepcopy(candidate))
            attempt["save_status"] = "success"
            stage = "load"
            attempt["load_status"] = "attempted"
            loaded = self.store.load(before["target_id"], scan_id)
            attempt["load_status"] = "success"
            stage = "validate_loaded"
            validate_report(loaded)
            if digest(loaded) != digest(candidate):
                raise ValueError("D report readback differs")
            completed = True
            cancelled = False
            return RecheckObservation(loaded, "success", "success", True)
        except Exception as exc:
            cancelled = isinstance(exc, ManualRecheckTimeout)
            if stage == "save":
                attempt["save_status"] = "unconfirmed"
            if stage == "load":
                attempt["load_status"] = "failed"
            attempt.update(failure_stage=stage, failure_reason=type(exc).__name__)
            if stage == "save" and self.save_failure_evidence is not None:
                try:
                    self.save_failure_evidence(dict(
                        execution_id=execution_id, phase=phase, scan_id=scan_id,
                        target_id=before["target_id"], os=before["os"], check_id=binding.check_id,
                        plan_id=binding.plan_id, approval_id=binding.approval_id,
                        snapshot_digest=binding.snapshot_digest, before_scan_id=before["scan_id"],
                        scanned_at=candidate["scanned_at"], recorded_at=datetime.now(timezone.utc).isoformat(),
                        failure_stage=stage, failure_reason=type(exc).__name__,
                        save_status="unconfirmed", load_status="not_attempted",
                        report_verified=False, report=candidate))
                    attempt["private_evidence_status"] = "saved"
                except Exception as evidence_exc:
                    attempt.update(private_evidence_status="unconfirmed",
                                   private_evidence_error=type(evidence_exc).__name__)
            raise
        finally:
            if claimed_manual_phase:
                try:
                    self.reservations.finish_phase(execution_id, phase, scan_id, cancelled=cancelled)
                except Exception as exc:
                    attempt["phase_close_error"] = type(exc).__name__
                    if completed:
                        attempt.update(failure_stage="phase_close", failure_reason=type(exc).__name__)
                        raise


def run_ssh01_pilot(*, store, target_adapter, collect=None, reservations, history,
                    approval, binding, verify_approval, verify_binding, verify_preflight,
                    post_rollback_recheck=False, diagnose=None, save_failure_evidence=None,
                    manual_gate=None):
    """Use a stored D before report and one trusted diagnostic producer.

    The direct D callback receives (target_id, os, check_id, phase, scan_id)
    and returns the unsaved v1.2 report. The private evidence sink receives a
    record only when report publication raises and its outcome is unconfirmed.
    """
    from .engine import Remediator, build_plan
    from .live_ssh01 import LiveSSH01Backend
    from .ssh01_approval import VerifiedServerApprovalRecord
    from .ssh01_transport import SSH01TargetAdapter
    from .ssh01_transport import RestrictedSSH01Transport

    if type(target_adapter) is not SSH01TargetAdapter:
        raise TypeError("bound SSH-01 target adapter required")
    if diagnose is None and not callable(collect):
        raise TypeError("SSH-01 read-only collector callback required")
    if diagnose is not None and (collect is not None or not callable(diagnose)):
        raise TypeError("provide exactly one SSH-01 diagnostic producer")
    if manual_gate is not None and not callable(getattr(manual_gate, "request_and_diagnose", None)):
        raise TypeError("manual recheck gate interface incomplete")
    if ((diagnose is not None or save_failure_evidence is not None)
            and not callable(save_failure_evidence)):
        raise TypeError("SSH-01 private save failure evidence sink required")
    if any(not callable(getattr(store, method, None)) for method in ("load", "save")):
        raise TypeError("SSH-01 ReportStore load/save interface incomplete")
    if any(not callable(getattr(reservations, method, None)) for method in ("read", "claim_phase")):
        raise TypeError("SSH-01 phase reservation interface incomplete")
    if manual_gate is not None and any(not callable(getattr(reservations, method, None))
                                      for method in ("finish_phase", "read_execution_state")):
        raise TypeError("SSH-01 manual phase state interface incomplete")
    if (approval.target_id, approval.scan_id, approval.plan_id) != (
            target_adapter.transport.target_id, binding.before_scan_id, binding.plan_id):
        raise PermissionError("approved SSH-01 target or D scan mismatch")
    before = store.load(approval.target_id, approval.scan_id)
    if before["schema_version"] != "1.2":
        raise ValueError("SSH-01 pilot requires a D v1.2 report")
    plan = build_plan(before, "SSH-01")
    if type(target_adapter.transport) is RestrictedSSH01Transport:
        record = target_adapter.verified_approval_record
        if (type(record) is not VerifiedServerApprovalRecord
                or not record.matches(approval, binding, plan)):
            raise PermissionError("trusted server approval artifact is not bound to this execution")
    producer = CollectorReport(collect) if diagnose is None else diagnose
    recheck = ReportStoreRecheck(store, producer, reservations=reservations,
                                save_failure_evidence=save_failure_evidence,
                                manual_gate=manual_gate)
    backend = LiveSSH01Backend(
        snapshot_provider=target_adapter, operation_executor=target_adapter,
        reservation_store=reservations, recheck_adapter=recheck,
        approval_binding_verifier=verify_binding, preflight_verifier=verify_preflight,
        execution_history_store=history)
    engine = Remediator(allowed_targets={target_adapter.transport.target_id},
                        allowed_checks={"SSH-01"}, verify_approval=verify_approval)
    return engine.run_live(before, plan, backend=backend, approval=approval,
                           binding=binding, post_rollback_recheck=post_rollback_recheck)
