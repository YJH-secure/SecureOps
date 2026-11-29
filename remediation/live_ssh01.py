"""Opt-in SSH-01 live execution seam.

This module deliberately contains no SSH client, subprocess call, credential,
host address, or default transport. A deployment must inject narrowly scoped
providers supplied and reviewed by the infrastructure owner. The only supported
operation is installation of the already approved SSH-01 drop-in.
"""

from __future__ import annotations

from copy import deepcopy
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from enum import Enum
import hashlib
import json
import re
from typing import Protocol
from uuid import uuid4

from .contract import timestamp, validate_report
from .policies import REMEDIATION_POLICIES

APPROVED_SOURCE = "/etc/secureops/approved/01-secureops.conf"
DESTINATION = "/etc/ssh/sshd_config.d/01-secureops.conf"
EXPECTED_CONTENT = "PermitRootLogin no\n"


class SSHOperation(str, Enum):
    """Closed set of operations; an adapter must map these to exact argv."""

    INSPECT = "inspect"
    INSTALL_APPROVED_DROPIN = "install_approved_dropin"
    SSHD_CONFIG_TEST = "sshd_config_test"
    RELOAD_SSH = "reload_ssh"
    VERIFY_EFFECTIVE_SETTING = "verify_effective_setting"
    VERIFY_CONTROL_ACCESS = "verify_control_access"
    REMOVE_INSTALLED_DROPIN = "remove_installed_dropin"
    VERIFY_SSH_SERVICE = "verify_ssh_service"


@dataclass(frozen=True)
class TargetSnapshot:
    target_id: str
    os: str
    path: str
    exists: bool
    inode: int | None
    device: int | None
    uid: int | None
    gid: int | None
    mode: int | None
    content_sha256: str | None

    def __post_init__(self):
        if not self.target_id or not self.os or self.path != DESTINATION:
            raise ValueError("invalid SSH-01 snapshot identity")
        if type(self.exists) is not bool:
            raise TypeError("snapshot exists must be boolean")
        fields = (self.inode, self.device, self.uid, self.gid, self.mode)
        if self.exists:
            if any(type(value) is not int or value < 0 for value in fields):
                raise ValueError("existing drop-in requires complete numeric identity")
            if not isinstance(self.content_sha256, str) or not re.fullmatch(r"[0-9a-f]{64}", self.content_sha256):
                raise ValueError("existing drop-in requires content SHA-256")
        elif any(value is not None for value in fields) or self.content_sha256 is not None:
            raise ValueError("absent drop-in cannot carry file identity")

    @property
    def digest(self) -> str:
        payload = json.dumps(asdict(self), sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(payload.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class ApprovalBinding:
    """Approval facts bound to the original report and captured target state."""

    approval_id: str
    target_id: str
    os: str
    check_id: str
    plan_id: str
    before_scan_id: str
    snapshot_digest: str
    approved_source: str
    destination: str
    approved_content_sha256: str


@dataclass(frozen=True)
class BackupToken:
    token_id: str
    execution_id: str
    approval_id: str
    target_id: str
    plan_id: str
    snapshot_digest: str
    opaque_ref: str


@dataclass(frozen=True)
class SSHOperationRequest:
    operation: SSHOperation
    target_id: str
    os: str
    execution_id: str
    approval_id: str
    path: str = DESTINATION
    source_path: str | None = None
    expected_sha256: str | None = None
    expected_snapshot: TargetSnapshot | None = None
    plan_id: str | None = None
    before_scan_id: str | None = None
    backup_ref: str | None = None
    approval_file_sha256: str | None = None


@dataclass(frozen=True)
class RecheckObservation:
    report: dict
    save_status: str
    load_status: str
    report_verified: bool


class ExecutionUncertain(RuntimeError):
    """An operation may have run without an authoritative receipt."""


def save_live_history(store, result):
    """Keep the action result and the independent history receipt separate."""
    try:
        result["history_status"] = "pending_readback"
        persisted_record = json.loads(json.dumps(result, ensure_ascii=False, allow_nan=False))
        store.save(persisted_record)
        result["history_status"] = "saved"
        if store.load(result["execution_id"]) != persisted_record:
            raise ValueError("execution history readback mismatch")
        result["history_status"] = "verified"
    except Exception as exc:
        result["history_failure_stage"] = (
            "load" if result["history_status"] == "saved" else "save_unconfirmed")
        result.update(history_status="failed", history_failure=type(exc).__name__)
    return result


class SnapshotProvider(Protocol):
    """Trusted read/backup capability supplied by the deployment adapter."""
    def capture(self, target_id: str, os: str, path: str) -> TargetSnapshot: ...
    def backup(self, snapshot: TargetSnapshot, binding: ApprovalBinding,
               execution_id: str) -> BackupToken: ...
    def current(self, target_id: str, os: str, path: str) -> TargetSnapshot: ...
    def verify_restored(self, snapshot: TargetSnapshot) -> bool: ...


class OperationExecutor(Protocol):
    """Maps the closed operation enum to reviewed, fixed-argument operations."""
    conditional_remove_supported: bool
    def execute(self, request: SSHOperationRequest) -> bool: ...


class PersistentReservationStore(Protocol):
    """D-owned durable atomic execution reservation; no implementation here."""
    def reserve(self, record: dict) -> object: ...
    def finish(self, reservation: object, record: dict) -> None: ...


class PhaseRecheckAdapter(Protocol):
    """Runs the approved real diagnosis path and reports D save/load evidence."""
    def recheck(self, before_report: dict, phase: str, execution_id: str,
                binding: ApprovalBinding, attempt: dict) -> RecheckObservation: ...


class LiveSSH01Backend:
    """Narrow adapter over injected state, operation, reservation and D adapters.

    Required injected interfaces:
      snapshot_provider.capture(target_id, os, path) -> TargetSnapshot
      snapshot_provider.backup(snapshot, binding, execution_id) -> BackupToken
      snapshot_provider.current(target_id, os, path) -> TargetSnapshot
      snapshot_provider.verify_restored(snapshot) -> bool
      operation_executor.execute(SSHOperationRequest) -> bool
      preflight_verifier(report, plan, snapshot) -> True only after checking
        approved-source existence/ownership, Include layout, Match overrides,
        service health, and an independent recovery/control path
      reservation_store.reserve(record) -> opaque reservation (atomic/persistent)
      reservation_store.finish(reservation, record) -> None
      recheck_adapter.recheck(report, phase, execution_id, binding, attempt) -> RecheckObservation
      approval_binding_verifier(approval, binding, plan, snapshot) -> bool
      execution_history_store.save(record) and .load(execution_id)

    The recheck adapter records the scan_id before persistence. A deployment
    may preserve a failed publication privately and record its status in the
    attempt without putting the unpublished report in execution history.

    No implementation of those external interfaces is included here. In
    particular, this class does not establish SSH or execute a shell command.
    The deployment adapter must keep read-only effective-setting checks on the
    scan/read path; the secureops-fix sudo scope is only for approved install,
    syntax-check, reload, and exact removal operations.
    """

    def __init__(self, *, snapshot_provider, operation_executor, reservation_store,
                 recheck_adapter, approval_binding_verifier, preflight_verifier,
                 execution_history_store):
        self.snapshot_provider = snapshot_provider
        self.operation_executor = operation_executor
        self.reservation_store = reservation_store
        self.recheck_adapter = recheck_adapter
        self.approval_binding_verifier = approval_binding_verifier
        self.preflight_verifier = preflight_verifier
        self.execution_history_store = execution_history_store
        for name, obj, methods in (
            ("snapshot_provider", snapshot_provider, ("capture", "backup", "current", "verify_restored")),
            ("operation_executor", operation_executor, ("execute",)),
            ("reservation_store", reservation_store, ("reserve", "finish")),
            ("recheck_adapter", recheck_adapter, ("recheck",)),
            ("execution_history_store", execution_history_store, ("save", "load")),
        ):
            if any(not callable(getattr(obj, method, None)) for method in methods):
                raise TypeError(f"{name} interface incomplete")
        if not callable(approval_binding_verifier):
            raise TypeError("approval binding verifier required")
        if not callable(preflight_verifier):
            raise TypeError("trusted SSH preflight verifier required")
        if getattr(operation_executor, "conditional_remove_supported", False) is not True:
            raise TypeError("operation executor must support identity-conditional drop-in removal")

    def run(self, remediator, report, plan, approval, binding, *, now=None,
            post_rollback_recheck=False):
        """Run a single SSH-01 operation; all external effects are injected."""
        started_at = datetime.now(timezone.utc).isoformat()
        now = datetime.now(timezone.utc) if now is None else now
        if now.utcoffset() is None:
            raise ValueError("timezone-aware clock required")
        if type(post_rollback_recheck) is not bool:
            raise ValueError("post_rollback_recheck must be boolean")
        report = deepcopy(report)
        validate_report(report)
        if plan.check_id != "SSH-01" or plan.skip_reason or not plan.actions:
            raise PermissionError("live backend supports only an eligible SSH-01 plan")
        from .engine import build_plan
        if plan != build_plan(report, "SSH-01"):
            raise ValueError("modified or stale remediation plan")
        policy = REMEDIATION_POLICIES["SSH-01"]
        if report["os"] not in policy.supported_os:
            raise PermissionError("unsupported live SSH-01 OS")
        if plan.target_id not in remediator.allowed_targets or "SSH-01" not in remediator.allowed_checks:
            raise PermissionError("live target/check not allowlisted")
        rejection = remediator._approval_rejection(approval, plan, now)
        if rejection:
            denied = {
                "schema_version": "1.0", "diagnosis_schema_version": report["schema_version"],
                "execution_id": str(uuid4()), "target_id": plan.target_id, "check_id": "SSH-01",
                "before_scan_id": plan.scan_id, "after_scan_id": None,
                "post_rollback_scan_id": None, "plan_id": plan.plan_id, "approval_id": None,
                "approval": None,
                "outcome": "failed" if rejection == "approval_verification_error" else "rejected",
                "action_status": "not_started", "backup": "not_attempted", "backup_id": None,
                "restore_status": "not_attempted", "rollback": "not_needed",
                "final_security_status": None, "final_security_verified": False,
                "recheck_attempts": [], "after_report": None, "post_rollback_report": None,
                "started_at": started_at, "finished_at": datetime.now(timezone.utc).isoformat(),
                "mode": "live", "stopped_stage": "approval", "failure_reason": rejection,
                "reservation_status": "not_attempted", "history_status": "pending_readback",
            }
            return save_live_history(self.execution_history_store, denied)

        execution_id = str(uuid4())
        verify_before = getattr(self.recheck_adapter, "verify_before", None)
        if verify_before is not None:
            verify_before(deepcopy(report))
        snapshot = self.snapshot_provider.capture(plan.target_id, plan.os, DESTINATION)
        if type(snapshot) is not TargetSnapshot:
            raise TypeError("trusted TargetSnapshot required")
        if (snapshot.target_id, snapshot.os, snapshot.path) != (plan.target_id, plan.os, DESTINATION):
            raise ValueError("captured target identity mismatch")
        if self.preflight_verifier(deepcopy(report), plan, snapshot) is not True:
            raise PermissionError("SSH include/Match/service/recovery preflight failed")
        # Current PR #9 sudoers only permits removal of this installed drop-in;
        # it does not authorize restoring arbitrary pre-existing file contents.
        if snapshot.exists:
            raise PermissionError("pre-existing SSH drop-in cannot be safely restored by current allowlist")
        expected = ApprovalBinding(
            approval_id=approval.approval_id, target_id=plan.target_id, os=plan.os,
            check_id="SSH-01", plan_id=plan.plan_id, before_scan_id=plan.scan_id,
            snapshot_digest=snapshot.digest, approved_source=APPROVED_SOURCE,
            destination=DESTINATION,
            approved_content_sha256=hashlib.sha256(EXPECTED_CONTENT.encode()).hexdigest(),
        )
        if type(binding) is not ApprovalBinding or binding != expected:
            raise ValueError("approval/snapshot/plan binding mismatch")
        if self.approval_binding_verifier(approval, binding, plan, snapshot) is not True:
            raise PermissionError("trusted approval binding verification failed")
        # Re-read immediately before reserving/mutating to detect drift.
        if self.snapshot_provider.current(plan.target_id, plan.os, DESTINATION) != snapshot:
            raise PermissionError("SSH-01 state changed after approval")

        reservation_record = {
            "execution_id": execution_id, "target_id": plan.target_id, "os": plan.os,
            "check_id": "SSH-01", "plan_id": plan.plan_id,
            "approval_id": approval.approval_id, "before_scan_id": plan.scan_id,
            "snapshot_digest": snapshot.digest,
        }
        reservation = self.reservation_store.reserve(reservation_record)
        if reservation is None:
            raise RuntimeError("persistent execution reservation required")
        remediator._used.add(approval.approval_id)

        result = {
            "schema_version": "1.0", "diagnosis_schema_version": report["schema_version"],
            "execution_id": execution_id, "target_id": plan.target_id, "check_id": "SSH-01",
            "before_scan_id": plan.scan_id, "after_scan_id": None,
            "post_rollback_scan_id": None, "plan_id": plan.plan_id,
            "approval_id": approval.approval_id,
            "approval": {"approval_id": approval.approval_id, "approved_by": approval.approved_by,
                         "scan_id": approval.scan_id},
            "outcome": "failed", "action_status": "not_started",
            "backup": "not_attempted", "backup_id": None, "restore_status": "not_attempted",
            "rollback": "not_needed", "final_security_status": None,
            "final_security_verified": False, "recheck_attempts": [],
            "after_report": None, "post_rollback_report": None,
            "started_at": started_at, "finished_at": None,
            "mode": "live", "live_execution": True, "snapshot_digest": snapshot.digest,
            "reservation_status": "reserved", "history_status": "not_attempted",
        }
        backup = None
        installed_snapshot = None
        mutation_started = False
        stage = "backup"
        try:
            backup = self.snapshot_provider.backup(snapshot, binding, execution_id)
            if type(backup) is not BackupToken or (
                backup.execution_id, backup.approval_id, backup.target_id,
                backup.plan_id, backup.snapshot_digest
            ) != (execution_id, approval.approval_id, plan.target_id, plan.plan_id, snapshot.digest):
                raise ValueError("backup token binding mismatch")
            if not backup.token_id or not backup.opaque_ref:
                raise ValueError("backup token identity missing")
            result.update(backup="success", backup_id=backup.token_id)
            if self.snapshot_provider.current(plan.target_id, plan.os, DESTINATION) != snapshot:
                raise PermissionError("SSH-01 state drift before apply")

            stage = "install"
            # From this point the executor may have applied the fixed operation
            # even if it times out or returns an error.
            mutation_started = True
            receipt = self._execute(
                SSHOperation.INSTALL_APPROVED_DROPIN, plan, execution_id, binding,
                source=APPROVED_SOURCE, expected_sha256=binding.approved_content_sha256,
                expected_snapshot=snapshot, backup_ref=backup.opaque_ref)
            if receipt is False:
                mutation_started = False
                raise PermissionError("SSH-01 installation rejected without effect")
            if (type(receipt) is not TargetSnapshot or not receipt.exists
                    or (receipt.target_id, receipt.os, receipt.path, receipt.uid, receipt.gid, receipt.mode)
                    != (plan.target_id, plan.os, DESTINATION, 0, 0, 0o600)
                    or receipt.content_sha256 != binding.approved_content_sha256):
                raise ExecutionUncertain("invalid SSH-01 installation receipt")
            installed_snapshot = receipt
            if self.snapshot_provider.current(plan.target_id, plan.os, DESTINATION) != installed_snapshot:
                raise ExecutionUncertain("installed SSH-01 file changed")
            stage = "sshd_config_test"
            self._execute(SSHOperation.SSHD_CONFIG_TEST, plan, execution_id, binding)
            stage = "ssh_reload"
            self._execute(SSHOperation.RELOAD_SSH, plan, execution_id, binding)
            stage = "effective_setting_check"
            self._execute(SSHOperation.VERIFY_EFFECTIVE_SETTING, plan, execution_id, binding,
                          expected_sha256=binding.approved_content_sha256)
            self._execute(SSHOperation.VERIFY_CONTROL_ACCESS, plan, execution_id, binding)
            result["action_status"] = "success"

            stage = "after_recheck"
            after = self._recheck(report, plan, binding, execution_id, "after", result)
            result["after_report"] = after
            item = self._selected(after, "SSH-01")
            from .engine import compare_reports
            result["comparison"] = compare_reports(report, after, "SSH-01")
            result["after_scan_id"] = after["scan_id"]
            result["outcome"] = "success" if item["status"] == "pass" else "failed"
            if result["outcome"] == "success":
                result.update(final_security_status="pass", final_security_verified=True)
            else:
                result.update(failed_stage="recheck", failure_reason="ssh01_not_verified")
                self._restore(plan, snapshot, backup, binding, result, execution_id, installed_snapshot)
                if post_rollback_recheck and result["rollback"] == "verified":
                    try:
                        post = self._recheck(report, plan, binding, execution_id, "post_rollback", result)
                        result["post_rollback_report"] = post
                        result["post_rollback_scan_id"] = post["scan_id"]
                        final = self._selected(post, "SSH-01")
                        result.update(final_security_status=final["status"],
                                      final_security_verified=final["status"] in {"pass", "vulnerable"})
                    except Exception as recheck_exc:
                        result["post_rollback_recheck_error"] = type(recheck_exc).__name__
        except Exception as exc:
            result.setdefault("failed_stage", stage)
            result.setdefault("failure_reason", type(exc).__name__)
            if stage == "backup":
                result["backup"] = "failed"
            if stage in {"install", "sshd_config_test", "ssh_reload", "effective_setting_check"}:
                result["action_status"] = "uncertain" if isinstance(exc, ExecutionUncertain) else "failed"
            if isinstance(exc, ExecutionUncertain):
                result["recovery_required"] = True
            elif backup is not None and mutation_started and result["rollback"] != "verified":
                self._restore(plan, snapshot, backup, binding, result, execution_id,
                              installed_snapshot)
                if post_rollback_recheck and result["rollback"] == "verified":
                    try:
                        post = self._recheck(report, plan, binding, execution_id, "post_rollback", result)
                        result["post_rollback_report"] = post
                        result["post_rollback_scan_id"] = post["scan_id"]
                        final = self._selected(post, "SSH-01")
                        result.update(final_security_status=final["status"],
                                      final_security_verified=final["status"] in {"pass", "vulnerable"})
                    except Exception as recheck_exc:
                        result["post_rollback_recheck_error"] = type(recheck_exc).__name__
        result["finished_at"] = datetime.now(timezone.utc).isoformat()
        # Action outcome remains truthful if either persistence layer fails.
        try:
            self.reservation_store.finish(reservation, result)
            result["reservation_status"] = "finished"
        except Exception as exc:
            result.update(reservation_status="finish_failed", reservation_failure=type(exc).__name__)
        return save_live_history(self.execution_history_store, result)

    def _execute(self, operation, plan, execution_id, binding, *, source=None,
                 expected_sha256=None, expected_snapshot=None, backup_ref=None):
        request = SSHOperationRequest(operation, plan.target_id, plan.os, execution_id,
                                      binding.approval_id, DESTINATION, source,
                                      expected_sha256, expected_snapshot, plan.plan_id, plan.scan_id,
                                      backup_ref)
        response = self.operation_executor.execute(request)
        if operation is SSHOperation.INSTALL_APPROVED_DROPIN:
            return response
        if response is not True:
            raise RuntimeError(f"operation failed: {operation.value}")

    def _restore(self, plan, snapshot, backup, binding, result, execution_id, installed_snapshot):
        try:
            current = self.snapshot_provider.current(plan.target_id, plan.os, DESTINATION)
            if current.exists:
                if installed_snapshot is None or current != installed_snapshot:
                    raise PermissionError("installed file identity changed; refusing removal")
                self._execute(SSHOperation.REMOVE_INSTALLED_DROPIN, plan, execution_id, binding,
                              expected_sha256=binding.approved_content_sha256,
                              expected_snapshot=installed_snapshot, backup_ref=backup.opaque_ref)
            self._execute(SSHOperation.SSHD_CONFIG_TEST, plan, execution_id, binding)
            self._execute(SSHOperation.RELOAD_SSH, plan, execution_id, binding)
            if self.snapshot_provider.verify_restored(snapshot) is not True:
                raise RuntimeError("restored snapshot mismatch")
            self._execute(SSHOperation.VERIFY_CONTROL_ACCESS, plan, execution_id, binding)
            self._execute(SSHOperation.VERIFY_SSH_SERVICE, plan, execution_id, binding)
            result["rollback"] = "verified"
            result["restore_status"] = "verified"
        except Exception as exc:
            result.update(rollback="failed", restore_status="failed",
                          rollback_failure_reason=type(exc).__name__,
                          final_security_status=None, final_security_verified=False)

    def _recheck(self, before, plan, binding, execution_id, phase, result):
        attempt = {"execution_id": execution_id, "phase": phase, "target_id": plan.target_id,
                   "check_id": "SSH-01", "scan_id": None, "save_status": "not_attempted",
                   "load_status": "not_attempted", "report_verified": False,
                   "candidate_report": None, "failure_stage": None, "failure_reason": None}
        if phase == "after":
            # This point is reached only after sshd syntax/effective-setting and
            # control-access checks have succeeded in the fixed operation flow.
            attempt["readiness"] = {
                "signal": "after_ready", "action_status": result.get("action_status"),
                "configuration_verified": result.get("action_status") == "success",
            }
        elif phase == "post_rollback":
            attempt["readiness"] = {
                "signal": "post_rollback_ready", "restore_status": result.get("restore_status"),
                "rollback": result.get("rollback"), "fresh_observation_required": True,
            }
        prior_times = [before["scanned_at"]] + [
            item["scanned_at"] for item in result["recheck_attempts"] if item.get("scanned_at")
        ]
        attempt["not_before"] = max(prior_times, key=timestamp)
        result["recheck_attempts"].append(attempt)
        try:
            observation = self.recheck_adapter.recheck(deepcopy(before), phase, execution_id, binding, attempt)
            if type(observation) is not RecheckObservation:
                raise TypeError("RecheckObservation required")
            report = observation.report
            attempt.update(save_status=observation.save_status,
                           load_status=observation.load_status)
            validate_report(report)
            if (report["target_id"], report["os"], report["schema_version"]) != (
                before["target_id"], before["os"], before["schema_version"]
            ):
                raise ValueError("recheck identity/schema mismatch")
            used_scan_ids = {before["scan_id"]} | {
                item["scan_id"] for item in result["recheck_attempts"][:-1]
                if item.get("scan_id")
            }
            if report["scan_id"] in used_scan_ids or not any(
                row["check_id"] == "SSH-01" for row in report["results"]
            ):
                raise ValueError("recheck scan/check mismatch")
            attempt["scan_id"] = report["scan_id"]
            attempt["scanned_at"] = report["scanned_at"]
            if timestamp(report["scanned_at"]) < timestamp(attempt["not_before"]):
                raise ValueError("recheck timestamp precedes previous phase")
            if (observation.save_status, observation.load_status, observation.report_verified) != (
                "success", "success", True
            ):
                raise RuntimeError("D report save/load verification incomplete")
            attempt.update(save_status=observation.save_status, load_status=observation.load_status,
                           report_verified=True)
            return report
        except Exception as exc:
            if attempt["scan_id"]:
                if phase == "after":
                    result["after_scan_id"] = attempt["scan_id"]
                elif phase == "post_rollback":
                    result["post_rollback_scan_id"] = attempt["scan_id"]
            attempt["report_verified"] = False
            attempt["failure_stage"] = attempt.get("failure_stage") or "recheck"
            attempt["failure_reason"] = attempt.get("failure_reason") or type(exc).__name__
            raise

    @staticmethod
    def _selected(report, check_id):
        return next(row for row in report["results"] if row["check_id"] == check_id)
