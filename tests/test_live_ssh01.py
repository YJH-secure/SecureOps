"""Offline contract tests for the opt-in SSH-01 live backend seam.

All external systems are fakes. These tests do not open SSH connections or
change a real file, VM, service, or account.
"""

from copy import deepcopy
from datetime import datetime, timezone
import hashlib
import tempfile
import unittest

from remediation import Approval, Remediator, build_plan
from remediation.history import ExecutionHistoryStore
from remediation.live_ssh01 import (
    APPROVED_SOURCE, DESTINATION, EXPECTED_CONTENT, ApprovalBinding, BackupToken,
    LiveSSH01Backend, RecheckObservation, SSHOperation, TargetSnapshot,
)


def report(status="vulnerable", scan_id="before-live"):
    return {
        "schema_version": "1.1", "scan_id": scan_id, "target_id": "target-test",
        "os": "ubuntu-24.04", "scanned_at": "2026-11-29T01:00:00Z",
        "results": [{"check_id": "SSH-01", "status": status, "severity": "high",
                     "evidence": "fixture evidence", "recommendation": "review config"}],
    }


def absent_snapshot():
    return TargetSnapshot("target-test", "ubuntu-24.04", DESTINATION, False,
                          None, None, None, None, None, None)


class FakeSnapshotProvider:
    def __init__(self, *, drift_on_second_read=False):
        self.state = absent_snapshot()
        self.reads = 0
        self.drift_on_second_read = drift_on_second_read
        self.backups = []

    def capture(self, target_id, os_name, path):
        return self.state

    def current(self, target_id, os_name, path):
        self.reads += 1
        if self.drift_on_second_read and self.reads == 2:
            return TargetSnapshot(target_id, os_name, path, True, 8, 1, 0, 0, 0o600,
                                  "a" * 64)
        return self.state

    def backup(self, snapshot, binding, execution_id):
        token = BackupToken("backup-1", execution_id, binding.approval_id,
                            binding.target_id, binding.plan_id, snapshot.digest, "opaque")
        self.backups.append(token)
        return token

    def verify_restored(self, snapshot):
        return self.state == snapshot


class FakeOperationExecutor:
    def __init__(self, provider, fail_at=None):
        self.provider = provider
        self.fail_at = fail_at
        self.failed_once = False
        self.calls = []
        self.conditional_remove_supported = True

    def execute(self, request):
        self.calls.append(request)
        if request.operation.value == self.fail_at and not self.failed_once:
            self.failed_once = True
            raise RuntimeError("injected operation failure")
        if request.operation is SSHOperation.INSTALL_APPROVED_DROPIN:
            self.provider.state = TargetSnapshot(
                request.target_id, request.os, request.path, True, 9, 1, 0, 0, 0o600,
                hashlib.sha256(EXPECTED_CONTENT.encode()).hexdigest())
            return self.provider.state
        elif request.operation is SSHOperation.REMOVE_INSTALLED_DROPIN:
            self.provider.state = absent_snapshot()
        return True


class FakeReservationStore:
    def __init__(self, duplicate=False, fail_finish=False):
        self.duplicate = duplicate
        self.fail_finish = fail_finish
        self.records = []
        self.finished = []

    def reserve(self, record):
        self.records.append(deepcopy(record))
        if self.duplicate:
            raise FileExistsError("execution already reserved")
        return "reservation-1"

    def finish(self, reservation, record):
        if self.fail_finish:
            raise OSError("reservation write failed")
        self.finished.append((reservation, deepcopy(record)))


class FakeRecheck:
    def __init__(self, statuses=("pass",), failure_stage=None):
        self.statuses = list(statuses)
        self.failure_stage = failure_stage
        self.calls = []

    def recheck(self, before, phase, execution_id, binding, attempt):
        self.calls.append(phase)
        index = len(self.calls) - 1
        new_status = self.statuses[min(index, len(self.statuses) - 1)]
        scan_id = f"scan-{phase}-{index}"
        attempt.update(scan_id=scan_id, save_status="success", load_status="attempted")
        value = deepcopy(before)
        value.update(scan_id=scan_id, scanned_at=f"2026-11-29T01:0{index + 1}:00Z")
        value["results"][0]["status"] = new_status
        attempt["candidate_report"] = deepcopy(value)
        if self.failure_stage == "save":
            attempt.update(save_status="failed")
            raise OSError("injected report save failure")
        if self.failure_stage == "load":
            attempt.update(load_status="failed")
            raise OSError("injected readback failure")
        attempt.update(load_status="success", report_verified=True)
        return RecheckObservation(value, "success", "success", True)


class LiveSSH01Tests(unittest.TestCase):
    def setUp(self):
        self.before = report()
        self.plan = build_plan(self.before, "SSH-01")
        self.approval = Approval("approval-test", "admin-test", self.plan.target_id,
                                 self.plan.scan_id, self.plan.plan_id,
                                 "2099-01-01T00:00:00Z", True)
        self.provider = FakeSnapshotProvider()
        self.executor = FakeOperationExecutor(self.provider)
        self.reservations = FakeReservationStore()
        self.recheck = FakeRecheck()
        self.tmp = tempfile.TemporaryDirectory()
        self.history = ExecutionHistoryStore(self.tmp.name)
        self.engine = Remediator(
            allowed_targets={self.plan.target_id}, allowed_checks={"SSH-01"},
            verify_approval=lambda approval: approval.approval_id == "approval-test")
        self.backend = self.make_backend()
        self.binding = ApprovalBinding(
            self.approval.approval_id, self.plan.target_id, self.plan.os, "SSH-01",
            self.plan.plan_id, self.plan.scan_id, absent_snapshot().digest,
            APPROVED_SOURCE, DESTINATION,
            hashlib.sha256(EXPECTED_CONTENT.encode()).hexdigest())

    def tearDown(self):
        self.tmp.cleanup()

    def make_backend(self):
        return LiveSSH01Backend(
            snapshot_provider=self.provider, operation_executor=self.executor,
            reservation_store=self.reservations, recheck_adapter=self.recheck,
            approval_binding_verifier=lambda approval, binding, plan, snapshot: True,
            preflight_verifier=lambda report, plan, snapshot: True,
            execution_history_store=self.history)

    def run_live(self, **kwargs):
        args = dict(backend=self.backend, approval=self.approval, binding=self.binding)
        args.update(kwargs)
        return self.engine.run_live(self.before, self.plan, **args)

    def test_success_uses_fixed_allowlisted_operations_and_saves_history(self):
        result = self.run_live()
        self.assertEqual(result["outcome"], "success")
        self.assertTrue(result["final_security_verified"])
        self.assertEqual(result["history_status"], "verified")
        self.assertEqual([call.operation for call in self.executor.calls], [
            SSHOperation.INSTALL_APPROVED_DROPIN, SSHOperation.SSHD_CONFIG_TEST,
            SSHOperation.RELOAD_SSH, SSHOperation.VERIFY_EFFECTIVE_SETTING,
            SSHOperation.VERIFY_CONTROL_ACCESS])
        self.assertEqual(result["recheck_attempts"][0]["phase"], "after")
        self.assertEqual(self.history.load(result["execution_id"])["outcome"], "success")
        replay = self.run_live()
        self.assertEqual(replay["outcome"], "rejected")
        self.assertEqual(replay["failure_reason"], "approval_expired_or_used")

    def test_binding_or_approval_mismatch_stops_before_reservation_and_change(self):
        bad = ApprovalBinding(**{**self.binding.__dict__, "snapshot_digest": "0" * 64})
        with self.assertRaises(ValueError):
            self.run_live(binding=bad)
        self.assertEqual(self.executor.calls, [])
        self.assertEqual(self.reservations.records, [])

    def test_approval_denial_is_recorded_without_collecting_or_changing_target(self):
        denied = Approval("approval-denied", "admin-test", self.plan.target_id,
                          self.plan.scan_id, self.plan.plan_id,
                          "2099-01-01T00:00:00Z", False)
        result = self.run_live(approval=denied)
        self.assertEqual(result["outcome"], "rejected")
        self.assertEqual(result["stopped_stage"], "approval")
        self.assertEqual(result["history_status"], "verified")
        self.assertEqual(self.provider.reads, 0)
        self.assertEqual(self.executor.calls, [])
        self.assertEqual(self.reservations.records, [])

    def test_preexisting_dropin_is_refused_without_unapproved_overwrite(self):
        self.provider.state = TargetSnapshot("target-test", "ubuntu-24.04", DESTINATION,
                                             True, 10, 1, 0, 0, 0o600, "b" * 64)
        with self.assertRaises(PermissionError):
            self.run_live()
        self.assertEqual(self.executor.calls, [])

    def test_state_drift_before_mutation_is_refused(self):
        self.provider.drift_on_second_read = True
        result = self.run_live()
        self.assertEqual(result["outcome"], "failed")
        self.assertEqual(result["failure_reason"], "PermissionError")
        self.assertEqual(self.executor.calls, [])
        self.assertEqual(len(self.reservations.records), 1)
        self.assertEqual(len(self.reservations.finished), 1)

    def test_preflight_failure_stops_before_backup_and_mutation(self):
        self.backend.preflight_verifier = lambda report, plan, snapshot: False
        with self.assertRaises(PermissionError):
            self.run_live()
        self.assertEqual(self.provider.backups, [])
        self.assertEqual(self.executor.calls, [])

    def test_executor_without_conditional_remove_capability_is_rejected(self):
        self.executor.conditional_remove_supported = False
        with self.assertRaises(TypeError):
            self.make_backend()

    def test_duplicate_execution_reservation_stops_before_backup_or_change(self):
        self.reservations.duplicate = True
        with self.assertRaises(FileExistsError):
            self.run_live()
        self.assertEqual(self.provider.backups, [])
        self.assertEqual(self.executor.calls, [])

    def test_backup_failure_stops_before_mutation_and_is_recorded(self):
        class BrokenBackup(FakeSnapshotProvider):
            def backup(self, snapshot, binding, execution_id):
                raise OSError("backup unavailable")
        self.provider = BrokenBackup()
        self.executor = FakeOperationExecutor(self.provider)
        self.backend = self.make_backend()
        result = self.run_live()
        self.assertEqual(result["outcome"], "failed")
        self.assertEqual(result["backup"], "failed")
        self.assertEqual(result["failed_stage"], "backup")
        self.assertEqual(self.executor.calls, [])


    def test_operation_failure_rolls_back_but_does_not_claim_security_recheck(self):
        self.executor.fail_at = SSHOperation.SSHD_CONFIG_TEST.value
        result = self.run_live()
        self.assertEqual(result["outcome"], "failed")
        self.assertEqual(result["rollback"], "verified")
        self.assertEqual(result["restore_status"], "verified")
        self.assertIsNone(result["final_security_status"])
        self.assertFalse(result["final_security_verified"])
        self.assertEqual(self.provider.state, absent_snapshot())

    def test_changed_installed_identity_is_not_removed_during_rollback(self):
        class ReplacingExecutor(FakeOperationExecutor):
            def execute(self, request):
                if request.operation is SSHOperation.SSHD_CONFIG_TEST:
                    self.provider.state = TargetSnapshot(
                        request.target_id, request.os, request.path, True, 99, 1,
                        0, 0, 0o600, hashlib.sha256(EXPECTED_CONTENT.encode()).hexdigest())
                    raise RuntimeError("injected validation failure after external replacement")
                return super().execute(request)
        self.executor = ReplacingExecutor(self.provider)
        self.backend = self.make_backend()
        result = self.run_live()
        self.assertEqual(result["outcome"], "failed")
        self.assertEqual(result["rollback"], "failed")
        self.assertEqual(self.provider.state.inode, 99)
        self.assertNotIn(SSHOperation.REMOVE_INSTALLED_DROPIN,
                         [call.operation for call in self.executor.calls])

    def test_error_diagnosis_is_preserved_but_never_succeeds(self):
        self.recheck.statuses = ["error"]
        result = self.run_live()
        self.assertEqual(result["after_report"]["results"][0]["status"], "error")
        self.assertEqual(result["outcome"], "failed")
        self.assertEqual(result["rollback"], "verified")

    def test_reused_phase_scan_id_is_rejected(self):
        self.recheck.statuses = ["vulnerable", "pass"]

        class ReusedId(FakeRecheck):
            def recheck(inner_self, before, phase, execution_id, binding, attempt):
                obs = super(ReusedId, inner_self).recheck(before, phase, execution_id, binding, attempt)
                if phase == "post_rollback":
                    changed = deepcopy(obs.report)
                    changed["scan_id"] = "scan-after-0"
                    return RecheckObservation(changed, obs.save_status, obs.load_status, obs.report_verified)
                return obs

        self.recheck = ReusedId(("vulnerable", "pass"))
        self.backend = self.make_backend()
        result = self.run_live(post_rollback_recheck=True)
        self.assertEqual(result["outcome"], "failed")
        self.assertEqual(result["rollback"], "verified")
        self.assertFalse(result["final_security_verified"])
        self.assertEqual(result["recheck_attempts"][1]["failure_reason"], "ValueError")

    def test_recheck_load_failure_preserves_after_scan_id_and_rolls_back(self):
        self.recheck.failure_stage = "load"
        result = self.run_live()
        self.assertEqual(result["outcome"], "failed")
        self.assertEqual(result["after_scan_id"], "scan-after-0")
        self.assertEqual(result["recheck_attempts"][0]["load_status"], "failed")
        self.assertEqual(result["rollback"], "verified")
        self.assertFalse(result["final_security_verified"])

    def test_recheck_save_failure_preserves_candidate_and_scan_id(self):
        self.recheck.failure_stage = "save"
        result = self.run_live()
        attempt = result["recheck_attempts"][0]
        self.assertEqual(result["outcome"], "failed")
        self.assertEqual(result["after_scan_id"], "scan-after-0")
        self.assertEqual(attempt["save_status"], "failed")
        self.assertEqual(attempt["candidate_report"]["results"][0]["status"], "pass")
        self.assertEqual(result["rollback"], "verified")

    def test_rollback_failure_is_separate_from_unverified_security_state(self):
        self.recheck.statuses = ["vulnerable"]
        self.executor.fail_at = SSHOperation.VERIFY_SSH_SERVICE.value
        result = self.run_live()
        self.assertEqual(result["outcome"], "failed")
        self.assertEqual(result["rollback"], "failed")
        self.assertEqual(result["restore_status"], "failed")
        self.assertIsNone(result["final_security_status"])
        self.assertFalse(result["final_security_verified"])

    def test_failed_after_diagnosis_can_opt_in_to_fresh_rollback_recheck(self):
        self.recheck.statuses = ["vulnerable"]
        result = self.run_live(post_rollback_recheck=True)
        self.assertEqual(result["outcome"], "failed")
        self.assertEqual(result["rollback"], "verified")
        self.assertEqual(self.recheck.calls, ["after", "post_rollback"])
        self.assertEqual(result["post_rollback_scan_id"], "scan-post_rollback-1")
        self.assertEqual(result["final_security_status"], "vulnerable")
        self.assertTrue(result["final_security_verified"])

    def test_e_history_failure_does_not_relabel_actual_action_outcome(self):
        class BrokenHistory:
            def save(self, _record):
                raise OSError("history unavailable")
            def load(self, _execution_id):
                raise AssertionError("load must not follow failed save")
        self.backend.execution_history_store = BrokenHistory()
        result = self.run_live()
        self.assertEqual(result["outcome"], "success")
        self.assertEqual(result["history_status"], "failed")

    def test_generic_run_does_not_accept_live_backend(self):
        with self.assertRaises(PermissionError):
            self.engine.run(self.before, self.plan, backend=self.backend,
                            approval=self.approval, dry_run=False)


if __name__ == "__main__":
    unittest.main()
