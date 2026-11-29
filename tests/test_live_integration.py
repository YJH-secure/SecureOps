"""Offline integration tests using real D persistence and injected transport."""

from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path
from subprocess import TimeoutExpired
from tempfile import TemporaryDirectory
import hashlib
import json
import unittest
from unittest.mock import Mock
from uuid import uuid4

from core.main import DiagnosisAggregator
from core.storage import ReportStore
from remediation import Approval, ExecutionHistoryStore, build_plan
from remediation.live_file01 import FileSnapshot, LiveFILE01Backend, LinuxPilotFile
from remediation.live_integration import (CollectorReport, FileReservationStore, ReportStoreRecheck,
                                          dashboard_record, run_ssh01_pilot)
from remediation.live_ssh01 import (APPROVED_SOURCE, DESTINATION, EXPECTED_CONTENT,
                                   ExecutionUncertain, SSHOperation, SSHOperationRequest)
from remediation.ssh01_transport import RestrictedSSH01Transport, SSH01TargetAdapter
import test_live_ssh01


def cvss(status):
    return {"assessment_status": "pending" if status == "vulnerable" else "not_applicable",
            "version": None, "vector": None, "base_score": None, "rating": None,
            "source": None, "rationale": "offline fixture"}


def file_item(status, mode, *, path="/pilot/approved/sample", overall=None):
    return {"check_id": "FILE-01", "status": overall or status, "evidence": "offline fixture",
            "recommendation": "inspect evidence", "cvss": cvss(overall or status),
            "details": {"policy_version": "pilot-test", "files": [{
                "path": path, "actual": {"uid": 1000, "gid": 1000},
                "expected": {"approval_status": "approved", "expected_uid": 1000,
                             "allowed_permission_bits": "0644"},
                "checks": [{"name": "permissions", "status": status, "actual": mode}],
            }]}}


class FakeFile:
    path = "/pilot/approved/sample"

    def __init__(self):
        self.original = self.state = FileSnapshot(1, 2, 1000, 1000, 0o666, "0" * 64)
        self.fail_recovery = False

    def open(self):
        from contextlib import nullcontext
        return nullcontext(self)

    def snapshot(self):
        return self.state

    def set_mode(self, expected, new_mode):
        if self.state != expected or (self.fail_recovery and new_mode == self.original.mode):
            raise PermissionError("injected mode update failure")
        self.state = replace(self.state, mode=new_mode)


class LiveIntegrationTests(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.store = ReportStore(self.root / "d")
        self.reservations = FileReservationStore(self.root / "reservations")
        self.history = ExecutionHistoryStore(self.root / "history")
        self.file = FakeFile()
        self.fail_phase = None
        self.before = self.report(file_item("vulnerable", "0666"), str(uuid4()))
        self.store.save(self.before)
        self.recheck = ReportStoreRecheck(self.store, CollectorReport(self.collect),
                                         reservations=self.reservations)
        self.backend = LiveFILE01Backend(
            filesystem=self.file, target_id="fixture", os_name="ubuntu-24.04",
            policy_version="pilot-test", allowed_mode=0o644, reservations=self.reservations,
            recheck=self.recheck, history=self.history, verify_approval=lambda approval: True)
        self.plan = self.backend.prepare(self.before)
        self.approval = Approval("fixture-approval", "fixture-admin", "fixture",
                                 self.plan.scan_id, self.plan.plan_id, "2099-01-01T00:00:00Z", True)

    def report(self, item, scan_id):
        return DiagnosisAggregator.from_results([], [item], schema_version="1.2",
                                                target_id="fixture", os="ubuntu-24.04",
                                                scan_id=scan_id).get_report()

    def collect(self, target, os_name, check, phase):
        mode = self.file.snapshot().mode
        status = "error" if phase == self.fail_phase else "pass" if mode == 0o644 else "vulnerable"
        item = file_item(status, f"{mode:04o}", overall="needs_review" if status == "pass" else None)
        return dict(target_id=target, os=os_name, check_id=check, stdout=json.dumps(item),
                    exit_code=0, execution_succeeded=True,
                    scanned_at=self.before["scanned_at"])

    def test_file01_improvement_and_dashboard_links_use_verified_report(self):
        result = self.backend.run(self.before, self.plan, self.approval)
        self.assertEqual(result["outcome"], "success")
        self.assertTrue(result["permission_improved"])
        self.assertEqual(result["final_security_status"], "needs_review")
        self.assertFalse(result["final_security_verified"])
        self.assertEqual(self.file.state.mode, 0o644)
        self.assertEqual(self.store.load("fixture", result["after_scan_id"])["results"][0]["status"],
                         "needs_review")
        self.assertEqual(self.history.load(result["execution_id"])["after_scan_id"], result["after_scan_id"])
        self.assertEqual(dashboard_record(result)["after_scan_id"], result["after_scan_id"])
        self.assertEqual(self.store.load("fixture", self.plan.scan_id), self.before)

    def test_file01_bad_approval_and_snapshot_drift_do_not_apply(self):
        with self.assertRaises(PermissionError):
            self.backend.run(self.before, self.plan, replace(self.approval, plan_id="other"))
        self.file.state = replace(self.file.state, inode=4)
        with self.assertRaises(PermissionError):
            self.backend.run(self.before, self.plan, self.approval)
        self.assertEqual(self.file.state.mode, 0o666)

    def test_file01_post_rollback_report_and_original_error_both_persist(self):
        self.fail_phase = "after"
        result = self.backend.run(self.before, self.plan, self.approval)
        self.assertEqual((result["outcome"], result["rollback"]), ("failed", "verified"))
        self.assertEqual(self.file.state, self.file.original)
        self.assertNotEqual(result["after_scan_id"], result["post_rollback_scan_id"])
        self.assertEqual(self.store.load("fixture", result["after_scan_id"])["results"][0]["status"],
                         "error")
        self.assertEqual(result["final_security_status"], "vulnerable")

    def test_file01_recovery_failure_does_not_request_second_diagnosis(self):
        self.fail_phase = "after"
        self.file.fail_recovery = True
        result = self.backend.run(self.before, self.plan, self.approval)
        self.assertEqual(result["rollback"], "failed")
        self.assertIsNone(result["post_rollback_scan_id"])
        self.assertFalse(result["final_security_verified"])

    def test_d_rejects_different_scan_before_publication(self):
        adapter = ReportStoreRecheck(self.store, lambda *args: self.report(
            file_item("pass", "0644"), str(uuid4())))
        attempt = {}
        with self.assertRaises(ValueError):
            adapter.recheck(self.before, "after", str(uuid4()), self.plan, attempt)
        self.assertEqual(attempt["failure_stage"], "validate")
        self.assertEqual(len(self.store.history("fixture")), 1)

    def test_d_save_response_loss_preserves_link_and_does_not_retry(self):
        original = self.store.save
        saves = []

        def save_then_lose(report):
            saves.append(report["scan_id"])
            original(report)
            if len(saves) == 1:
                raise OSError("simulated lost response after D publish")

        self.store.save = save_then_lose
        result = self.backend.run(self.before, self.plan, self.approval)
        self.assertEqual(result["outcome"], "failed")
        self.assertEqual(result["recheck_attempts"][0]["save_status"], "unconfirmed")
        self.assertEqual(saves.count(result["after_scan_id"]), 1)
        self.assertIsNotNone(self.store.load("fixture", result["after_scan_id"]))

    def test_cross_instance_race_with_new_ids_consumes_approval_once(self):
        def reserve(_):
            store = FileReservationStore(self.root / "reservations")
            try:
                return store.reserve({"execution_id": str(uuid4()), "approval_id": "race",
                                      "plan_id": "approved-plan"})
            except FileExistsError:
                return None
        with ThreadPoolExecutor(max_workers=4) as pool:
            results = list(pool.map(reserve, range(8)))
        self.assertEqual(sum(result is not None for result in results), 1)

    def test_new_approval_cannot_reopen_reserved_plan(self):
        self.reservations.reserve({"execution_id": str(uuid4()), "approval_id": "first",
                                   "plan_id": "approved-plan"})
        with self.assertRaises(FileExistsError):
            self.reservations.reserve({"execution_id": str(uuid4()), "approval_id": "second",
                                       "plan_id": "approved-plan"})

    def test_repeated_d_phase_has_same_scan_id(self):
        execution = str(uuid4())
        first, second = {}, {}
        self.reservations.reserve(dict(execution_id=execution, approval_id=self.approval.approval_id,
                                       target_id=self.plan.target_id, check_id=self.plan.check_id,
                                       plan_id=self.plan.plan_id, before_scan_id=self.plan.scan_id))
        self.recheck.recheck(self.before, "after", execution, self.plan, first)
        with self.assertRaises(FileExistsError):
            self.recheck.recheck(self.before, "after", execution, self.plan, second)
        self.assertEqual(first["scan_id"], first["reserved_scan_id"])
        self.assertEqual(second["failure_stage"], "phase_reservation")
        self.assertEqual(len(self.store.history("fixture")), 2)

    def test_ssh_transport_fixed_subsystem_rejects_target_and_missing_receipt(self):
        paths = [self.root / name for name in ("ssh", "known_hosts", "identity")]
        for p in paths:
            p.touch()
        sent = []

        def runner(argv, **kwargs):
            sent.append((argv, kwargs))
            raise TimeoutExpired(argv, kwargs["timeout"])

        client = RestrictedSSH01Transport(
            target_id="target-test", address="192.0.2.10", os_name="ubuntu-24.04",
            ssh_binary=paths[0], known_hosts=paths[1], identity_file=paths[2], runner=runner)
        request = SSHOperationRequest(SSHOperation.INSTALL_APPROVED_DROPIN, "target-test",
                                      "ubuntu-24.04", "execution", "approval", DESTINATION,
                                      APPROVED_SOURCE, hashlib.sha256(EXPECTED_CONTENT.encode()).hexdigest(),
                                      test_live_ssh01.absent_snapshot(), "plan", "before-scan", "backup")
        with self.assertRaises(PermissionError):
            client.execute(replace(request, target_id="other"))
        self.assertEqual(sent, [])
        with self.assertRaises(ExecutionUncertain):
            client.execute(request)
        self.assertEqual(sent[0][0][-1], "secureops-ssh01")
        self.assertEqual(json.loads(sent[0][1]["input"])["operation"], "install_approved_dropin")

    def test_ssh_lost_apply_receipt_stops_without_reload_or_delete(self):
        fixture = test_live_ssh01.LiveSSH01Tests()
        fixture.setUp()
        self.addCleanup(fixture.tearDown)
        apply = fixture.executor.execute

        def apply_without_receipt(request):
            response = apply(request)
            if request.operation is SSHOperation.INSTALL_APPROVED_DROPIN:
                raise ExecutionUncertain("lost")
            return response

        fixture.executor.execute = apply_without_receipt
        result = fixture.run_live()
        self.assertTrue(result["recovery_required"])
        self.assertEqual(result["action_status"], "uncertain")
        self.assertEqual([request.operation for request in fixture.executor.calls],
                         [SSHOperation.INSTALL_APPROVED_DROPIN])

    def test_ssh_pilot_rejects_incomplete_recheck_dependencies_before_side_effects(self):
        transport = Mock(spec=RestrictedSSH01Transport)
        target = SSH01TargetAdapter(transport, verify_effective=Mock(), verify_control_access=Mock())
        for dependency, method, error in (
            ("collect", None, "collector callback"),
            ("store", "load", "ReportStore load/save"),
            ("store", "save", "ReportStore load/save"),
            ("reservations", "read", "phase reservation"),
            ("reservations", "claim_phase", "phase reservation"),
        ):
            with self.subTest(dependency=dependency, method=method):
                store = Mock(spec=ReportStore)
                reservations = Mock(spec=FileReservationStore)
                collect = Mock()
                approval_verifier = Mock()
                args = dict(store=store, target_adapter=target, collect=collect, reservations=reservations,
                            history=self.history, approval=Mock(), binding=Mock(),
                            verify_approval=approval_verifier, verify_binding=Mock(), verify_preflight=Mock())
                if method is None:
                    args[dependency] = None
                else:
                    setattr(args[dependency], method, None)
                with self.assertRaisesRegex(TypeError, error):
                    run_ssh01_pilot(**args)
                self.assertEqual(store.mock_calls, [])
                self.assertEqual(reservations.mock_calls, [])
                approval_verifier.assert_not_called()
                collect.assert_not_called()
                self.assertEqual(transport.mock_calls, [])

    def test_ssh_recheck_rejects_drift_in_reserved_approval_os_or_snapshot(self):
        fixture = test_live_ssh01.LiveSSH01Tests()
        fixture.setUp()
        self.addCleanup(fixture.tearDown)
        binding = fixture.binding
        reservation = dict(target_id=binding.target_id, os=binding.os, check_id=binding.check_id,
                           plan_id=binding.plan_id, before_scan_id=binding.before_scan_id,
                           approval_id=binding.approval_id, snapshot_digest=binding.snapshot_digest)
        for field, drift in (("os", "other-os"), ("approval_id", "other-approval"),
                             ("snapshot_digest", "0" * 64)):
            with self.subTest(field=field):
                execution_id = str(uuid4())
                reservations = FileReservationStore(self.root / field)
                reservations.reserve(dict(reservation, execution_id=execution_id, **{field: drift}))
                store = Mock(spec=ReportStore)
                diagnose = Mock()
                adapter = ReportStoreRecheck(store, diagnose, reservations=reservations)
                attempt = {}
                with self.assertRaisesRegex(ValueError, "SSH-01 phase execution binding mismatch"):
                    adapter.recheck(fixture.before, "after", execution_id, binding, attempt)
                self.assertEqual(attempt["failure_stage"], "phase_reservation")
                self.assertNotIn("reserved_scan_id", attempt)
                self.assertFalse((reservations.root / (execution_id + ".after.json")).exists())
                diagnose.assert_not_called()
                store.save.assert_not_called()
                store.load.assert_not_called()

    def test_ssh_uses_d_before_and_publishes_verified_recheck(self):
        fixture = test_live_ssh01.LiveSSH01Tests()
        fixture.setUp()
        self.addCleanup(fixture.tearDown)
        first = {"check_id": "SSH-01", "status": "vulnerable", "evidence": "offline fixture",
                 "recommendation": "approved policy only", "cvss": cvss("vulnerable")}
        before = DiagnosisAggregator.from_results(
            [first], [], target_id=fixture.plan.target_id, os=fixture.plan.os,
            schema_version="1.2").get_report()
        self.store.save(before)
        plan = build_plan(before, "SSH-01")
        approval = replace(fixture.approval, scan_id=plan.scan_id, plan_id=plan.plan_id)
        binding = replace(fixture.binding, before_scan_id=plan.scan_id, plan_id=plan.plan_id)

        def collector(target, os_name, check, phase):
            after = dict(first, status="pass", cvss=cvss("pass"))
            return dict(target_id=target, os=os_name, check_id=check, stdout=json.dumps(after),
                        exit_code=0, execution_succeeded=True, scanned_at=before["scanned_at"])

        fixture.backend.reservation_store = self.reservations
        fixture.backend.recheck_adapter = ReportStoreRecheck(
            self.store, CollectorReport(collector), reservations=self.reservations)
        result = fixture.engine.run_live(before, plan, backend=fixture.backend,
                                         approval=approval, binding=binding)
        self.assertEqual(result["outcome"], "success")
        self.assertEqual(self.store.load(plan.target_id, result["after_scan_id"]),
                         result["after_report"])
        self.assertEqual(self.store.load(plan.target_id, plan.scan_id), before)

    def test_real_filesystem_adapter_excludes_system_targets(self):
        with self.assertRaises(ValueError):
            LinuxPilotFile("/etc", "passwd")
        with self.assertRaises(ValueError):
            LinuxPilotFile("/etc/subdirectory", "shadow")
