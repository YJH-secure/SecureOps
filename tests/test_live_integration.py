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
from uuid import UUID, uuid4, uuid5

from core.main import DiagnosisAggregator
from core.storage import ReportStore
from remediation import Approval, ExecutionHistoryStore, build_plan
from remediation.live_file01 import FileSnapshot, LiveFILE01Backend, LinuxPilotFile
from remediation.live_integration import (CollectorReport, FileReservationStore,
                                          ManualRecheckGate, ReportStoreRecheck, dashboard_record,
                                          run_ssh01_pilot)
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

    def test_phase_reservation_read_by_scan_id_is_immutable_and_bound(self):
        execution = str(uuid4())
        scan_id = str(uuid5(UUID(execution), "post_rollback"))
        self.reservations.reserve(dict(
            execution_id=execution, approval_id=self.approval.approval_id,
            target_id=self.plan.target_id, os=self.plan.os, check_id="SSH-01",
            plan_id=self.plan.plan_id, before_scan_id=self.plan.scan_id,
            snapshot_digest="fixture-snapshot-digest",
        ))
        self.reservations.claim_phase(execution, "post_rollback", scan_id)

        context = self.reservations.read_phase_by_scan_id(scan_id)
        self.assertEqual((context["execution_id"], context["phase"], context["scan_id"]),
                         (execution, "post_rollback", scan_id))
        self.assertEqual(context["approval_id"], self.approval.approval_id)
        with self.assertRaises(TypeError):
            context["approval_id"] = "changed"
        with self.assertRaises(TypeError):
            context["phase"] = "after"

    def test_phase_reservation_lookup_rejects_unreserved_scan_id(self):
        with self.assertRaises(FileNotFoundError):
            self.reservations.read_phase_by_scan_id(str(uuid4()))

    def test_manual_phase_close_and_terminal_marker_take_precedence(self):
        execution = str(uuid4())
        after = str(uuid5(UUID(execution), "after"))
        rollback = str(uuid5(UUID(execution), "post_rollback"))
        context = dict(execution_id=execution, target_id="fixture", os="ubuntu-24.04",
                       check_id="SSH-01", approval_id="approval", plan_id="plan",
                       before_scan_id="before", snapshot_digest="a" * 64)
        self.reservations.reserve(context)
        self.reservations.claim_phase(execution, "after", after)
        self.reservations.claim_phase(execution, "post_rollback", rollback)
        state = self.reservations.read_execution_state
        self.assertEqual(state(execution, "after", after), "execution_uncertain")
        with self.assertRaises(ValueError):
            state(execution, "after", rollback)
        self.reservations.finish_phase(execution, "after", after, cancelled=True)
        self.assertEqual(state(execution, "after", after), "cancelled")
        self.assertEqual(state(execution, "post_rollback", rollback), "execution_uncertain")
        self.reservations.finish_phase(execution, "post_rollback", rollback, cancelled=False)
        self.assertEqual(state(execution, "post_rollback", rollback), "phase_closed")
        with self.assertRaises(ValueError):
            self.reservations.finish_phase(execution, "after", after, cancelled=False)
        self.assertEqual(self.reservations.read_phase_by_scan_id(after)["state"], "execution_uncertain")
        self.reservations._publish(execution + ".terminal.json", dict(context, state="terminal"))
        self.assertEqual(self.reservations.read(execution)["state"], "execution_uncertain")
        self.assertEqual(state(execution, "after", after), "terminal")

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
                                      test_live_ssh01.absent_snapshot(), "plan", "before-scan", "backup",
                                      "a" * 64)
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
            ("manual_gate", None, "manual recheck gate"),
        ):
            with self.subTest(dependency=dependency, method=method):
                store = Mock(spec=ReportStore)
                reservations = Mock(spec=FileReservationStore)
                collect = Mock()
                approval_verifier = Mock()
                args = dict(store=store, target_adapter=target, collect=collect, reservations=reservations,
                            history=self.history, approval=Mock(), binding=Mock(),
                            verify_approval=approval_verifier, verify_binding=Mock(), verify_preflight=Mock())
                if dependency == "manual_gate":
                    args[dependency] = object()
                elif method is None:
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

    def run_direct_ssh(self, *, save_fails=False, evidence_fails=False,
                       diagnose_fails=False, manual_gate=None, post_rollback_recheck=False):
        fixture = test_live_ssh01.LiveSSH01Tests()
        fixture.setUp()
        self.addCleanup(fixture.tearDown)
        row = dict(fixture.before["results"][0])
        row.pop("severity")
        row["cvss"] = cvss("vulnerable")
        before = DiagnosisAggregator.from_results(
            [row], [], target_id=fixture.plan.target_id, os=fixture.plan.os,
            schema_version="1.2").get_report()
        plan = build_plan(before, "SSH-01")
        approval = replace(fixture.approval, scan_id=plan.scan_id, plan_id=plan.plan_id)
        binding = replace(fixture.binding, before_scan_id=plan.scan_id, plan_id=plan.plan_id)
        self.store.save(before)
        transport = Mock(target_id=fixture.plan.target_id, os_name=fixture.plan.os)
        transport.inspect.side_effect = lambda: fixture.provider.state
        transport.backup.side_effect = fixture.provider.backup
        transport.execute.side_effect = fixture.executor.execute
        target = SSH01TargetAdapter(transport, verify_effective=lambda *_: True,
                                   verify_control_access=lambda *_: True)

        def diagnose(target_id, os_name, check_id, phase, scan_id):
            if diagnose_fails and phase == "after":
                raise RuntimeError("D callback unavailable")
            status = "vulnerable" if phase == "post_rollback" else "pass"
            row = dict(before["results"][0], status=status, cvss=cvss(status),
                       evidence="unpublished diagnostic evidence")
            return dict(before, target_id=target_id, os=os_name, scan_id=scan_id, results=[row])

        callback = Mock(side_effect=diagnose)
        evidence = Mock(side_effect=PermissionError("private sink denied") if evidence_fails else None)
        store = Mock(wraps=self.store)
        if save_fails:
            def fail_save(report):
                report["results"][0]["evidence"] = "store changed its input"
                raise OSError("save response lost")
            store.save.side_effect = fail_save
        result = run_ssh01_pilot(
            store=store, target_adapter=target, diagnose=callback, save_failure_evidence=evidence,
            reservations=self.reservations, history=self.history, approval=approval,
            binding=binding, verify_approval=lambda *_: True, verify_binding=lambda *_: True,
            verify_preflight=lambda *_: True, manual_gate=manual_gate,
            post_rollback_recheck=post_rollback_recheck)
        scan_id = str(uuid5(UUID(result["execution_id"]), "after"))
        if callback.called:
            self.assertEqual(callback.call_args_list[0].args,
                             (fixture.plan.target_id, fixture.plan.os, "SSH-01", "after", scan_id))
        self.assertEqual(self.store.load(plan.target_id, plan.scan_id), before)
        return result, evidence, store, scan_id, callback

    def test_ssh_direct_callback_uses_reserved_scan_and_single_save(self):
        result, evidence, store, scan_id, _ = self.run_direct_ssh()
        self.assertEqual(result["outcome"], "success")
        self.assertEqual(result["after_scan_id"], scan_id)
        self.assertEqual(result["after_report"], self.store.load(result["target_id"], scan_id))
        self.assertEqual(sum(call.args[1] == scan_id for call in store.load.call_args_list), 1)
        evidence.assert_not_called()

    def test_ssh_direct_save_failure_preserves_original_privately_and_rolls_back(self):
        result, evidence, store, scan_id, _ = self.run_direct_ssh(save_fails=True)
        attempt, = result["recheck_attempts"]
        self.assertEqual((result["outcome"], result["rollback"]), ("failed", "verified"))
        self.assertEqual(result["after_scan_id"], scan_id)
        self.assertFalse(result["final_security_verified"])
        self.assertEqual((attempt["save_status"], attempt["load_status"],
                          attempt["private_evidence_status"]), ("unconfirmed", "not_attempted", "saved"))
        evidence.assert_called_once()
        record, = evidence.call_args.args
        for key in ("execution_id", "target_id", "plan_id", "approval_id", "before_scan_id"):
            self.assertEqual(record[key], result[key])
        self.assertEqual((record["phase"], record["scan_id"], record["failure_reason"]),
                         ("after", scan_id, "OSError"))
        self.assertEqual(record["report"]["results"][0]["evidence"], "unpublished diagnostic evidence")
        self.assertFalse(any(call.args[1] == scan_id for call in store.load.call_args_list))
        self.assertNotIn("unpublished diagnostic evidence", json.dumps(self.history.load(result["execution_id"])))

    def test_ssh_direct_evidence_failure_does_not_mask_save_failure(self):
        result, evidence, _, _, _ = self.run_direct_ssh(save_fails=True, evidence_fails=True)
        attempt, = result["recheck_attempts"]
        evidence.assert_called_once()
        self.assertEqual(result["outcome"], "failed")
        self.assertEqual(result["rollback"], "verified")
        self.assertEqual((attempt["failure_stage"], attempt["failure_reason"]), ("save", "OSError"))
        self.assertEqual((attempt["private_evidence_status"], attempt["private_evidence_error"]),
                         ("unconfirmed", "PermissionError"))

    def test_manual_recheck_request_binds_e_execution_and_calls_d_signature_once(self):
        fixture = test_live_ssh01.LiveSSH01Tests()
        fixture.setUp()
        self.addCleanup(fixture.tearDown)
        clock = [0.0]
        sent = []
        probes = []
        callback = Mock(return_value={"unsaved": True})

        def ready(request):
            probes.append(request)
            return len(probes) == 2

        gate = ManualRecheckGate(
            sent.append, ready, timeout_seconds=1.0, poll_interval_seconds=0.25,
            monotonic=lambda: clock[0], sleep=lambda delay: clock.__setitem__(0, clock[0] + delay))
        execution_id = str(uuid4())
        scan_id = str(uuid5(UUID(execution_id), "after"))
        report = gate.request_and_diagnose(
            execution_id=execution_id, before=fixture.before, phase="after",
            binding=fixture.binding, scan_id=scan_id,
            readiness={"signal": "after_ready", "action_status": "success",
                       "configuration_verified": True}, diagnose=callback)

        self.assertEqual(report, {"unsaved": True})
        self.assertEqual(len(sent), 1)
        request = sent[0]
        self.assertEqual((request["execution_id"], request["phase"], request["scan_id"]),
                         (execution_id, "after", scan_id))
        self.assertEqual(request["reserved_scan_id"], scan_id)
        self.assertEqual((request["target_id"], request["os"], request["check_id"]),
                         (fixture.before["target_id"], fixture.before["os"], "SSH-01"))
        self.assertEqual((request["plan_id"], request["approval_id"],
                          request["before_scan_id"]),
                         (fixture.binding.plan_id, fixture.binding.approval_id,
                          fixture.before["scan_id"]))
        self.assertIn("stdout_sha256", request["required_evidence"])
        self.assertIn("original_diagnostic_id", request["required_evidence"])
        self.assertEqual(request["readiness"]["signal"], "after_ready")
        callback.assert_called_once_with(fixture.before["target_id"], fixture.before["os"],
                                         "SSH-01", "after", scan_id)

    def test_manual_post_rollback_has_separate_ready_signal_and_fresh_reserved_scan(self):
        fixture = test_live_ssh01.LiveSSH01Tests()
        fixture.setUp()
        self.addCleanup(fixture.tearDown)
        sent = []
        callback = Mock(return_value={"unsaved": True})
        gate = ManualRecheckGate(sent.append, lambda _request: True, timeout_seconds=1.0)
        execution_id = str(uuid4())
        scan_id = str(uuid5(UUID(execution_id), "post_rollback"))
        gate.request_and_diagnose(
            execution_id=execution_id, before=fixture.before, phase="post_rollback",
            binding=fixture.binding, scan_id=scan_id,
            readiness={"signal": "post_rollback_ready", "restore_status": "verified",
                       "rollback": "verified", "fresh_observation_required": True},
            diagnose=callback)

        self.assertEqual(sent[0]["phase"], "post_rollback")
        self.assertEqual(sent[0]["scan_id"], scan_id)
        self.assertTrue(sent[0]["fresh_observation_required"])
        callback.assert_called_once_with(fixture.before["target_id"], fixture.before["os"],
                                         "SSH-01", "post_rollback", scan_id)

    def test_manual_callback_not_called_without_verified_phase_readiness(self):
        fixture = test_live_ssh01.LiveSSH01Tests()
        fixture.setUp()
        self.addCleanup(fixture.tearDown)
        callback = Mock()
        gate = ManualRecheckGate(Mock(), Mock(return_value=True), timeout_seconds=1.0)
        execution_id = str(uuid4())
        scan_id = str(uuid5(UUID(execution_id), "after"))
        with self.assertRaisesRegex(PermissionError, "verified action and configuration"):
            gate.request_and_diagnose(
                execution_id=execution_id, before=fixture.before, phase="after",
                binding=fixture.binding, scan_id=scan_id,
                readiness={"signal": "after_ready", "action_status": "failed",
                           "configuration_verified": False}, diagnose=callback)
        callback.assert_not_called()

    def test_post_rollback_gate_is_separate_and_uses_fresh_phase_reservation(self):
        sent = []

        def ready(request):
            if request["phase"] == "post_rollback":
                after = sent[0]
                self.assertEqual(self.reservations.read_execution_state(
                    after["execution_id"], "after", after["scan_id"]), "phase_closed")
            return request["phase"] in {"after", "post_rollback"}

        gate = ManualRecheckGate(sent.append, ready, timeout_seconds=1.0)
        result, _, store, after_scan_id, callback = self.run_direct_ssh(
            diagnose_fails=True, manual_gate=gate, post_rollback_recheck=True)

        post_scan_id = str(uuid5(UUID(result["execution_id"]), "post_rollback"))
        self.assertEqual((result["outcome"], result["rollback"], result["restore_status"]),
                         ("failed", "verified", "verified"))
        self.assertEqual(result["post_rollback_scan_id"], post_scan_id)
        self.assertNotEqual(after_scan_id, post_scan_id)
        self.assertEqual([request["readiness"]["signal"] for request in sent],
                         ["after_ready", "post_rollback_ready"])
        self.assertEqual([request["phase"] for request in sent], ["after", "post_rollback"])
        self.assertTrue(sent[1]["fresh_observation_required"])
        self.assertEqual(callback.call_count, 2)
        self.assertEqual(callback.call_args_list[1].args,
                         (sent[1]["target_id"], sent[1]["os"], "SSH-01",
                          "post_rollback", post_scan_id))
        self.assertEqual(result["post_rollback_report"], store.load(result["target_id"], post_scan_id))
        self.assertEqual(self.reservations.read_execution_state(
            result["execution_id"], "post_rollback", post_scan_id), "terminal")

    def test_ssh_manual_recheck_uses_existing_single_save_and_verified_readback(self):
        sent = []
        gate = ManualRecheckGate(sent.append, lambda _request: True, timeout_seconds=1.0)
        result, _, store, scan_id, callback = self.run_direct_ssh(manual_gate=gate)

        self.assertEqual(result["outcome"], "success")
        self.assertEqual(result["after_scan_id"], scan_id)
        self.assertEqual(result["after_report"], self.store.load(result["target_id"], scan_id))
        self.assertEqual(sum(call.args[1] == scan_id for call in store.load.call_args_list), 1)
        store.save.assert_called_once()
        self.assertEqual(len(sent), 1)
        self.assertEqual(sent[0]["execution_id"], result["execution_id"])
        callback.assert_called_once_with(sent[0]["target_id"], sent[0]["os"],
                                         "SSH-01", "after", scan_id)

    def test_manual_recheck_timeout_fails_closed_without_d_callback_or_second_action(self):
        clock = [0.0]
        sent = []
        gate = ManualRecheckGate(
            sent.append, lambda _request: False, timeout_seconds=0.5,
            poll_interval_seconds=0.25, monotonic=lambda: clock[0],
            sleep=lambda delay: clock.__setitem__(0, clock[0] + delay))
        result, _, store, scan_id, callback = self.run_direct_ssh(manual_gate=gate)

        attempt, = result["recheck_attempts"]
        self.assertEqual(result["outcome"], "failed")
        self.assertEqual(result["rollback"], "verified")
        self.assertFalse(result["final_security_verified"])
        self.assertEqual(attempt["failure_stage"], "diagnose")
        self.assertEqual(attempt["failure_reason"], "ManualRecheckTimeout")
        self.assertEqual(attempt["reserved_scan_id"], scan_id)
        self.assertEqual(len(sent), 1)
        callback.assert_not_called()
        self.assertFalse(any(call.args[1] == scan_id for call in store.load.call_args_list))

    def test_manual_recheck_d_callback_exception_rolls_back_without_retry(self):
        sent = []
        gate = ManualRecheckGate(sent.append, lambda _request: True, timeout_seconds=1.0)
        result, _, store, scan_id, callback = self.run_direct_ssh(
            manual_gate=gate, diagnose_fails=True)

        attempt, = result["recheck_attempts"]
        self.assertEqual(result["outcome"], "failed")
        self.assertEqual(result["rollback"], "verified")
        self.assertFalse(result["final_security_verified"])
        self.assertEqual((attempt["failure_stage"], attempt["failure_reason"]),
                         ("diagnose", "RuntimeError"))
        self.assertEqual(len(sent), 1)
        callback.assert_called_once()
        self.assertFalse(any(call.args[1] == scan_id for call in store.load.call_args_list))

    def test_manual_recheck_rejects_invalid_timeout_and_readiness_type(self):
        with self.assertRaisesRegex(ValueError, "finite positive"):
            ManualRecheckGate(Mock(), Mock(), timeout_seconds=float("inf"))
        gate = ManualRecheckGate(Mock(), lambda _request: 1, timeout_seconds=1.0,
                                 monotonic=lambda: 0.0, sleep=Mock())
        fixture = test_live_ssh01.LiveSSH01Tests()
        fixture.setUp()
        self.addCleanup(fixture.tearDown)
        execution_id = str(uuid4())
        with self.assertRaisesRegex(TypeError, "readiness must be boolean"):
            gate.request_and_diagnose(
                execution_id=execution_id, before=fixture.before, phase="after",
                binding=fixture.binding, scan_id=str(uuid5(UUID(execution_id), "after")),
                readiness={"signal": "after_ready", "action_status": "success",
                           "configuration_verified": True},
                diagnose=Mock())

    def test_real_filesystem_adapter_excludes_system_targets(self):
        with self.assertRaises(ValueError):
            LinuxPilotFile("/etc", "passwd")
        with self.assertRaises(ValueError):
            LinuxPilotFile("/etc/subdirectory", "shadow")
