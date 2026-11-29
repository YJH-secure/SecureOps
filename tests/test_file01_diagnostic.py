"""Targeted FILE-01 diagnostic contract tests; no real CLI or VM calls."""

from dataclasses import replace
from datetime import datetime, timezone
from hashlib import sha256
import json
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock, patch
from uuid import uuid4

from core.storage import ReportStore
from remediation import Approval, ExecutionHistoryStore
from remediation.file01_diagnostic import (
    DiagnosticApproval, DiagnosticExecutionError, File01Diagnostic, OS_NAME, PILOT_PATH,
    _runtime_identity, wire_file01_pilot,
)
from remediation.live_file01 import FileSnapshot
from remediation.live_integration import CollectorReport, FileReservationStore


class File01DiagnosticTests(unittest.TestCase):
    def setUp(self):
        self.identity = dict(device=11, inode=12, uid=1001, gid=1002, content_sha256="a" * 64)
        self.source = b"approved C script fixture"
        self.policy = dict(target_os=OS_NAME, check_id="FILE-01", policy_version="pilot-v1",
                           criteria={"files": [{
                               "path": PILOT_PATH, "expected_uid": 1001, "reference_gid": 1002,
                               "allowed_permission_bits": "0644", "approval_status": "approved",
                               "allowed_groups": [{"kind": "gid", "value": 1002}],
                           }]})
        self.policy_bytes = json.dumps(self.policy).encode()
        self.binding = dict(purpose="read_only_file01_pilot", approved=True, approval_id="wsl-read-fixture",
                            expires_at="2099-01-01T00:00:00Z", target_id="wsl-file01-local",
                            os=OS_NAME, path=PILOT_PATH, policy_version="pilot-v1",
                            policy_sha256=sha256(self.policy_bytes).hexdigest(),
                            execution_uid=1001, identity=self.identity.copy())
        self.binding_bytes = json.dumps(self.binding).encode()
        self.profile = DiagnosticApproval(
            "wsl-file01-local", "wsl-test", "a" * 32, 1001, "wsl-read-fixture", "pilot-v1",
            sha256(self.source).hexdigest(), sha256(self.policy_bytes).hexdigest(),
            sha256(self.binding_bytes).hexdigest(), FileSnapshot(mode=0o646, **self.identity))
        self.read_verifier = Mock(return_value=True)
        self.files = {
            "pilot_file01.py": self.source, "policy.json": self.policy_bytes, "binding.json": self.binding_bytes,
        }
        module = "remediation.file01_diagnostic"
        self.runtime = self.enterContext(patch(
            module + "._runtime_identity", return_value=("wsl-test", "a" * 32, 1001)))
        self.enterContext(patch(module + "._read_protected",
                                side_effect=lambda path, *args, **kwargs: self.files.get(path.name, b"fixed C")))
        self.child = self.enterContext(patch(module + ".subprocess.run", side_effect=self.output))
        self.adapter = self.diagnostic(self.profile)

    def diagnostic(self, profile):
        return File01Diagnostic(approval=profile, collector_path="/opt/pilot/pilot_file01.py",
                                policy_path="/var/lib/pilot/policy.json",
                                binding_path="/var/lib/pilot/binding.json",
                                verify_read_approval=self.read_verifier)

    def item(self, *, status="vulnerable", mode="0646"):
        return {
            "check_id": "FILE-01", "status": status, "evidence": "fixture",
            "recommendation": "fixture",
            "cvss": dict(assessment_status="pending" if status == "vulnerable" else "not_applicable",
                         version=None, vector=None, base_score=None, rating=None, source=None,
                         rationale="fixture"),
            "details": {
                "policy_version": "pilot-v1",
                "environment": dict(id="ubuntu", version_id="24.04", system="Linux", execution_uid=1001),
                "files": [{"path": PILOT_PATH,
                           "actual": dict(uid=1001, gid=1002, file_type="regular", mode=mode),
                           "expected": self.policy["criteria"]["files"][0],
                           "checks": [{"name": "permissions", "status": status, "actual": mode}]}],
                "pilot_provenance": {
                    "source": "live_pilot_read_only", "target_id": self.profile.target_id,
                    "policy_version": "pilot-v1", "policy_sha256": self.profile.policy_sha256,
                    "binding_sha256": self.profile.binding_sha256, "approval_id": self.profile.approval_id,
                    "identity": self.identity.copy(),
                    "observed_at": datetime.now(timezone.utc).isoformat(),
                },
            },
        }

    def output(self, argv, **kwargs):
        return subprocess.CompletedProcess(argv, 0, json.dumps(self.item()).encode(), b"")

    def collect(self, phase="before"):
        return self.adapter(self.profile.target_id, OS_NAME, "FILE-01", phase)

    def test_verified_receipt_preserves_vulnerable_status_and_remains_unsaved(self):
        report = CollectorReport(self.adapter)(self.profile.target_id, OS_NAME, "FILE-01", "before", "scan")
        result = report["results"][0]
        self.assertEqual(result["status"], "vulnerable")
        self.assertEqual(result["details"]["policy_version"], "pilot-v1")
        self.assertEqual(report["scanned_at"], result["details"]["pilot_provenance"]["observed_at"])
        command = self.child.call_args.args[0]
        self.assertEqual(command[:3], ["/usr/bin/python3", "-I", "-B"])
        self.assertIn(self.profile.binding_sha256, command)

    def test_exit_2_3_and_timeout_do_not_become_diagnoses(self):
        for exit_code in (2, 3):
            with self.subTest(exit_code=exit_code):
                self.child.side_effect = None
                self.child.return_value = subprocess.CompletedProcess([], exit_code, b"", b"STOP")
                with self.assertRaises(DiagnosticExecutionError) as error:
                    self.collect()
                self.assertEqual(error.exception.exit_code, exit_code)
        self.child.side_effect = subprocess.TimeoutExpired("python", 15)
        with self.assertRaises(DiagnosticExecutionError) as error:
            self.collect()
        self.assertIsNone(error.exception.exit_code)

    def test_exit_zero_preserves_error_status(self):
        self.child.side_effect = lambda argv, **kw: subprocess.CompletedProcess(
            argv, 0, json.dumps(self.item(status="error")).encode(), b"")
        report = CollectorReport(self.adapter)(self.profile.target_id, OS_NAME, "FILE-01", "after", "scan")
        self.assertEqual(report["results"][0]["status"], "error")

    def test_invalid_json_and_stderr_are_not_accepted_with_zero_exit(self):
        self.child.side_effect = None
        for stdout, stderr in ((b"not JSON", b""), (b"{}", b"unexpected output")):
            with self.subTest(stderr=stderr):
                self.child.return_value = subprocess.CompletedProcess([], 0, stdout, stderr)
                with self.assertRaises(ValueError):
                    self.collect()

    def test_forged_source_target_policy_binding_identity_or_timestamp_rejected(self):
        for field, wrong in (
            ("source", "injected_local_test"), ("target_id", "different-host"),
            ("policy_sha256", "b" * 64), ("binding_sha256", "b" * 64),
            ("approval_id", "unverified"), ("identity", dict(self.identity, inode=13)),
            ("observed_at", "2000-01-01T00:00:00Z"),
        ):
            with self.subTest(field=field):
                item = self.item()
                item["details"]["pilot_provenance"][field] = wrong
                self.child.side_effect = None
                self.child.return_value = subprocess.CompletedProcess([], 0, json.dumps(item).encode(), b"")
                with self.assertRaises(ValueError):
                    self.collect()

    def test_v02_requires_both_policy_versions_to_match_the_approval(self):
        self.child.side_effect = None
        for scope in ("details", "pilot_provenance", "both"):
            for wrong in (None, 42, "different-policy"):
                with self.subTest(scope=scope, wrong=wrong):
                    item = self.item()
                    details = item["details"]
                    containers = {
                        "details": (details,), "pilot_provenance": (details["pilot_provenance"],),
                        "both": (details, details["pilot_provenance"]),
                    }
                    for fields in containers[scope]:
                        if wrong is None:
                            del fields["policy_version"]
                        else:
                            fields["policy_version"] = wrong
                    self.child.return_value = subprocess.CompletedProcess([], 0, json.dumps(item).encode(), b"")
                    with self.assertRaisesRegex(ValueError, "policy version mismatch"):
                        self.collect()

    def test_result_file_criteria_and_live_phase_must_match(self):
        self.child.side_effect = None
        item = self.item()
        item["details"]["files"][0]["expected"] = dict(
            item["details"]["files"][0]["expected"], allowed_permission_bits="0640")
        self.child.return_value = subprocess.CompletedProcess([], 0, json.dumps(item).encode(), b"")
        with self.assertRaisesRegex(ValueError, "file criteria mismatch"):
            self.collect()
        with self.assertRaises(PermissionError):
            self.collect("post_restore")

    def test_pinned_inputs_and_external_verifier_fail_closed(self):
        for file in self.files:
            with self.subTest(file=file), patch.dict(self.files, {file: b"changed"}):
                with self.assertRaises(PermissionError):
                    self.collect()
        self.read_verifier.return_value = False
        with self.assertRaises(PermissionError):
            self.collect()
        self.read_verifier.return_value = True
        with patch("remediation.file01_diagnostic.os.path.lexists", return_value=True):
            with self.assertRaisesRegex(PermissionError, "without bytecode caches"):
                self.collect()
        self.child.assert_not_called()

    def test_expired_binding_and_runtime_scope_fail_before_launch(self):
        bad = json.dumps(dict(self.binding, expires_at="2000-01-01T00:00:00Z")).encode()
        adapter = self.diagnostic(replace(self.profile, binding_sha256=sha256(bad).hexdigest()))
        with patch.dict(self.files, {"binding.json": bad}):
            with self.assertRaisesRegex(PermissionError, "expired"):
                adapter(self.profile.target_id, OS_NAME, "FILE-01", "before")
        for identity in (("project-vm", "a" * 32, 1001), ("wsl-test", "b" * 32, 1001),
                         ("wsl-test", "a" * 32, 1008)):
            self.runtime.return_value = identity
            with self.assertRaises(PermissionError):
                self.collect()
        self.child.assert_not_called()

    def test_runtime_release_cannot_be_relabelled_by_binding(self):
        for version in ("20.04", "26.04"):
            with self.subTest(version=version), patch("remediation.file01_diagnostic.sys.platform", "linux"), patch.object(
                Path, "read_text", return_value=f'ID=ubuntu\nVERSION_ID="{version}"\n'
            ):
                with self.assertRaisesRegex(PermissionError, "Ubuntu 24.04"):
                    _runtime_identity()

    def test_vmware_test_scope_requires_an_enrolled_local_guest(self):
        module = "remediation.file01_diagnostic"
        files = {"/etc/os-release": 'ID=ubuntu\nVERSION_ID="24.04"\n',
                 "/proc/sys/kernel/osrelease": "linux-generic", "/etc/machine-id": "a" * 32,
                 "/sys/class/dmi/id/sys_vendor": "VMware, Inc.\n"}
        marker = dict(purpose="personal-file01-vmware-pilot", hostname="linux1", machine_id="a" * 32)
        with (patch(module + ".sys.platform", "linux"),
              patch.object(Path, "read_text", lambda path, **_kwargs: files[path.as_posix()]),
              patch(module + ".os.geteuid", return_value=1001, create=True),
              patch(module + ".socket.gethostname", return_value="linux1"),
              patch(module + ".os.path.lexists", return_value=False) as marker_exists,
              patch(module + "._read_protected", return_value=json.dumps(marker).encode()) as load_marker):
            self.assertEqual(_runtime_identity(), ("project-vm", "a" * 32, 1001))
            load_marker.assert_not_called()
            marker_exists.return_value = True
            self.assertEqual(_runtime_identity(), ("vmware-test", "a" * 32, 1001))
            load_marker.return_value = json.dumps(dict(marker, machine_id="b" * 32)).encode()
            with self.assertRaisesRegex(PermissionError, "enrollment mismatch"):
                _runtime_identity()

    def test_vmware_approval_cannot_reuse_wsl_or_project_namespace(self):
        profile = replace(self.profile, environment="vmware-test", target_id="vmware-file01-linux1",
                          approval_id="vmware-read-fixture")
        self.diagnostic(profile)
        for invalid in (replace(profile, approval_id="wsl-read-fixture"),
                        replace(profile, target_id="project-file01-host"),
                        replace(profile, environment="project-vm")):
            with self.subTest(approval=invalid), self.assertRaisesRegex(ValueError, "approval scope"):
                self.diagnostic(invalid)

    def test_read_approval_does_not_authorize_action_and_old_inode_cannot_plan(self):
        with TemporaryDirectory() as root:
            store = ReportStore(Path(root) / "reports")
            reservations = FileReservationStore(Path(root) / "reservations")
            history = ExecutionHistoryStore(Path(root) / "history")
            verify_action = Mock(return_value=True)
            diagnose, backend = wire_file01_pilot(
                diagnostic=self.adapter, store=store, reservations=reservations, history=history,
                verify_action_approval=verify_action)
            before = diagnose(self.profile.target_id, OS_NAME, "FILE-01", "before", "before-scan")
            self.assertEqual(list(store.root.iterdir()), [])
            store.save(before)  # Initial D ownership.
            backend.recheck.verify_before(before)
            plan = backend._plan(before, self.profile.initial_snapshot)
            with self.assertRaises(PermissionError):
                backend._plan(before, replace(self.profile.initial_snapshot, inode=99))
            read_id = Approval(self.profile.approval_id, "fixture", plan.target_id, plan.scan_id,
                               plan.plan_id, "2099-01-01T00:00:00Z", True)
            self.assertFalse(backend.verify_approval(read_id))
            self.assertFalse(backend.verify_approval(replace(read_id, approval_id="project-action-fixture")))
            verify_action.assert_not_called()
            self.assertTrue(backend.verify_approval(replace(read_id, approval_id="wsl-action-fixture")))

    def test_recheck_uses_existing_phase_reservation_and_one_reportstore_write(self):
        with TemporaryDirectory() as root:
            store = ReportStore(Path(root) / "reports")
            reservations = FileReservationStore(Path(root) / "reservations")
            history = ExecutionHistoryStore(Path(root) / "history")
            diagnose, backend = wire_file01_pilot(
                diagnostic=self.adapter, store=store, reservations=reservations, history=history,
                verify_action_approval=lambda _: True)
            before = diagnose(self.profile.target_id, OS_NAME, "FILE-01", "before", "before-scan")
            store.save(before)
            plan = backend._plan(before, self.profile.initial_snapshot)
            execution = str(uuid4())
            reservations.reserve(dict(execution_id=execution, target_id=plan.target_id,
                                      check_id="FILE-01", plan_id=plan.plan_id,
                                      before_scan_id=before["scan_id"], approval_id="wsl-action-fixture"))
            self.child.side_effect = lambda argv, **kw: subprocess.CompletedProcess(
                argv, 0, json.dumps(self.item(status="pass", mode="0644")).encode(), b"")
            observed = backend.recheck.recheck(before, "after", execution, plan, {})
            self.assertEqual(observed.report["results"][0]["status"], "pass")
            self.assertEqual(store.load(plan.target_id, observed.report["scan_id"]), observed.report)
            with self.assertRaises(FileExistsError):
                backend.recheck.recheck(before, "after", execution, plan, {})
            self.assertEqual(self.child.call_count, 2)
            self.assertEqual(len(list(store.root.glob("*.json"))), 2)

    def test_local_action_wiring_does_not_assume_read_uid_can_chmod(self):
        diagnostic = self.diagnostic(replace(self.profile, execution_uid=1008))
        with self.assertRaisesRegex(PermissionError, "file owner"):
            wire_file01_pilot(diagnostic=diagnostic, store=None, reservations=object(), history=None,
                              verify_action_approval=lambda _: True)
        self.child.assert_not_called()
