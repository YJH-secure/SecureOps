"""Run on Linux: real temporary files, no SSH network or service changes."""

from dataclasses import asdict, replace
from datetime import datetime, timezone
from hashlib import sha256
import json
import os
from pathlib import Path
import stat
from subprocess import CompletedProcess
import sys
from tempfile import TemporaryDirectory
import unittest
from uuid import uuid4

from core.main import DiagnosisAggregator
from core.storage import ReportStore
from remediation import Approval, ExecutionHistoryStore, build_plan
from remediation.live_file01 import LinuxPilotFile, LiveFILE01Backend
from remediation.live_integration import (CollectorReport, FileReservationStore, ReportStoreRecheck,
                                          run_ssh01_pilot)
from remediation.live_ssh01 import (APPROVED_SOURCE, DESTINATION, EXPECTED_CONTENT, ApprovalBinding,
                                   SSHOperation, SSHOperationRequest)
from remediation.ssh01_approval import verify_server_approval_record
from remediation.ssh01_server import CONTENT_SHA, SSH01Server, respond
from remediation.ssh01_transport import RestrictedSSH01Transport, SSH01TargetAdapter
from test_live_integration import cvss, file_item


@unittest.skipUnless(sys.platform == "linux", "real Linux filesystem required")
class LinuxPilotTests(unittest.TestCase):
    def setUp(self):
        scratch = TemporaryDirectory(prefix=".secureops-linux-test-", dir=Path.home())
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name)
        self.store = ReportStore(self.root / "d")
        self.reservations = FileReservationStore(self.root / "reservations")
        self.history = ExecutionHistoryStore(self.root / "history")
        self.evidence = []
        self.addCleanup(self.record)

    def record(self):
        if self.evidence:
            print("OFFLINE_LINUX_EVIDENCE", json.dumps({"test": self._testMethodName,
                                                        "records": self.evidence}, sort_keys=True),
                  flush=True)

    def setup_ssh(self, *, fail_syntax=False):
        for name in ("source", "dest", "approvals", "server-journal"):
            (self.root / name).mkdir(mode=0o700)
        self.source = self.root / "source" / "drop-in"
        self.source.write_text(EXPECTED_CONTENT, encoding="utf-8")
        self.destination = self.root / "dest" / "drop-in"
        self.commands = []

        def run_command(argv, **kwargs):
            self.commands.append(list(argv))
            failure = fail_syntax and argv[-1] == "-t" and len(self.commands) == 1
            return CompletedProcess(argv, 1 if failure else 0)

        self.server = SSH01Server(
            "local-pilot", "ubuntu-24.04", source=self.source, destination=self.destination,
            approvals=self.root / "approvals", journal=self.root / "server-journal",
            owner=os.geteuid(), runner=run_command)

        for name in ("ssh-binary", "known_hosts", "identity"):
            (self.root / name).touch()

        def loopback(argv, *, input, **kwargs):
            return CompletedProcess(argv, 0, respond(self.server, input), b"")

        self.client = RestrictedSSH01Transport(
            target_id="local-pilot", os_name="ubuntu-24.04", address="192.0.2.3",
            known_hosts=self.root / "known_hosts", identity_file=self.root / "identity",
            ssh_binary=self.root / "ssh-binary", runner=loopback)
        self.target = SSH01TargetAdapter(
            self.client, verify_effective=lambda *values: self.destination.exists(),
            verify_control_access=lambda *values: True)
        self.before = self.make_ssh_report("vulnerable")
        self.store.save(self.before)
        self.plan = build_plan(self.before, "SSH-01")
        self.approval = Approval("local-pilot-approval", "fixture", "local-pilot", self.plan.scan_id,
                                 self.plan.plan_id, "2099-01-01T00:00:00Z", True)
        self.baseline = self.client.inspect()
        self.binding = ApprovalBinding(
            self.approval.approval_id, "local-pilot", "ubuntu-24.04", "SSH-01",
            self.plan.plan_id, self.plan.scan_id, self.baseline.digest, APPROVED_SOURCE,
            DESTINATION, CONTENT_SHA)
        ref = sha256(self.approval.approval_id.encode()).hexdigest() + ".json"
        self.approval_path = self.root / "approvals" / ref
        self.write_approval()
        raw = self.approval_path.read_bytes()
        self.verified_approval_record = verify_server_approval_record(
            raw, sha256(raw).hexdigest(), self.approval, self.binding, self.plan)
        self.target = SSH01TargetAdapter(
            self.client, verify_effective=lambda *values: self.destination.exists(),
            verify_control_access=lambda *values: True,
            verified_approval_record=self.verified_approval_record)

    def write_approval(self, expiry=None):
        self.approval_path.write_text(json.dumps(dict(
            approved=True, independent_recovery_verified=True,
            expires_at=expiry or self.approval.expires_at, binding=asdict(self.binding))),
            encoding="utf-8")
        self.approval_path.chmod(0o600)

    @staticmethod
    def make_ssh_report(status):
        item = {"check_id": "SSH-01", "status": status, "evidence": "fixture",
                "recommendation": "fixture", "cvss": cvss(status)}
        return DiagnosisAggregator.from_results(
            [item], [], target_id="local-pilot", os="ubuntu-24.04", schema_version="1.2"
        ).get_report()

    def collect_ssh(self, target_id, os_name, check_id, phase):
        report = self.make_ssh_report("pass" if self.destination.exists() else "vulnerable")
        return dict(target_id=target_id, os=os_name, check_id=check_id, exit_code=0,
                    execution_succeeded=True, scanned_at=report["scanned_at"],
                    stdout=json.dumps(report["results"][0]))

    def test_ssh_server_backs_up_absence_and_guarded_file_roundtrip(self):
        self.setup_ssh()
        execution = str(uuid4())
        backup = self.target.backup(self.baseline, self.binding, execution)
        request = SSHOperationRequest(
            SSHOperation.INSTALL_APPROVED_DROPIN, "local-pilot", "ubuntu-24.04", execution,
            self.approval.approval_id, source_path=APPROVED_SOURCE, expected_sha256=CONTENT_SHA,
            expected_snapshot=self.baseline, plan_id=self.plan.plan_id,
            before_scan_id=self.plan.scan_id, backup_ref=backup.opaque_ref,
            approval_file_sha256=self.verified_approval_record.file_sha256)
        installed = self.target.execute(request)
        self.assertEqual(installed.content_sha256, CONTENT_SHA)
        self.assertEqual(installed.mode, 0o600)
        self.assertFalse(self.target.execute(request))
        self.write_approval("2000-01-01T00:00:00Z")
        remove = replace(request, operation=SSHOperation.REMOVE_INSTALLED_DROPIN, source_path=None,
                         expected_snapshot=installed)
        self.assertTrue(self.target.execute(remove))
        self.assertTrue(self.target.execute(replace(remove, operation=SSHOperation.SSHD_CONFIG_TEST,
                                                    expected_snapshot=None)))
        self.assertTrue(self.target.execute(replace(remove, operation=SSHOperation.RELOAD_SSH,
                                                    expected_snapshot=None)))
        self.assertEqual(self.client.inspect(), self.baseline)
        self.evidence.append(dict(installed=asdict(installed), restored_absence=True,
                                  service_commands_stubbed=self.commands))

    def test_ssh_rejects_changed_source_and_order_before_writes(self):
        self.setup_ssh()
        execution = str(uuid4())
        backup = self.target.backup(self.baseline, self.binding, execution)
        request = SSHOperationRequest(
            SSHOperation.INSTALL_APPROVED_DROPIN, "local-pilot", "ubuntu-24.04", execution,
            self.approval.approval_id, source_path=APPROVED_SOURCE, expected_sha256=CONTENT_SHA,
            expected_snapshot=self.baseline, plan_id=self.plan.plan_id,
            before_scan_id=self.plan.scan_id, backup_ref=backup.opaque_ref,
            approval_file_sha256=self.verified_approval_record.file_sha256)
        self.assertFalse(self.target.execute(replace(request, operation=SSHOperation.RELOAD_SSH,
                                                     source_path=None, expected_snapshot=None)))
        self.source.write_bytes(b"incompatible fixture")
        self.assertFalse(self.target.execute(request))
        self.assertFalse(self.destination.exists())
        self.assertEqual(self.commands, [])

    def test_ssh_existing_dropin_is_untouched(self):
        self.setup_ssh()
        self.destination.write_bytes(b"existing pilot fixture")
        with self.assertRaises(PermissionError):
            self.target.backup(self.baseline, self.binding, str(uuid4()))
        self.assertEqual(self.destination.read_bytes(), b"existing pilot fixture")
        self.assertEqual(self.commands, [])

    def test_ssh_duplicate_approval_across_execution_ids_is_rejected(self):
        self.setup_ssh()
        self.target.backup(self.baseline, self.binding, str(uuid4()))
        with self.assertRaises(PermissionError):
            self.target.backup(self.baseline, self.binding, str(uuid4()))
        self.assertFalse(self.destination.exists())

    def run_ssh_loopback(self):
        return run_ssh01_pilot(
            store=self.store, target_adapter=self.target, collect=self.collect_ssh,
            reservations=self.reservations, history=self.history, approval=self.approval,
            binding=self.binding, verify_approval=lambda value: value == self.approval,
            verify_binding=lambda *values: True, verify_preflight=lambda *values: True,
            post_rollback_recheck=True)

    @unittest.skipUnless(getattr(os, "geteuid", lambda: -1)() == 0,
                         "the production SSH-01 client expects root-owned installed files")
    def test_ssh_server_and_e_d_complete_loopback_rollback(self):
        self.setup_ssh(fail_syntax=True)
        result = self.run_ssh_loopback()
        self.assertEqual((result["outcome"], result["rollback"]), ("failed", "verified"))
        self.assertFalse(self.destination.exists())
        self.assertEqual(result["post_rollback_report"]["results"][0]["status"], "vulnerable")
        self.assertEqual(self.history.load(result["execution_id"])["rollback"], "verified")
        self.evidence.append(dict(result=result, service_commands_stubbed=self.commands))

    @unittest.skipUnless(getattr(os, "geteuid", lambda: -1)() == 0,
                         "the production SSH-01 client expects root-owned installed files")
    def test_ssh_server_and_e_d_complete_loopback_success(self):
        self.setup_ssh()
        result = self.run_ssh_loopback()
        self.assertEqual(result["outcome"], "success")
        self.assertEqual(self.destination.read_text(encoding="utf-8"), EXPECTED_CONTENT)
        self.assertEqual(self.store.load("local-pilot", result["after_scan_id"]), result["after_report"])
        self.assertEqual(self.history.load(result["execution_id"])["outcome"], "success")
        self.evidence.append(dict(result=result, service_commands_stubbed=self.commands))

    def file_workflow(self, *, fail_after):
        directory = self.root / "dedicated"
        directory.mkdir(mode=0o700)
        path = directory / "sample"
        path.write_bytes(b"SecureOps dedicated temporary fixture\n")
        path.chmod(0o666)
        fs = LinuxPilotFile(str(directory), path.name)
        observed_modes = []

        def identify():
            with fs.open() as file:
                return file.snapshot()

        def item(status, snapshot):
            result = file_item(status, f"{snapshot.mode:04o}", path=fs.path)
            details = result["details"]["files"][0]
            details["actual"].update(uid=snapshot.uid, gid=snapshot.gid)
            details["expected"]["expected_uid"] = snapshot.uid
            return result

        def collect(target, os_name, check, phase):
            observed = identify()
            observed_modes.append(f"{observed.mode:04o}")
            status = ("error" if phase == "after" and fail_after else
                      "pass" if observed.mode == 0o644 else "vulnerable")
            return dict(target_id=target, os=os_name, check_id=check, exit_code=0,
                        execution_succeeded=True, scanned_at=datetime.now(timezone.utc).isoformat(),
                        stdout=json.dumps(item(status, observed)))

        original = identify()
        before = DiagnosisAggregator.from_results(
            [], [item("vulnerable", original)], target_id="file-pilot",
            os="ubuntu-24.04", schema_version="1.2").get_report()
        self.store.save(before)
        recheck = ReportStoreRecheck(self.store, CollectorReport(collect), reservations=self.reservations)
        backend = LiveFILE01Backend(
            filesystem=fs, target_id="file-pilot", os_name="ubuntu-24.04", policy_version="pilot-test",
            allowed_mode=0o644, reservations=self.reservations, recheck=recheck,
            history=self.history, verify_approval=lambda value: value.approval_id == "file-pilot")
        plan = backend.prepare(before)
        approval = Approval("file-pilot", "fixture", "file-pilot", plan.scan_id, plan.plan_id,
                            "2099-01-01T00:00:00Z", True)
        result = backend.run(before, plan, approval)
        final = identify()
        self.assertEqual(final, original if fail_after else replace(original, mode=0o644))
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), final.mode)
        self.assertEqual(self.history.load(result["execution_id"])["outcome"], result["outcome"])
        self.assertEqual(observed_modes, ["0644", "0666"] if fail_after else ["0644"])
        self.evidence.append(dict(real_filesystem=True, initial_mode="0666",
                                  observations=observed_modes, same_inode=original.inode == final.inode,
                                  same_sha256=original.content_sha256 == final.content_sha256,
                                  injected_diagnosis_error=fail_after, result=result))
        return result

    def test_file01_real_permission_change(self):
        self.assertEqual(self.file_workflow(fail_after=False)["outcome"], "success")

    def test_file01_real_permission_rollback_after_diagnosis_error(self):
        result = self.file_workflow(fail_after=True)
        self.assertEqual((result["outcome"], result["rollback"]), ("failed", "verified"))
        self.assertIsNotNone(result["post_rollback_scan_id"])
