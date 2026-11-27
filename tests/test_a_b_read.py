"""MOCK tests for the A ``b_read_v1`` operation (no real ssh, no network).

The collector stdout below is a structural MOCK shaped like the B collector
output (PR #44): one UTF-8 JSON line with ``collector``, ``context_used`` and
``payloads``. A must pass it through as raw bytes without parsing it.
"""

import json
import tempfile
import unittest
import uuid
from pathlib import Path

from integration import a_file01_cli as cli
from integration import a_ssh_transport as t

B_PREFLIGHT = {
    "b_source_sha": t.B_SOURCE_SHA,
    "b_install_verified": True,
    "sudoers_verified": True,
    "vm_state_verified": True,
    "cold_backup_verified": True,
}
B_ARGV = ["/usr/bin/sudo", "-n", "/usr/local/sbin/secureops-b-read"]
B_REMOTE_COMMAND = "cd -- / && exec /usr/bin/sudo -n /usr/local/sbin/secureops-b-read"
MOCK_B_STDOUT = (json.dumps({
    "collector": {"name": "secureops-b-read", "version": "0.1-draft", "elapsed_ms": 812},
    "context_used": {"host": "192.0.2.10", "addr": "192.0.2.10"},
    "payloads": {"SSH-02": {"sshd_installed": True}, "ACC-01": {}, "ACC-02": {}},
}, ensure_ascii=False) + "\n").encode("utf-8")
META_KEYS = {"execution_succeeded", "timeout", "truncated", "exit_code",
             "stdout_bytes", "stderr_bytes", "limits", "preflight"}


class Recorder:
    def __init__(self, **spec):
        self.spec = spec
        self.calls = []

    def __call__(self, argv, **kwargs):
        self.calls.append((argv, kwargs))
        return cli._FakeProc(**self.spec)


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.runs = Path(self.tmp.name) / "runs"
        self.runs.mkdir()

    def tearDown(self):
        self.tmp.cleanup()

    def run_b(self, popen, **kw):
        args = dict(execution_id=str(uuid.uuid4()), target_id="ubuntu-a", ssh_alias="ubuntu-a",
                    remote_argv=list(B_ARGV), preflight=dict(B_PREFLIGHT),
                    popen=popen, record_dir=self.runs)
        args.update(kw)
        return args["execution_id"], t.run_b_read(**args)

    def a_meta(self, execution_id):
        return json.loads((self.runs / execution_id / "a_meta.json").read_text(encoding="utf-8"))


class RemoteCommandTests(Base):
    def test_exact_remote_command_and_ssh_options(self):
        rec = Recorder(stdout=MOCK_B_STDOUT)
        self.run_b(rec)
        self.assertEqual(len(rec.calls), 1)
        argv, kwargs = rec.calls[0]
        self.assertEqual(argv[-3:], ["--", "ubuntu-a", B_REMOTE_COMMAND])
        for opt in ("BatchMode=yes", "StrictHostKeyChecking=yes", "ConnectTimeout=10",
                    "ConnectionAttempts=1", "RequestTTY=no", "ForwardAgent=no"):
            self.assertIn(opt, argv)
        self.assertIsNotNone(kwargs.get("stdin"))

    def test_command_matches_b_collector_docstring(self):
        self.assertEqual(t.build_remote_command("/", list(t.B_READ_REMOTE_ARGV)), B_REMOTE_COMMAND)


class ShapeTests(Base):
    def test_ok_execution_shape_same_as_file01_contract(self):
        eid, ex = self.run_b(Recorder(stdout=MOCK_B_STDOUT))
        self.assertEqual(set(ex), {"execution_id", "target_id", "operation", "stdout", "stderr", "metadata"})
        self.assertEqual((ex["execution_id"], ex["target_id"], ex["operation"]), (eid, "ubuntu-a", "b_read_v1"))
        self.assertEqual(ex["stdout"], MOCK_B_STDOUT)
        self.assertEqual(ex["stderr"], b"")
        m = ex["metadata"]
        self.assertEqual(set(m), META_KEYS)
        self.assertEqual((m["execution_succeeded"], m["timeout"], m["truncated"], m["exit_code"]),
                         (True, False, False, 0))
        self.assertEqual(m["preflight"], B_PREFLIGHT)
        self.assertEqual(m["limits"], t.LIMITS)
        meta = self.a_meta(eid)
        self.assertEqual((meta["operation"], meta["remote_workdir"], meta["remote_argv"], meta["retries"]),
                         ("b_read_v1", "/", B_ARGV, 0))
        self.assertEqual((self.runs / eid / "stdout.bin").read_bytes(), MOCK_B_STDOUT)

    def test_stdout_is_not_parsed(self):
        raw = b"not json \xff\n"
        _, ex = self.run_b(Recorder(stdout=raw))
        self.assertEqual(ex["stdout"], raw)
        self.assertIs(ex["metadata"]["execution_succeeded"], True)


class BExitCodeTests(Base):
    def test_sudo_refused_exit1_with_stderr(self):
        err = b"sudo: a password is required\n"
        eid, ex = self.run_b(Recorder(stderr=err, returncode=1))
        m = ex["metadata"]
        self.assertEqual((m["execution_succeeded"], m["exit_code"]), (False, 1))
        self.assertEqual(ex["stderr"], err)
        self.assertEqual(self.a_meta(eid)["a_reason"], "remote_nonzero")

    def test_b_error_codes_keep_stdout_and_fail(self):
        for code, reason in ((1, "unexpected error"), (2, "arguments not allowed"),
                             (3, "output too large"), (4, "config invalid")):
            with self.subTest(code=code):
                out = (json.dumps({"collector": {"name": "secureops-b-read"}, "error": reason}) + "\n").encode()
                _, ex = self.run_b(Recorder(stdout=out, returncode=code))
                self.assertEqual((ex["metadata"]["execution_succeeded"], ex["metadata"]["exit_code"]),
                                 (False, code))
                self.assertEqual(ex["stdout"], out)
                self.assertEqual(ex["stderr"], b"")

    def test_exit_255_is_ssh_error(self):
        eid, ex = self.run_b(Recorder(stderr=b"u@h: Permission denied (publickey).\r\n", returncode=255))
        self.assertIs(ex["metadata"]["execution_succeeded"], False)
        self.assertEqual(self.a_meta(eid)["a_reason"], "auth_failed")

    def test_stderr_with_exit0_is_passed_for_d_stop(self):
        _, ex = self.run_b(Recorder(stdout=MOCK_B_STDOUT, stderr=b"sudo: unable to resolve host\n"))
        self.assertIs(ex["metadata"]["execution_succeeded"], True)
        self.assertGreater(ex["metadata"]["stderr_bytes"], 0)


class LimitTests(Base):
    def test_timeout(self):
        clock = cli._FakeClock()
        eid, ex = self.run_b(Recorder(hang=True), clock=clock.now, sleep=clock.sleep)
        m = ex["metadata"]
        self.assertEqual((m["timeout"], m["execution_succeeded"], m["exit_code"]), (True, False, None))
        self.assertTrue(self.a_meta(eid)["killed"])

    def test_stdout_over_limit(self):
        eid, ex = self.run_b(Recorder(stdout=b"x" * (t.LIMITS["stdout_max_bytes"] + 1)))
        self.assertEqual((ex["metadata"]["truncated"], ex["metadata"]["execution_succeeded"]), (True, False))
        self.assertEqual(self.a_meta(eid)["a_reason"], "stdout_over")


class GateTests(Base):
    def assert_refused(self, error, **kw):
        rec = Recorder(stdout=MOCK_B_STDOUT)
        with self.assertRaises(ValueError) as cm:
            self.run_b(rec, **kw)
        self.assertEqual(str(cm.exception), error)
        self.assertEqual(rec.calls, [])
        self.assertEqual(list(self.runs.iterdir()), [])

    def test_target_not_allowed(self):
        for target in ("rocky-b", "", None, [], {}):
            with self.subTest(target=target):
                self.assert_refused("target_not_allowed", target_id=target)

    def test_alias_not_allowed(self):
        self.assert_refused("ssh_alias_not_allowed", ssh_alias="rocky-b")

    def test_argv_must_be_exact(self):
        for argv in (B_ARGV + ["x"], B_ARGV[1:], ["sudo", "-n", "/usr/local/sbin/secureops-b-read"],
                     "/usr/bin/sudo -n /usr/local/sbin/secureops-b-read", None):
            with self.subTest(argv=argv):
                self.assert_refused("remote_argv_not_allowed", remote_argv=argv)

    def test_file01_argv_refused_for_b(self):
        argv = t.fixed_remote_argv("ubuntu-a", t.TARGETS["ubuntu-a"]["policy"])
        self.assert_refused("remote_argv_not_allowed", remote_argv=argv)

    def test_preflight_gate(self):
        self.assert_refused("preflight_object_required", preflight=None)
        self.assert_refused("preflight_b_source_sha_mismatch", preflight=dict(B_PREFLIGHT, b_source_sha="0" * 40))
        for key in t.B_PREFLIGHT_FLAGS:
            with self.subTest(key=key):
                self.assert_refused("preflight_flag_not_true:" + key, preflight=dict(B_PREFLIGHT, **{key: "true"}))

    def test_file01_preflight_not_accepted(self):
        file01 = {"d_source_sha": t.D_SOURCE_SHA, "c_source_sha": t.C_SOURCE_SHA,
                  "d_source_verified": True, "c_files_verified": True,
                  "vm_state_verified": True, "apt_state_verified": True}
        self.assert_refused("preflight_b_source_sha_mismatch", preflight=file01)

    def test_execution_id_gate_and_duplicate(self):
        self.assert_refused("execution_id_not_uuid", execution_id="x")
        eid = str(uuid.uuid4())
        self.run_b(Recorder(stdout=MOCK_B_STDOUT), execution_id=eid)
        with self.assertRaises(ValueError):
            self.run_b(Recorder(stdout=MOCK_B_STDOUT), execution_id=eid)


class TrustedContextTests(unittest.TestCase):
    def test_ubuntu_a_fixed_values(self):
        self.assertEqual(t.b_read_trusted_context("ubuntu-a"),
                         {"host": "10.40.0.10", "addr": "10.40.0.10", "os_id": "ubuntu", "os_version": "24.04"})

    def test_returns_copy_and_rejects_unknown(self):
        ctx = t.b_read_trusted_context("ubuntu-a")
        ctx["host"] = "x"
        self.assertEqual(t.b_read_trusted_context("ubuntu-a")["host"], "10.40.0.10")
        for target in ("rocky-b", None, []):
            with self.subTest(target=target), self.assertRaises(ValueError):
                t.b_read_trusted_context(target)

    def test_context_not_in_execution_or_ssh(self):
        rec = Recorder(stdout=MOCK_B_STDOUT)
        ex = t.run_b_read(execution_id=str(uuid.uuid4()), target_id="ubuntu-a", ssh_alias="ubuntu-a",
                          remote_argv=list(B_ARGV), preflight=dict(B_PREFLIGHT), popen=rec)
        self.assertNotIn("trusted_context", ex)
        self.assertNotIn("10.40.0.10", " ".join(rec.calls[0][0]))


class StopReasonTests(Base):
    def test_ok_execution_passes(self):
        _, ex = self.run_b(Recorder(stdout=MOCK_B_STDOUT))
        self.assertIsNone(t.b_read_stop_reason(ex))

    def test_real_failures_map_to_stop(self):
        clock = cli._FakeClock()
        cases = [
            (dict(stdout=MOCK_B_STDOUT, stderr=b"sudo: unable to resolve host\n"), {}, "stderr_not_empty"),
            (dict(stderr=b"sudo: a password is required\n", returncode=1), {}, "execution_failed"),
            (dict(stdout=b'{"error": "config invalid"}\n', returncode=4), {}, "execution_failed"),
            (dict(hang=True), dict(clock=clock.now, sleep=clock.sleep), "timeout"),
            (dict(stdout=b"x" * (t.LIMITS["stdout_max_bytes"] + 1)), {}, "truncated"),
        ]
        for spec, kw, reason in cases:
            with self.subTest(reason=reason):
                _, ex = self.run_b(Recorder(**spec), **kw)
                self.assertEqual(t.b_read_stop_reason(ex), reason)

    def test_tampered_or_foreign_execution(self):
        _, ok = self.run_b(Recorder(stdout=MOCK_B_STDOUT))
        bad = [
            (None, "execution_not_dict"),
            (dict(ok, operation="file01_v12"), "operation_mismatch"),
            (dict(ok, metadata=None), "metadata_missing"),
            (dict(ok, metadata=dict(ok["metadata"], exit_code=None)), "exit_code_nonzero"),
            (dict(ok, metadata=dict(ok["metadata"], exit_code=True)), "exit_code_nonzero"),
            (dict(ok, stdout="text"), "streams_not_bytes"),
        ]
        for ex, reason in bad:
            with self.subTest(reason=reason):
                self.assertEqual(t.b_read_stop_reason(ex), reason)


class File01UnchangedTests(unittest.TestCase):
    def test_file01_still_refuses_b_argv(self):
        pre = {"d_source_sha": t.D_SOURCE_SHA, "c_source_sha": t.C_SOURCE_SHA,
               "d_source_verified": True, "c_files_verified": True,
               "vm_state_verified": True, "apt_state_verified": True}
        with self.assertRaises(ValueError) as cm:
            t.run_file01(execution_id=str(uuid.uuid4()), target_id="ubuntu-a", ssh_alias="ubuntu-a",
                         remote_argv=list(B_ARGV), preflight=pre, popen=Recorder())
        self.assertEqual(str(cm.exception), "remote_argv_not_allowed")

    def test_operation_names(self):
        self.assertEqual((t.OPERATION, t.B_READ_OPERATION), ("file01_v12", "b_read_v1"))


if __name__ == "__main__":
    unittest.main()
