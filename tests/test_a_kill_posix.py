"""A transport kill path on POSIX (timeout / stream over limit).

SimulatedPosixKillTests run everywhere: ``os``/``signal`` inside the transport
module are replaced by recording stand-ins, so no real signal is ever sent.
RealPosixKillTests run only on POSIX and kill a real local child group (no ssh).
"""
import os
import subprocess
import sys
import tempfile
import time
import types
import unittest
import uuid
from pathlib import Path

from integration import a_file01_cli as cli
from integration import a_ssh_transport as t

POLICY = "checks/system/policies/file_policy.ubuntu-24.04.json"
PREFLIGHT = {
    "d_source_sha": t.D_SOURCE_SHA,
    "c_source_sha": t.C_SOURCE_SHA,
    "d_source_verified": True,
    "c_files_verified": True,
    "vm_state_verified": True,
    "apt_state_verified": True,
}
SIGKILL = 9


class FakeOs:
    """Stand-in for ``os`` inside the transport: records killpg, never signals."""

    name = "posix"

    def __init__(self, pgid_of=None, own_pgrp=100, getpgid_error=None):
        self.pgid_of = pgid_of or {}
        self.own_pgrp = own_pgrp
        self.getpgid_error = getpgid_error
        self.killpg_calls = []

    def getpgid(self, pid):
        if self.getpgid_error:
            raise self.getpgid_error
        return self.pgid_of.get(pid, self.own_pgrp)

    def getpgrp(self):
        return self.own_pgrp

    def killpg(self, pgid, sig):
        self.killpg_calls.append((pgid, sig))


class Proc:
    def __init__(self, pid):
        self.pid = pid
        self.kill_calls = 0

    def kill(self):
        self.kill_calls += 1


class SimulatedPosixKillTests(unittest.TestCase):
    def setUp(self):
        self._saved = (t.os, t.signal)
        t.signal = types.SimpleNamespace(SIGKILL=SIGKILL)

    def tearDown(self):
        t.os, t.signal = self._saved

    def kill(self, pid, **fake):
        t.os = FakeOs(**fake)
        proc = Proc(pid)
        t._kill(proc, posix=True)
        return t.os.killpg_calls, proc.kill_calls

    def test_group_leader_child_gets_killpg(self):
        self.assertEqual(self.kill(4242, pgid_of={4242: 4242}), ([(4242, SIGKILL)], 0))

    def test_pid_zero_never_killpg(self):
        # killpg(0) would hit the caller's own group (fake processes use pid 0)
        self.assertEqual(self.kill(0), ([], 1))

    def test_pid_one_negative_and_non_int_never_killpg(self):
        for pid in (1, -1, None, "4242", True, 4242.0):
            with self.subTest(pid=pid):
                self.assertEqual(self.kill(pid, pgid_of={4242: 4242}), ([], 1))

    def test_not_group_leader_falls_back_to_kill(self):
        self.assertEqual(self.kill(4242, pgid_of={4242: 999}), ([], 1))

    def test_own_group_never_killpg(self):
        self.assertEqual(self.kill(100, pgid_of={100: 100}, own_pgrp=100), ([], 1))

    def test_getpgid_error_falls_back_to_kill(self):
        for err in (ProcessLookupError(), PermissionError()):
            with self.subTest(err=type(err).__name__):
                self.assertEqual(self.kill(4242, getpgid_error=err), ([], 1))

    def test_non_posix_uses_kill_only(self):
        t.os = FakeOs(pgid_of={4242: 4242})
        proc = Proc(4242)
        t._kill(proc, posix=False)
        self.assertEqual((t.os.killpg_calls, proc.kill_calls), ([], 1))

    def test_fake_timeout_run_on_posix_never_killpg(self):
        # Same path as the FILE-01 / b_read_v1 MOCK timeout on a Linux host
        t.os = FakeOs()
        seen = {}

        def popen(argv, **kwargs):
            seen.update(kwargs)
            return cli._FakeProc(hang=True)

        clock = cli._FakeClock()
        with tempfile.TemporaryDirectory() as tmp:
            ex = t.run_file01(execution_id=str(uuid.uuid4()), target_id="ubuntu-a",
                              ssh_alias="ubuntu-a",
                              remote_argv=t.fixed_remote_argv("ubuntu-a", POLICY),
                              preflight=dict(PREFLIGHT), popen=popen,
                              clock=clock.now, sleep=clock.sleep, record_dir=Path(tmp))
        self.assertIs(seen.get("start_new_session"), True)
        self.assertIs(ex["metadata"]["timeout"], True)
        self.assertEqual(t.os.killpg_calls, [])


@unittest.skipUnless(os.name == "posix", "real process groups need POSIX")
class RealPosixKillTests(unittest.TestCase):
    """Real child in its own session; it starts a grandchild. Both must die."""

    def run_child(self, code, **kw):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.pidfile = Path(self.tmp.name) / "grandchild.pid"
        full = ("import subprocess, sys, time\n"
                "g = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'])\n"
                f"open({str(self.pidfile)!r}, 'w').write(str(g.pid))\n" + code)
        procs = []

        def popen(argv, **kwargs):
            p = subprocess.Popen([sys.executable, "-c", full], **kwargs)
            procs.append(p)
            return p

        args = dict(execution_id=str(uuid.uuid4()), target_id="ubuntu-a", ssh_alias="ubuntu-a",
                    remote_argv=t.fixed_remote_argv("ubuntu-a", POLICY), preflight=dict(PREFLIGHT),
                    popen=popen, record_dir=Path(self.tmp.name))
        args.update(kw)
        before = os.getpgrp()
        ex = t.run_file01(**args)
        self.assertEqual(os.getpgrp(), before)  # the runner's own group survived
        return ex, procs[0]

    def assert_grandchild_dead(self):
        deadline = time.monotonic() + 5
        while not self.pidfile.exists() and time.monotonic() < deadline:
            time.sleep(0.05)
        gpid = int(self.pidfile.read_text())
        while time.monotonic() < deadline:
            try:
                os.kill(gpid, 0)
            except ProcessLookupError:
                return
            try:  # reaped by init or still a zombie of the killed child
                with open(f"/proc/{gpid}/stat") as fh:
                    if fh.read().split(")")[-1].split()[0] == "Z":
                        return
            except FileNotFoundError:
                return
            time.sleep(0.05)
        self.fail(f"grandchild {gpid} still alive")

    def test_real_timeout_kills_whole_group(self):
        t0 = time.monotonic()
        fast = lambda: (time.monotonic() - t0) * 100 if self.pidfile.exists() else 0.0
        ex, child = self.run_child("time.sleep(60)\n", clock=fast)
        self.assertIs(ex["metadata"]["timeout"], True)
        self.assertIsNotNone(child.poll())
        self.assert_grandchild_dead()

    def test_real_stdout_over_limit_kills_whole_group(self):
        ex, child = self.run_child("while True: sys.stdout.buffer.write(b'x' * 65536)\n")
        self.assertIs(ex["metadata"]["truncated"], True)
        self.assertIsNotNone(child.poll())
        self.assert_grandchild_dead()


if __name__ == "__main__":
    unittest.main()
