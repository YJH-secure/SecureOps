"""Opt-in FILE-01 mode-only remediation for one approved Ubuntu pilot file."""

from contextlib import contextmanager
from copy import deepcopy
from dataclasses import asdict, dataclass, replace
from datetime import datetime, timezone
import errno
from hashlib import sha256
import os
from pathlib import PurePosixPath
import re
import stat
import sys
from uuid import uuid4

from .contract import timestamp, validate_report
from .engine import digest
from .live_ssh01 import save_live_history
from .policies import REMEDIATION_POLICIES


@dataclass(frozen=True)
class FileSnapshot:
    device: int
    inode: int
    uid: int
    gid: int
    mode: int
    content_sha256: str


@dataclass(frozen=True)
class FilePlan:
    target_id: str
    os: str
    scan_id: str
    source_digest: str
    policy_version: str
    path: str
    snapshot: FileSnapshot
    mode: int
    check_id: str = "FILE-01"

    @property
    def plan_id(self):
        return digest(asdict(self))


def _permission(report, path):
    row = next(r for r in report["results"] if r["check_id"] == "FILE-01")
    files = [f for f in row["details"]["files"] if f["path"] == path]
    if len(files) != 1:
        raise ValueError("FILE-01 report must contain exactly one matching file")
    file = files[0]
    modes = [c for c in file["checks"] if c["name"] == "permissions"]
    if len(modes) != 1:
        raise ValueError("FILE-01 report lacks unambiguous permission evidence")
    return row, file, modes[0]


class LinuxPilotFile:
    """Resolve one trusted directory without following links and pin the inode.

    This adapter needs a dedicated pilot directory controlled by the operating
    account or root and an approved launch principal. Permission changes and
    recovery affect only the opened descriptor.
    """

    def __init__(self, directory, filename):
        self.directory = PurePosixPath(directory)
        if (not self.directory.is_absolute() or self.directory.anchor != "/"
                or ".." in self.directory.parts or len(self.directory.parts) < 3
                or self.directory.parts[1] == "etc"
                or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*", filename)):
            raise ValueError("approved isolated pilot directory and filename required")
        self.filename = filename
        self.path = str(self.directory / filename)

    @contextmanager
    def open(self):
        if sys.platform != "linux":
            raise PermissionError("FILE-01 filesystem adapter requires Linux")
        flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
        directory = os.open("/", flags)
        try:
            for part in self.directory.parts[1:]:
                child = os.open(part, flags, dir_fd=directory)
                os.close(directory)
                directory = child
                info = os.fstat(directory)
                if info.st_uid not in {0, os.geteuid()} or stat.S_IMODE(info.st_mode) & 0o022:
                    raise PermissionError("untrusted FILE-01 ancestor")
            fd = os.open(self.filename, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
                         dir_fd=directory)
            try:
                yield _OpenedFile(directory, self.filename, fd)
            finally:
                os.close(fd)
        finally:
            os.close(directory)


class _OpenedFile:
    def __init__(self, directory, name, fd):
        self.directory, self.name, self.fd = directory, name, fd

    def snapshot(self):
        info = os.fstat(self.fd)
        named = os.stat(self.name, dir_fd=self.directory, follow_symlinks=False)
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
                or (named.st_dev, named.st_ino) != (info.st_dev, info.st_ino)):
            raise PermissionError("FILE-01 file identity changed or unsupported")
        try:
            os.getxattr(self.fd, "system.posix_acl_access")
        except OSError as exc:
            if exc.errno != errno.ENODATA:
                raise
        else:
            raise PermissionError("extended ACL is outside FILE-01 pilot policy")
        limit = 1024 * 1024
        content = os.pread(self.fd, limit + 1, 0)
        # Reading the file can advance atime. Compare modification and
        # identity fields, including nanosecond precision, after the read.
        later = os.stat(self.name, dir_fd=self.directory, follow_symlinks=False)
        keys = ("st_dev", "st_ino", "st_uid", "st_gid", "st_mode", "st_nlink",
                "st_size", "st_mtime_ns", "st_ctime_ns")
        if len(content) > limit or any(getattr(later, key) != getattr(info, key) for key in keys):
            raise ValueError("FILE-01 file changed during capture or exceeds pilot limit")
        return FileSnapshot(info.st_dev, info.st_ino, info.st_uid, info.st_gid,
                            stat.S_IMODE(info.st_mode), sha256(content).hexdigest())

    def set_mode(self, expected, new_mode):
        if self.snapshot() != expected:
            raise PermissionError("FILE-01 state changed before chmod")
        os.fchmod(self.fd, new_mode)
        os.fsync(self.fd)
        if self.snapshot() != replace(expected, mode=new_mode):
            raise PermissionError("FILE-01 mode change could not be verified")


class LiveFILE01Backend:
    """Reuse D reporting and E reservation/history without entering MOCK."""

    def __init__(self, *, filesystem, target_id, os_name, policy_version,
                 allowed_mode, reservations, recheck, history, verify_approval):
        if (os_name not in REMEDIATION_POLICIES["FILE-01"].supported_os
                or type(allowed_mode) is not int or not 0 <= allowed_mode <= 0o777
                or not policy_version or filesystem.path in {"/etc/passwd", "/etc/shadow"}):
            raise PermissionError("unapproved FILE-01 pilot policy")
        self.filesystem = filesystem
        self.target_id, self.os_name = target_id, os_name
        self.policy_version, self.allowed_mode = policy_version, allowed_mode
        self.reservations, self.recheck, self.history = reservations, recheck, history
        self.verify_approval = verify_approval

    def _plan(self, report, snapshot):
        validate_report(report)
        if (report["schema_version"], report["target_id"], report["os"]) != (
                "1.2", self.target_id, self.os_name):
            raise PermissionError("FILE-01 report scope mismatch")
        row, file, permission = _permission(report, self.filesystem.path)
        criteria = file["expected"]
        mode = self.allowed_mode
        if (row["status"] not in {"vulnerable", "needs_review"}
                or row["details"]["policy_version"] != self.policy_version
                or criteria["approval_status"] != "approved"
                or criteria["allowed_permission_bits"] != f"{mode:04o}"
                or permission["status"] != "vulnerable"
                or permission["actual"] != f"{snapshot.mode:04o}"
                or criteria["expected_uid"] != snapshot.uid
                or file["actual"]["uid"] != snapshot.uid or file["actual"]["gid"] != snapshot.gid
                or snapshot.mode & ~0o777 or not snapshot.mode & ~mode):
            raise PermissionError("FILE-01 report and trusted file state do not authorize action")
        return FilePlan(self.target_id, self.os_name, report["scan_id"], digest(report),
                        self.policy_version, self.filesystem.path, snapshot, snapshot.mode & mode)

    def prepare(self, report):
        report = deepcopy(report)
        self.recheck.verify_before(report)
        with self.filesystem.open() as file:
            return self._plan(report, file.snapshot())

    def run(self, report, plan, approval, *, now=None):
        from .engine import Remediator

        report = deepcopy(report)
        self.recheck.verify_before(report)
        started = datetime.now(timezone.utc)
        now = started if now is None else now
        if now.utcoffset() is None:
            raise ValueError("timezone-aware clock required")
        guard = Remediator(allowed_targets={self.target_id}, allowed_checks={"FILE-01"},
                           verify_approval=self.verify_approval)
        if type(plan) is not FilePlan or guard._approval_rejection(approval, plan, now):
            raise PermissionError("FILE-01 approval or plan rejected")
        with self.filesystem.open() as file:
            before = file.snapshot()
            if plan != self._plan(report, before):
                raise PermissionError("FILE-01 approved snapshot changed")
            execution = str(uuid4())
            context = dict(execution_id=execution, target_id=plan.target_id, check_id=plan.check_id,
                           plan_id=plan.plan_id, approval_id=approval.approval_id,
                           before_scan_id=plan.scan_id, snapshot_digest=digest(asdict(before)),
                           os=plan.os)
            saved_backup = dict(context, backup_snapshot=asdict(before), policy_path=plan.path)
            if self.reservations.reserve(saved_backup) != execution:
                raise RuntimeError("FILE-01 durable reservation was not confirmed")
            result = dict(context, schema_version="1.0", diagnosis_schema_version="1.2",
                          mode="live", outcome="failed", action_status="not_started",
                          approval={"approval_id": approval.approval_id},
                          rollback="not_needed", restore_status="not_attempted",
                          final_security_status=None, final_security_verified=False,
                          after_scan_id=None, post_rollback_scan_id=None, recheck_attempts=[],
                          history_status="not_attempted", started_at=started.isoformat())
            applied = replace(before, mode=plan.mode)
            # Mode-only backup is the original immutable descriptor snapshot.
            result.update(backup="success", backup_id=execution)
            stage = "apply"
            try:
                file.set_mode(before, plan.mode)
                result["action_status"] = "success"
                stage = "after"
                observed = self._diagnose(report, plan, result, "after")
                row, _, perm = _permission(observed, plan.path)
                if (perm["status"] != "pass" or perm["actual"] != f"{plan.mode:04o}"
                        or row["status"] == "error" or file.snapshot() != applied):
                    raise ValueError("FILE-01 improvement not verified")
                result.update(outcome="success", permission_improved=True,
                              final_security_status=row["status"],
                              final_security_verified=row["status"] == "pass")
            except Exception as exc:
                result.update(failed_stage=stage, failure_reason=type(exc).__name__)
                if stage == "apply":
                    result["action_status"] = "unconfirmed"
                try:
                    current = file.snapshot()
                    if current == applied:
                        file.set_mode(applied, before.mode)
                    elif current != before:
                        raise PermissionError("unexpected FILE-01 state during rollback")
                    result.update(restore_status="verified", rollback="verified")
                except Exception as restore_error:
                    result.update(restore_status="failed", rollback="failed",
                                  rollback_failure_reason=type(restore_error).__name__)
                if result["rollback"] == "verified":
                    try:
                        post = self._diagnose(report, plan, result, "post_rollback")
                        row, _, perm = _permission(post, plan.path)
                        if (perm["status"] != "vulnerable" or perm["actual"] != f"{before.mode:04o}"
                                or file.snapshot() != before):
                            raise ValueError("FILE-01 recovery diagnosis differs")
                        result.update(final_security_status=row["status"],
                                      final_security_verified=row["status"] == "vulnerable")
                    except Exception as recheck_error:
                        result["post_rollback_recheck_error"] = type(recheck_error).__name__
            result["finished_at"] = datetime.now(timezone.utc).isoformat()
            try:
                self.reservations.finish(execution, result)
                result["reservation_status"] = "finished"
            except Exception:
                result["reservation_status"] = "finish_failed"
            return save_live_history(self.history, result)

    def _diagnose(self, before, plan, result, phase):
        attempt = {"phase": phase, "execution_id": result["execution_id"],
                   "target_id": plan.target_id, "check_id": plan.check_id,
                   "scan_id": None, "save_status": "not_attempted",
                   "load_status": "not_attempted", "report_verified": False}
        attempt["not_before"] = max(
            [before["scanned_at"]] + [row["scanned_at"] for row in result["recheck_attempts"]
                                     if row.get("scanned_at")], key=timestamp)
        result["recheck_attempts"].append(attempt)
        try:
            observation = self.recheck.recheck(before, phase, result["execution_id"], plan, attempt)
            if not observation.report_verified:
                raise ValueError("FILE-01 report not verified")
            attempt["report_verified"] = True
            return observation.report
        finally:
            result["after_scan_id" if phase == "after" else "post_rollback_scan_id"] = attempt["scan_id"]
