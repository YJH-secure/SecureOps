"""Single-request SSH-01 subsystem. Deployment requires an approved forced command."""

from contextlib import ExitStack
from dataclasses import asdict, fields
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
from tempfile import NamedTemporaryFile
from uuid import UUID

from .contract import timestamp
from .live_ssh01 import (APPROVED_SOURCE, DESTINATION, EXPECTED_CONTENT, ApprovalBinding,
                         SSHOperation, SSHOperationRequest, TargetSnapshot)
from .ssh01_transport import _unique_fields

CONTENT_SHA = hashlib.sha256(EXPECTED_CONTENT.encode()).hexdigest()
MAX_REQUEST = 8192


class Rejected(PermissionError):
    """The current request was stopped before a potentially mutating action."""


class SSH01Server:
    """Linux executor for the absent-drop-in pilot, with one writer per target."""

    def __init__(self, target_id, os_name, *, source, destination, approvals, journal,
                 owner=0, runner=subprocess.run):
        if sys.platform != "linux" or os_name not in {"ubuntu-24.04", "ubuntu-24.04.5"}:
            raise ValueError("Ubuntu SSH-01 pilot required")
        self.target_id, self.os_name = target_id, os_name
        self.owner, self.runner = owner, runner
        paths = tuple(Path(path) for path in (source, destination, approvals, journal))
        self.source, self.destination, self.approvals, self.journal = paths
        for path in (self.source.parent, self.destination.parent, self.approvals, self.journal):
            self._directory(path)
        if any(path.stat().st_mode & 0o077 for path in (self.approvals, self.journal)):
            raise ValueError("approval and journal directories must be private")

    def _directory(self, path):
        if not path.is_absolute() or path.resolve(strict=True) != path:
            raise ValueError("absolute non-symlink directory required")
        for ancestor in (path, *path.parents):
            info = ancestor.lstat()
            if not stat.S_ISDIR(info.st_mode) or info.st_uid not in {0, self.owner} or info.st_mode & 0o022:
                raise ValueError("untrusted directory ancestor")

    def _read(self, path, limit):
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as stream:
            before = os.fstat(stream.fileno())
            if (not stat.S_ISREG(before.st_mode) or before.st_nlink != 1
                    or before.st_uid != self.owner or before.st_mode & 0o022):
                raise Rejected("untrusted file")
            payload = stream.read(limit + 1)
            after = path.lstat()
            keys = ("st_dev", "st_ino", "st_uid", "st_gid", "st_mode", "st_nlink",
                    "st_size", "st_mtime_ns", "st_ctime_ns")
            if len(payload) > limit or any(getattr(after, k) != getattr(before, k) for k in keys):
                raise Rejected("file changed or exceeded size bound")
            return payload, before

    def _json(self, path):
        raw, info = self._read(path, MAX_REQUEST)
        if info.st_mode & 0o077:
            raise Rejected("approval or journal file is not private")
        return json.loads(raw, object_pairs_hook=_unique_fields)

    @staticmethod
    def _sync(path):
        fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)

    def _publish(self, path, payload, *, replace=False):
        with NamedTemporaryFile(dir=path.parent, prefix=".ssh01-", delete=False) as stream:
            temporary = Path(stream.name)
            try:
                stream.write(payload)
                stream.flush()
                os.fsync(stream.fileno())
                if replace:
                    os.replace(temporary, path)
                else:
                    os.link(temporary, path, follow_symlinks=False)
                temporary.unlink(missing_ok=True)
                self._sync(path.parent)
            finally:
                temporary.unlink(missing_ok=True)

    def _write(self, path, value, *, replace=False):
        self._publish(path, json.dumps(value, allow_nan=False).encode(), replace=replace)

    def _snapshot(self):
        identity = (self.target_id, self.os_name, DESTINATION)
        try:
            payload, info = self._read(self.destination, 4096)
        except FileNotFoundError:
            return TargetSnapshot(*identity, False, None, None, None, None, None, None)
        return TargetSnapshot(*identity, True, info.st_ino, info.st_dev, info.st_uid, info.st_gid,
                              stat.S_IMODE(info.st_mode), hashlib.sha256(payload).hexdigest())

    def _approval(self, request):
        name = hashlib.sha256(request["approval_id"].encode()).hexdigest() + ".json"
        raw, info = self._read(self.approvals / name, MAX_REQUEST)
        if info.st_mode & 0o077:
            raise Rejected("approval or journal file is not private")
        file_sha256 = hashlib.sha256(raw).hexdigest()
        if request.get("approval_file_sha256") != file_sha256:
            raise Rejected("approval file SHA-256 mismatch")
        approval = json.loads(raw, object_pairs_hook=_unique_fields)
        if (not isinstance(approval, dict)
                or set(approval) != {"approved", "independent_recovery_verified", "expires_at", "binding"}
                or approval["approved"] is not True
                or approval["independent_recovery_verified"] is not True
                or not isinstance(approval["expires_at"], str)
                or not isinstance(approval["binding"], dict)):
            raise Rejected("approval record shape mismatch")
        binding = approval["binding"]
        expected = {key: request[key] for key in ("target_id", "os", "approval_id", "plan_id",
                                                   "before_scan_id")}
        expected.update(check_id="SSH-01", destination=DESTINATION, approved_source=APPROVED_SOURCE,
                        approved_content_sha256=CONTENT_SHA)
        if (set(binding) != {f.name for f in fields(ApprovalBinding)}
                or any(binding[key] != value for key, value in expected.items())
                or not isinstance(binding.get("snapshot_digest"), str)
                or not re.fullmatch(r"[0-9a-f]{64}", binding["snapshot_digest"])):
            raise Rejected("approval binding mismatch")
        expiry = timestamp(approval["expires_at"])
        return expiry, binding, file_sha256, approval["expires_at"]

    def handle(self, request):
        import fcntl

        operation = request["operation"]
        if (set(request) != {f.name for f in fields(SSHOperationRequest)}
                or (request["target_id"], request["os"], request["path"])
                != (self.target_id, self.os_name, DESTINATION)):
            raise Rejected("target or request shape mismatch")
        with ExitStack() as stack:
            fd = os.open(self.journal / ".lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
            lock = stack.enter_context(os.fdopen(fd, "rb"))
            info = os.fstat(lock.fileno())
            if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
                    or info.st_uid != self.owner or info.st_mode & 0o077):
                raise Rejected("untrusted journal lock")
            fcntl.flock(lock, fcntl.LOCK_EX)
            if operation == "inspect":
                return {"snapshot": asdict(self._snapshot()), "approval_file_sha256": None}
            execution = request["execution_id"]
            if str(UUID(execution)) != execution or not all(
                isinstance(request[key], str) and 0 < len(request[key]) <= 128
                for key in ("approval_id", "plan_id", "before_scan_id")
            ):
                raise Rejected("invalid execution binding")
            path = self.journal / (execution + ".json")
            if operation == "backup":
                expiry, binding, approval_file_sha256, expiry_text = self._approval(request)
                fresh = datetime.now(timezone.utc) < expiry
                if not fresh:
                    raise Rejected("approval expired")
                snapshot = self._snapshot()
                source, _ = self._read(self.source, len(EXPECTED_CONTENT))
                if (snapshot.exists or snapshot.digest != binding["snapshot_digest"]
                        or source != EXPECTED_CONTENT.encode()):
                    raise Rejected("approved source or absent baseline mismatch")
                # Preserve the verified absent baseline. This pilot cannot back
                # up and replace an existing config file under its allowlist.
                record = {"binding": binding, "snapshot": asdict(snapshot), "state": "backed_up",
                          "approval_file_sha256": approval_file_sha256,
                          "approval_expires_at": expiry_text}
                approval_name = hashlib.sha256(binding["approval_id"].encode()).hexdigest()
                try:
                    self._write(self.journal / ("approval-" + approval_name + ".json"), record)
                    plan_name = hashlib.sha256(binding["plan_id"].encode()).hexdigest()
                    self._write(self.journal / ("plan-" + plan_name + ".json"), record)
                except FileExistsError:
                    raise Rejected("approval or plan is already consumed") from None
                self._write(path, record)
                return {"backup_ref": execution, "snapshot": asdict(snapshot),
                        "approval_file_sha256": approval_file_sha256}
            record = self._json(path)
            binding = record["binding"]
            approval_file_sha256 = record["approval_file_sha256"]
            if (request.get("approval_file_sha256") != approval_file_sha256
                    or (binding["target_id"], binding["os"], binding["approval_id"],
                        binding["plan_id"], binding["before_scan_id"]) !=
                       (request["target_id"], request["os"], request["approval_id"],
                        request["plan_id"], request["before_scan_id"])):
                raise Rejected("execution binding mismatch")
            recovering = (operation == "remove_installed_dropin"
                          or record["state"] in {"removed", "restore_validated", "restored"})
            if recovering:
                # Keep the pinned approval digest for audit, but do not let a
                # changed/expired approval artifact block an already required restore.
                expiry = timestamp(record["approval_expires_at"])
                fresh = datetime.now(timezone.utc) < expiry
            else:
                expiry, current_binding, current_sha, _expiry_text = self._approval(request)
                if current_binding != binding or current_sha != approval_file_sha256:
                    raise Rejected("approval changed during execution")
                fresh = datetime.now(timezone.utc) < expiry
            return dict(self._advance(operation, request, path, record, fresh),
                        approval_file_sha256=approval_file_sha256)

    def _advance(self, operation, request, path, record, fresh):
        state = record["state"]
        original = TargetSnapshot(**record["snapshot"])
        installed = TargetSnapshot(**record["installed"]) if "installed" in record else None
        current = self._snapshot()
        if operation in {SSHOperation.INSTALL_APPROVED_DROPIN, SSHOperation.REMOVE_INSTALLED_DROPIN}:
            if request["backup_ref"] != request["execution_id"] or request["expected_sha256"] != CONTENT_SHA:
                raise Rejected("backup or digest mismatch")
            snapshot = request["expected_snapshot"]
            if snapshot is None or TargetSnapshot(**snapshot) != current:
                raise Rejected("conditional file identity mismatch")
        if operation == SSHOperation.INSTALL_APPROVED_DROPIN:
            if not fresh or state != "backed_up" or current != original or request["source_path"] != APPROVED_SOURCE:
                raise Rejected("install requires an approved absent baseline")
            source, _ = self._read(self.source, len(EXPECTED_CONTENT))
            if source != EXPECTED_CONTENT.encode():
                raise Rejected("approved source digest changed")
            self._write(path, dict(record, state="uncertain"), replace=True)
            self._publish(self.destination, source)
            result = self._snapshot()
            if not result.exists or result.content_sha256 != CONTENT_SHA or result.mode != 0o600:
                raise RuntimeError("installation could not be verified")
            self._write(path, dict(record, state="installed", installed=asdict(result)), replace=True)
            return {"snapshot": asdict(result)}
        if operation == SSHOperation.REMOVE_INSTALLED_DROPIN:
            if state not in {"installed", "validated", "reloaded"} or current != installed:
                raise Rejected("rollback requires this execution's installed inode")
            self._write(path, dict(record, state="uncertain"), replace=True)
            if self._snapshot() != installed:
                raise RuntimeError("installation identity changed before removal")
            self.destination.unlink()
            self._sync(self.destination.parent)
            if self._snapshot() != original:
                raise RuntimeError("restored absence could not be verified")
            self._write(path, dict(record, state="removed"), replace=True)
            return {}
        applying = state in {"installed", "validated", "reloaded"}
        if applying and not fresh:
            raise Rejected("approval expired during application")
        if current != (installed if applying else original):
            raise Rejected("configuration drift before service operation")
        if operation == SSHOperation.SSHD_CONFIG_TEST and state in {"installed", "removed"}:
            self._command(("/usr/sbin/sshd", "-t"), can_mutate=False)
            next_state = "validated" if applying else "restore_validated"
        elif operation == SSHOperation.RELOAD_SSH and state in {"validated", "restore_validated"}:
            self._write(path, dict(record, state="uncertain"), replace=True)
            self._command(("/usr/bin/systemctl", "reload", "ssh"), can_mutate=True)
            next_state = "reloaded" if applying else "restored"
        elif operation == SSHOperation.VERIFY_SSH_SERVICE and state in {"reloaded", "restored"}:
            self._command(("/usr/bin/systemctl", "is-active", "--quiet", "ssh"), can_mutate=False)
            return {}
        else:
            raise Rejected("unsupported operation or execution order")
        self._write(path, dict(record, state=next_state), replace=True)
        return {}

    def _command(self, argv, *, can_mutate):
        response = self.runner(argv, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                               stderr=subprocess.DEVNULL, timeout=12, check=False,
                               env={"PATH": "/usr/sbin:/usr/bin", "LC_ALL": "C"})
        if response.returncode:
            if can_mutate:
                raise RuntimeError("service operation result uncertain")
            raise Rejected("SSH verification failed")


def respond(server, raw):
    request = json.loads(raw, object_pairs_hook=_unique_fields)
    reply = {key: request[key] for key in ("execution_id", "approval_id", "target_id", "os",
                                          "operation", "plan_id")}
    try:
        payload = server.handle(request)
    except Rejected:
        reply["status"] = "rejected_without_effect"
    except Exception:
        # Never echo filesystem paths, approval contents or command output.
        reply["status"] = "uncertain"
    else:
        reply.update(payload, status="completed")
    return json.dumps(reply, allow_nan=False).encode()


def main():
    # Provide exactly one target ID using a root-reviewed launcher. No
    # deployment path, file name, or command is taken from the request.
    if (len(sys.argv) != 2 or not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", sys.argv[1])
            or os.geteuid() != 0 or os.getegid() != 0):
        return 2
    release = __import__("platform").freedesktop_os_release()
    if (release.get("ID"), release.get("VERSION_ID")) != ("ubuntu", "24.04"):
        return 2
    os_name = "ubuntu-24.04.5" if release.get("VERSION", "").startswith("24.04.5") else "ubuntu-24.04"
    try:
        server = SSH01Server(sys.argv[1], os_name, source=APPROVED_SOURCE, destination=DESTINATION,
                             approvals="/var/lib/secureops/ssh01/approved",
                             journal="/var/lib/secureops/ssh01/journal")
        raw = sys.stdin.buffer.read(MAX_REQUEST + 1)
        if not raw or len(raw) > MAX_REQUEST:
            return 2
        response = respond(server, raw)
    except (OSError, TypeError, ValueError, KeyError, RecursionError):
        return 2
    sys.stdout.buffer.write(response)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
