"""Run the separately approved C FILE-01 reader on the local pilot host."""

from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from hashlib import sha256
import json
import os
from pathlib import Path, PurePosixPath
import re
import socket
import stat
import subprocess
import sys

from core.remote_result import parse_result_json

from .contract import timestamp
from .live_file01 import FileSnapshot, LinuxPilotFile, LiveFILE01Backend
from .live_integration import CollectorReport, ReportStoreRecheck

PILOT_PATH = "/var/lib/secureops-file01-pilot/sample.txt"
OS_NAME = "ubuntu-24.04"
_SHA256 = re.compile(r"[0-9a-f]{64}")
VMWARE_SCOPE = Path("/opt/secureops-file01-vmware/host.json")
_TEST_SCOPES = {"wsl-test": "wsl", "vmware-test": "vmware"}
_C_MODULES = ("checks/__init__.py", "checks/system/__init__.py", "checks/system/common.py",
              "checks/system/file_check.py", "checks/system/link_check.py",
              "checks/system/policy_rules.py", "checks/system/result_adapter.py")


class DiagnosticExecutionError(RuntimeError):
    """No C diagnosis was obtained from the process."""

    def __init__(self, exit_code=None):
        self.exit_code = exit_code
        super().__init__("FILE-01 diagnostic process failed")


@dataclass(frozen=True)
class DiagnosticApproval:
    """Trusted launcher configuration checked by the read-approval verifier."""

    target_id: str
    environment: str  # wsl-test, vmware-test, or project-vm
    machine_id: str
    execution_uid: int
    approval_id: str
    policy_version: str
    collector_sha256: str
    policy_sha256: str
    binding_sha256: str
    initial_snapshot: FileSnapshot


def _runtime_identity():
    if sys.platform != "linux":
        raise PermissionError("FILE-01 diagnostic requires Linux")
    release = {}
    for line in Path("/etc/os-release").read_text(encoding="utf-8").splitlines():
        key, sep, value = line.partition("=")
        if sep and key in {"ID", "VERSION_ID"}:
            release[key] = value.strip('"')
    if release != {"ID": "ubuntu", "VERSION_ID": "24.04"}:
        raise PermissionError("FILE-01 diagnostic requires Ubuntu 24.04")
    kernel = Path("/proc/sys/kernel/osrelease").read_text(encoding="ascii").lower()
    machine_id = Path("/etc/machine-id").read_text(encoding="ascii").strip()
    if "microsoft" in kernel or "wsl" in kernel:
        environment = "wsl-test"
    elif os.path.lexists(VMWARE_SCOPE):
        scope = json.loads(_read_protected(VMWARE_SCOPE, 4096), object_pairs_hook=_unique_fields)
        vendor = Path("/sys/class/dmi/id/sys_vendor").read_text(encoding="ascii").strip()
        if (vendor != "VMware, Inc." or scope != {
                "purpose": "personal-file01-vmware-pilot", "hostname": socket.gethostname(),
                "machine_id": machine_id}):
            raise PermissionError("FILE-01 personal VMware host enrollment mismatch")
        environment = "vmware-test"
    else:
        environment = "project-vm"
    return environment, machine_id, os.geteuid()


def _scoped_identifier(value, environment, kind):
    return (isinstance(value, str) and bool(value.strip()) and all(
        value.startswith(f"{prefix}-{kind}-") == (environment == scope)
        for scope, prefix in _TEST_SCOPES.items()))


def _same_identity(expected, observed):
    return (
        type(observed) is dict
        and observed.keys() == expected.keys()
        and all(type(observed[key]) is type(value) and observed[key] == value
                for key, value in expected.items())
    )


def _identity(snapshot):
    identity = asdict(snapshot)
    del identity["mode"]
    return identity


def _matches_policy_file(approval, criteria):
    snapshot = approval.initial_snapshot
    expected = {
        "path": PILOT_PATH, "expected_uid": snapshot.uid, "reference_gid": snapshot.gid,
        "allowed_permission_bits": "0644", "approval_status": "approved",
        "allowed_groups": [{"kind": "gid", "value": snapshot.gid}],
    }
    return (_same_identity(expected, criteria)
            and type(criteria["allowed_groups"][0]["value"]) is int)


def _read_protected(path, limit, *, private=False):
    """Read only the administrator-owned deployment, never writable by the reader."""
    path = Path(path)
    if not path.is_absolute() or path.resolve(strict=True) != path:
        raise PermissionError("FILE-01 diagnostic input must be canonical")
    for directory in path.parents:
        info = directory.lstat()
        if info.st_uid != 0 or not stat.S_ISDIR(info.st_mode) or info.st_mode & 0o022:
            raise PermissionError("FILE-01 diagnostic directory is not protected")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        if (info.st_uid != 0 or not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
                or info.st_mode & (0o027 if private else 0o022)):
            raise PermissionError("FILE-01 diagnostic input is not protected")
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise ValueError("FILE-01 diagnostic input exceeds size limit")
    return data


def _unique_fields(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate FILE-01 JSON key")
        obj[key] = value
    return obj


class File01Diagnostic:
    """Supply CollectorReport with a receipt from an authenticated local launch."""

    def __init__(self, *, approval, collector_path, policy_path, binding_path, verify_read_approval):
        if type(approval) is not DiagnosticApproval or not callable(verify_read_approval):
            raise TypeError("trusted FILE-01 read approval and verifier required")
        if (
            approval.environment not in {*_TEST_SCOPES, "project-vm"}
            or not _scoped_identifier(approval.target_id, approval.environment, "file01")
            or not _scoped_identifier(approval.approval_id, approval.environment, "read")
            or not approval.policy_version.strip()
            or not re.fullmatch(r"[0-9a-f]{32}", approval.machine_id)
            or type(approval.execution_uid) is not int or approval.execution_uid <= 0
            or type(approval.initial_snapshot) is not FileSnapshot
            or approval.initial_snapshot.mode != 0o646
            or any(type(value) is not int or value < 0 for value in (
                approval.initial_snapshot.device, approval.initial_snapshot.inode,
                approval.initial_snapshot.uid, approval.initial_snapshot.gid))
            or any(not _SHA256.fullmatch(digest) for digest in
                   (approval.collector_sha256, approval.policy_sha256, approval.binding_sha256,
                    approval.initial_snapshot.content_sha256))
        ):
            raise ValueError("invalid FILE-01 pilot approval scope")
        self.approval = approval
        self.collector_path = Path(collector_path)
        self.policy_path = Path(policy_path)
        self.binding_path = Path(binding_path)
        self.verify_read_approval = verify_read_approval

    def _inputs(self):
        approval = self.approval
        if _runtime_identity() != (approval.environment, approval.machine_id, approval.execution_uid):
            raise PermissionError("FILE-01 diagnostic host or execution identity mismatch")
        if self.verify_read_approval(approval) is not True:
            raise PermissionError("FILE-01 read approval was not verified")
        source = _read_protected(self.collector_path, 1024 * 1024)
        policy = _read_protected(self.policy_path, 65536, private=True)
        binding = _read_protected(self.binding_path, 65536, private=True)
        if tuple(sha256(raw).hexdigest() for raw in (source, policy, binding)) != (
                approval.collector_sha256, approval.policy_sha256, approval.binding_sha256):
            raise PermissionError("FILE-01 diagnostic source, policy or binding hash mismatch")
        modules = self.collector_path.parent / "fixed_c"
        # The pinned C launcher checks the bytes of these modules. Also require
        # a protected source-only deployment so its imports see those bytes.
        for name in _C_MODULES:
            _read_protected(modules / name, 1024 * 1024)
        for package in (modules / "checks", modules / "checks/system"):
            if os.path.lexists(package / "__pycache__"):
                raise PermissionError("FILE-01 C modules must be deployed without bytecode caches")
        policy = json.loads(policy, object_pairs_hook=_unique_fields)
        binding = json.loads(binding, object_pairs_hook=_unique_fields)
        files = policy["criteria"]["files"]
        if (
            (policy["check_id"], policy["target_os"], policy["policy_version"])
            != ("FILE-01", OS_NAME, approval.policy_version)
            or type(files) is not list or len(files) != 1 or not _matches_policy_file(approval, files[0])
            or binding["purpose"] != "read_only_file01_pilot" or binding["approved"] is not True
            or (binding["approval_id"], binding["target_id"], binding["os"], binding["path"],
                binding["policy_version"], binding["policy_sha256"], binding["execution_uid"])
            != (approval.approval_id, approval.target_id, OS_NAME, PILOT_PATH, approval.policy_version,
                approval.policy_sha256, approval.execution_uid)
            or type(binding["execution_uid"]) is not int
            or not _same_identity(_identity(approval.initial_snapshot), binding["identity"])
        ):
            raise PermissionError("FILE-01 diagnostic policy or approval binding mismatch")
        expiry = timestamp(binding["expires_at"])
        if datetime.now(timezone.utc) >= expiry:
            raise PermissionError("FILE-01 read approval expired")
        return expiry

    def _validate_item(self, item, expiry):
        details = item["details"]
        provenance = details["pilot_provenance"]
        environment = details["environment"]
        approval = self.approval
        if (details.get("policy_version"), provenance.get("policy_version")) != (
                approval.policy_version, approval.policy_version):
            raise ValueError("FILE-01 diagnostic policy version mismatch")
        if (
            item["check_id"] != "FILE-01"
            or (provenance["source"], provenance["target_id"],
                provenance["policy_sha256"], provenance["binding_sha256"], provenance["approval_id"])
            != ("live_pilot_read_only", approval.target_id,
                approval.policy_sha256, approval.binding_sha256, approval.approval_id)
            or (environment["id"], environment["version_id"], environment["system"],
                environment["execution_uid"]) != ("ubuntu", "24.04", "Linux", approval.execution_uid)
            or type(environment["execution_uid"]) is not int
            or not _same_identity(_identity(approval.initial_snapshot), provenance["identity"])
        ):
            raise ValueError("FILE-01 diagnostic provenance mismatch")
        files = details["files"]
        if (type(files) is not list or len(files) != 1 or files[0]["path"] != PILOT_PATH
                or not _matches_policy_file(approval, files[0]["expected"])):
            raise ValueError("FILE-01 diagnostic path or file criteria mismatch")
        actual = files[0]["actual"]
        if (
            type(actual["uid"]) is not int or type(actual["gid"]) is not int
            or (actual["uid"], actual["gid"], actual["file_type"]) != (
                approval.initial_snapshot.uid, approval.initial_snapshot.gid, "regular")
            or actual["mode"] not in {"0646", "0644"}
        ):
            raise ValueError("FILE-01 diagnostic file observation mismatch")
        observed = timestamp(provenance["observed_at"])
        if observed >= expiry:
            raise PermissionError("FILE-01 observation was outside the read approval")
        return observed

    def __call__(self, target_id, os_name, check_id, phase):
        if (target_id, os_name, check_id) != (self.approval.target_id, OS_NAME, "FILE-01") or phase not in {
                "before", "after", "post_rollback"}:
            raise PermissionError("FILE-01 diagnostic request scope mismatch")
        expiry = self._inputs()
        start = datetime.now(timezone.utc)
        if start >= expiry:
            raise PermissionError("FILE-01 read approval expired")
        try:
            process = subprocess.run(
                ["/usr/bin/python3", "-I", "-B", str(self.collector_path),
                 "--policy", str(self.policy_path), "--policy-sha256", self.approval.policy_sha256,
                 "--binding", str(self.binding_path), "--binding-sha256", self.approval.binding_sha256],
                cwd="/", env={"PATH": "/usr/bin:/bin", "LC_ALL": "C.UTF-8"},
                stdin=subprocess.DEVNULL, capture_output=True, timeout=15, check=False,
            )
        except (OSError, subprocess.TimeoutExpired):
            raise DiagnosticExecutionError() from None
        if process.returncode != 0:
            raise DiagnosticExecutionError(process.returncode)
        if process.stderr or len(process.stdout) > 1024 * 1024:
            raise ValueError("unexpected FILE-01 diagnostic output")
        stdout = process.stdout.decode("utf-8", errors="strict")
        item = parse_result_json(stdout, exit_code=0, execution_succeeded=True, schema_version="1.2")
        observed = self._validate_item(item, expiry)
        if not start <= observed <= datetime.now(timezone.utc):
            raise ValueError("FILE-01 observation did not come from the current invocation")
        # A valid vulnerable/error status is a diagnosis, independent of return code.
        return dict(target_id=target_id, os=os_name, check_id=check_id, stdout=stdout,
                    execution_succeeded=True, exit_code=0, scanned_at=observed.isoformat())


class _PilotRecheck(ReportStoreRecheck):
    def __init__(self, store, diagnostic, reservations):
        self.diagnostic = diagnostic
        super().__init__(store, CollectorReport(diagnostic), reservations=reservations)

    def verify_before(self, before):
        super().verify_before(before)
        approval = self.diagnostic.approval
        if (before["target_id"], before["os"]) != (approval.target_id, OS_NAME):
            raise PermissionError("FILE-01 before diagnostic scope mismatch")
        result = next(item for item in before["results"] if item["check_id"] == "FILE-01")
        expiry = self.diagnostic._inputs()
        observed = self.diagnostic._validate_item(result, expiry)
        if observed != timestamp(before["scanned_at"]) or observed > datetime.now(timezone.utc):
            raise ValueError("FILE-01 before observation time mismatch")


class _BoundFile01Backend(LiveFILE01Backend):
    def _plan(self, report, snapshot):
        if snapshot != self.recheck.diagnostic.approval.initial_snapshot:
            raise PermissionError("FILE-01 state differs from the read approval snapshot")
        return super()._plan(report, snapshot)


def wire_file01_pilot(*, diagnostic, store, reservations, history, verify_action_approval):
    """Return the unsaved report callback and live E backend; D saves before."""
    if type(diagnostic) is not File01Diagnostic or not callable(verify_action_approval):
        raise TypeError("FILE-01 diagnostic and independent action verifier required")
    if reservations is None:
        raise TypeError("FILE-01 requires durable phase reservations")
    approval = diagnostic.approval
    if approval.execution_uid != approval.initial_snapshot.uid:
        raise PermissionError("local FILE-01 action requires the approved file owner")

    def verify_action(action):
        if (
            action.target_id != approval.target_id or action.approval_id == approval.approval_id
            or any(action.approval_id.startswith(f"{prefix}-read-") for prefix in _TEST_SCOPES.values())
            or not _scoped_identifier(action.approval_id, approval.environment, "action")
        ):
            return False
        diagnostic._inputs()
        return verify_action_approval(action) is True

    recheck = _PilotRecheck(store, diagnostic, reservations)
    file = PurePosixPath(PILOT_PATH)
    backend = _BoundFile01Backend(
        filesystem=LinuxPilotFile(str(file.parent), file.name),
        target_id=approval.target_id, os_name=OS_NAME, policy_version=approval.policy_version,
        allowed_mode=0o644, reservations=reservations, recheck=recheck, history=history,
        verify_approval=verify_action,
    )
    return recheck.diagnose, backend
