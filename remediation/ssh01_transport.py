"""Client for a target-installed, restricted SSH-01 subsystem."""

from dataclasses import asdict
import hashlib
import ipaddress
import json
from pathlib import Path
import re
import subprocess

from .live_ssh01 import (APPROVED_SOURCE, DESTINATION, EXPECTED_CONTENT,
                         BackupToken, ExecutionUncertain, SSHOperation, SSHOperationRequest,
                         TargetSnapshot)
from .ssh01_approval import VerifiedServerApprovalRecord


def _unique_fields(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate receipt field")
        result[key] = value
    return result


class RestrictedSSH01Transport:
    """Authenticate one pinned target and exchange only typed SSH-01 requests.

    The reviewed target subsystem must validate approval and operation guards,
    open approved source and destination safely, and commit only conditionally.
    The documented PR #9 install/rm permissions alone cannot serve this API.
    """

    conditional_remove_supported = True

    def __init__(self, *, target_id, address, os_name, known_hosts, identity_file,
                 ssh_binary, runner=subprocess.run, timeout=15):
        self.target_id = target_id
        self.address = str(ipaddress.IPv4Address(address))
        if os_name not in {"ubuntu-24.04", "ubuntu-24.04.5"}:
            raise ValueError("unsupported SSH-01 operating system")
        self.os_name = os_name
        self.runner = runner
        if type(timeout) is not int or not 1 <= timeout <= 60:
            raise ValueError("invalid SSH timeout")
        self.timeout = timeout
        binary, hosts, identity = [Path(p) for p in (ssh_binary, known_hosts, identity_file)]
        for path in (binary, hosts, identity):
            if not path.is_absolute() or path.resolve() != path or not path.is_file():
                raise ValueError("absolute non-symlink client paths required")
        self.argv = (
            str(binary), "-F", "none", "-T", "-oBatchMode=yes", "-oStrictHostKeyChecking=yes",
            f'-oUserKnownHostsFile="{hosts}"', "-oGlobalKnownHostsFile=none",
            "-oIdentitiesOnly=yes", "-oClearAllForwardings=yes", "-oControlMaster=no",
            "-oUpdateHostKeys=no", "-i", str(identity), "-s",
            f"secureops-fix@{self.address}", "secureops-ssh01",
        )

    def execute(self, request):
        if (type(request) is not SSHOperationRequest or type(request.operation) is not SSHOperation
                or (request.target_id, request.os, request.path)
                != (self.target_id, self.os_name, DESTINATION)):
            raise PermissionError("SSH-01 operation target mismatch")
        install = request.operation is SSHOperation.INSTALL_APPROVED_DROPIN
        remove = request.operation is SSHOperation.REMOVE_INSTALLED_DROPIN
        expected = request.expected_snapshot
        if request.operation is SSHOperation.INSPECT:
            if request.approval_file_sha256 is not None:
                raise ValueError("inspect must not carry an approval hash")
        elif (not isinstance(request.approval_file_sha256, str)
              or not re.fullmatch(r"[0-9a-f]{64}", request.approval_file_sha256)):
            raise PermissionError("verified approval file SHA-256 required")
        if install or remove:
            if (type(expected) is not TargetSnapshot or
                    (expected.target_id, expected.os, expected.path) !=
                    (self.target_id, self.os_name, DESTINATION)
                    or expected.exists is not remove or
                    not all(isinstance(value, str) and value.strip() for value in
                            (request.plan_id, request.before_scan_id, request.backup_ref)) or
                    request.expected_sha256 != hashlib.sha256(EXPECTED_CONTENT.encode()).hexdigest()):
                raise PermissionError("SSH-01 mutation guard mismatch")
        elif expected is not None:
            raise ValueError("unexpected SSH-01 mutation guard")
        if request.source_path != (APPROVED_SOURCE if install else None):
            raise PermissionError("SSH-01 source mismatch")
        reply = self._exchange(request)
        if reply is None:
            return False
        return self._snapshot_reply(reply) if install else True

    def inspect(self):
        request = SSHOperationRequest(SSHOperation.INSPECT, self.target_id, self.os_name, "", "")
        return self._snapshot_reply(self._exchange(request))

    def backup(self, snapshot, binding, execution_id, *, approval_file_sha256):
        request = SSHOperationRequest(
            "backup", self.target_id, self.os_name, execution_id, binding.approval_id,
            plan_id=binding.plan_id, before_scan_id=binding.before_scan_id,
            approval_file_sha256=approval_file_sha256)
        reply = self._exchange(request)
        if (reply is None or reply.get("backup_ref") != execution_id
                or reply.get("approval_file_sha256") != approval_file_sha256
                or self._snapshot_reply(reply) != snapshot):
            raise PermissionError("SSH-01 backup receipt mismatch")
        return BackupToken(execution_id, execution_id, binding.approval_id, self.target_id,
                           binding.plan_id, snapshot.digest, execution_id)

    def _snapshot_reply(self, reply):
        try:
            snapshot = TargetSnapshot(**reply["snapshot"])
            if (snapshot.target_id, snapshot.os, snapshot.path) != (
                    self.target_id, self.os_name, DESTINATION):
                raise ValueError("snapshot scope mismatch")
            return snapshot
        except (ValueError, KeyError, TypeError):
            raise ExecutionUncertain("SSH-01 snapshot receipt is invalid") from None

    def _exchange(self, request):
        data = asdict(request)
        try:
            result = self.runner(self.argv, input=json.dumps(data).encode("utf-8"),
                                 capture_output=True, timeout=self.timeout, check=False)
            if result.returncode or len(result.stdout) > 8192:
                raise ValueError("invalid subsystem response")
            reply = json.loads(result.stdout, object_pairs_hook=_unique_fields)
            identity = (request.execution_id, request.approval_id, self.target_id, self.os_name,
                        data["operation"], request.plan_id)
            if tuple(reply[key] for key in ("execution_id", "approval_id", "target_id", "os",
                                           "operation", "plan_id")) != identity:
                raise ValueError("receipt identity mismatch")
            if reply["status"] == "rejected_without_effect":
                return None
            if reply["status"] != "completed":
                raise ValueError("operation not confirmed")
            if reply.get("approval_file_sha256") != request.approval_file_sha256:
                raise ValueError("approval artifact hash receipt mismatch")
            return reply
        except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
            raise ExecutionUncertain("SSH-01 subsystem did not confirm the operation") from None


class SSH01TargetAdapter:
    """Bind the inspected target, backup receipt and fixed operation transport."""

    conditional_remove_supported = True

    def __init__(self, transport, *, verify_effective, verify_control_access,
                 verified_approval_record=None):
        if not callable(verify_effective) or not callable(verify_control_access):
            raise TypeError("independent effective-setting and control-access probes required")
        self.transport = transport
        self.verify_effective = verify_effective
        self.verify_control_access = verify_control_access
        if (verified_approval_record is not None
                and type(verified_approval_record) is not VerifiedServerApprovalRecord):
            raise TypeError("validated server approval record required")
        self.verified_approval_record = verified_approval_record

    def _approval_record(self, approval_id, target_id, os_name, check_id, plan_id, before_scan_id,
                         snapshot_digest=None):
        record = self.verified_approval_record
        if type(self.transport) is not RestrictedSSH01Transport:
            return None
        if (type(record) is not VerifiedServerApprovalRecord
                or (record.approval_id, record.target_id, record.os, record.check_id,
                    record.plan_id, record.before_scan_id) !=
                   (approval_id, target_id, os_name, check_id, plan_id, before_scan_id)
                or (snapshot_digest is not None and record.snapshot_digest != snapshot_digest)):
            raise PermissionError("verified target approval is not bound to this execution")
        return record

    def current(self, target_id, os_name, path):
        if (target_id, os_name, path) != (self.transport.target_id, self.transport.os_name, DESTINATION):
            raise PermissionError("SSH-01 snapshot request scope mismatch")
        return self.transport.inspect()

    capture = current

    def backup(self, snapshot, binding, execution_id):
        if snapshot != self.current(binding.target_id, binding.os, binding.destination):
            raise PermissionError("SSH-01 backup baseline changed")
        record = self._approval_record(binding.approval_id, binding.target_id, binding.os,
                                       binding.check_id, binding.plan_id, binding.before_scan_id,
                                       binding.snapshot_digest)
        if record is None:
            if type(self.transport) is RestrictedSSH01Transport:
                raise PermissionError("verified approval artifact is required")
            return self.transport.backup(snapshot, binding, execution_id)
        return self.transport.backup(snapshot, binding, execution_id,
                                     approval_file_sha256=record.file_sha256)

    def verify_restored(self, snapshot):
        return self.current(snapshot.target_id, snapshot.os, snapshot.path) == snapshot

    def execute(self, request):
        if (request.target_id, request.os, request.path) != (
                self.transport.target_id, self.transport.os_name, DESTINATION):
            raise PermissionError("SSH-01 operation scope mismatch")
        if request.operation is SSHOperation.VERIFY_EFFECTIVE_SETTING:
            return self.verify_effective(request.target_id, request.os) is True
        if request.operation is SSHOperation.VERIFY_CONTROL_ACCESS:
            return self.verify_control_access(request.target_id, request.os) is True
        record = self._approval_record(request.approval_id, request.target_id, request.os,
                                       "SSH-01", request.plan_id,
                                       request.before_scan_id)
        if record is not None:
            from dataclasses import replace
            request = replace(request, approval_file_sha256=record.file_sha256)
        return self.transport.execute(request)
