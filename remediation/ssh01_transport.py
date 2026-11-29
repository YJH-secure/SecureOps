"""Client for a target-installed, restricted SSH-01 subsystem."""

from dataclasses import asdict
import hashlib
import ipaddress
import json
from pathlib import Path
import re
import subprocess

from .live_ssh01 import (APPROVED_SOURCE, DESTINATION, EXPECTED_CONTENT,
                         ExecutionUncertain, SSHOperation, SSHOperationRequest, TargetSnapshot)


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
        try:
            result = self.runner(self.argv, input=json.dumps(asdict(request)).encode("utf-8"),
                                 capture_output=True, timeout=self.timeout, check=False)
            if result.returncode or len(result.stdout) > 8192:
                raise ValueError("invalid subsystem response")
            reply = json.loads(result.stdout, object_pairs_hook=_unique_fields)
            identity = (request.execution_id, request.approval_id, self.target_id, self.os_name,
                        request.operation.value, request.plan_id)
            if tuple(reply[key] for key in ("execution_id", "approval_id", "target_id", "os",
                                           "operation", "plan_id")) != identity:
                raise ValueError("receipt identity mismatch")
            if reply["status"] == "rejected_without_effect":
                return False
            if reply["status"] != "completed":
                raise ValueError("operation not confirmed")
            return TargetSnapshot(**reply["snapshot"]) if install else True
        except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
            raise ExecutionUncertain("SSH-01 subsystem did not confirm the operation") from None
