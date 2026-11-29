"""Read-only validation of an already issued SSH-01 server approval artifact."""

from dataclasses import asdict, dataclass
from datetime import datetime, timezone
import hashlib
import hmac
import json
import re

from .contract import timestamp
from .engine import Approval, Plan
from .live_ssh01 import (APPROVED_SOURCE, DESTINATION, EXPECTED_CONTENT,
                         ApprovalBinding)

_SHA256 = re.compile(r"[0-9a-f]{64}\Z")
_MAX_RECORD = 8192


class ApprovalRecordError(ValueError):
    """An externally issued approval artifact is invalid or not bound to E."""


@dataclass(frozen=True)
class VerifiedServerApprovalRecord:
    """Read-only result; construction does not issue or approve anything."""

    approval_id: str
    approved_by: str
    target_id: str
    os: str
    check_id: str
    plan_id: str
    before_scan_id: str
    snapshot_digest: str
    expires_at: str
    file_sha256: str

    def matches(self, approval, binding, plan):
        return type(approval) is Approval and type(binding) is ApprovalBinding and type(plan) is Plan and (
            self.approval_id, self.approved_by, self.target_id, self.os, self.check_id,
            self.plan_id, self.before_scan_id, self.snapshot_digest, self.expires_at
        ) == (
            approval.approval_id, approval.approved_by, approval.target_id, plan.os,
            plan.check_id, plan.plan_id, plan.scan_id, binding.snapshot_digest,
            approval.expires_at
        ) and (approval.target_id, approval.scan_id, approval.plan_id) == (
            plan.target_id, plan.scan_id, plan.plan_id
        ) and (binding.approved_source, binding.destination, binding.approved_content_sha256) == (
            APPROVED_SOURCE, DESTINATION,
            hashlib.sha256(EXPECTED_CONTENT.encode("utf-8")).hexdigest(),
        ) and (binding.approval_id, binding.target_id, binding.os, binding.check_id,
               binding.plan_id, binding.before_scan_id) == (
            approval.approval_id, plan.target_id, plan.os, "SSH-01", plan.plan_id, plan.scan_id
        )


def _unique_fields(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ApprovalRecordError("duplicate approval JSON field")
        result[key] = value
    return result


def verify_server_approval_record(raw, expected_sha256, approval, binding, plan, *, now=None):
    """Validate bytes supplied by the existing trusted approval process.

    This function never creates, edits, signs, or installs approval JSON. The
    caller must separately run the existing trusted approval verifier.
    """
    if not isinstance(raw, bytes) or not 1 <= len(raw) <= _MAX_RECORD:
        raise ApprovalRecordError("approval record bytes are required and size bounded")
    if not isinstance(expected_sha256, str) or not _SHA256.fullmatch(expected_sha256):
        raise ApprovalRecordError("trusted approval file SHA-256 is required")
    actual_sha256 = hashlib.sha256(raw).hexdigest()
    if not hmac.compare_digest(actual_sha256, expected_sha256):
        raise ApprovalRecordError("approval file SHA-256 mismatch")
    if (type(approval) is not Approval or type(binding) is not ApprovalBinding
            or type(plan) is not Plan):
        raise TypeError("existing Approval, ApprovalBinding, and Plan required")
    if (not approval.approved or not approval.approval_id or not approval.approved_by
            or plan.check_id != "SSH-01" or plan.skip_reason is not None or not plan.actions):
        raise ApprovalRecordError("approval or SSH-01 plan is not eligible")
    if not binding.snapshot_digest or not _SHA256.fullmatch(binding.snapshot_digest):
        raise ApprovalRecordError("bound snapshot digest is invalid")
    if (binding.approved_source, binding.destination, binding.approved_content_sha256) != (
        APPROVED_SOURCE, DESTINATION,
        hashlib.sha256(EXPECTED_CONTENT.encode("utf-8")).hexdigest(),
    ):
        raise ApprovalRecordError("approved SSH-01 content binding mismatch")

    try:
        record = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_fields)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ApprovalRecordError("approval JSON is invalid") from exc
    if (not isinstance(record, dict)
            or set(record) != {"approved", "independent_recovery_verified", "expires_at", "binding"}
            or record["approved"] is not True
            or record["independent_recovery_verified"] is not True
            or not isinstance(record["expires_at"], str)
            or not isinstance(record["binding"], dict)):
        raise ApprovalRecordError("approval record shape or authorization flags mismatch")
    if set(record["binding"]) != set(asdict(binding)) or record["binding"] != asdict(binding):
        raise ApprovalRecordError("approval binding fields do not exactly match E")

    try:
        expires = timestamp(record["expires_at"])
        approved_expiry = timestamp(approval.expires_at)
        clock = datetime.now(timezone.utc) if now is None else now
        if not isinstance(clock, datetime) or clock.utcoffset() is None:
            raise ValueError("timezone-aware current time required")
    except (TypeError, ValueError) as exc:
        raise ApprovalRecordError("approval expiry timestamp is invalid") from exc
    if expires != approved_expiry:
        raise ApprovalRecordError("approval expiry differs from trusted Approval")
    if expires <= clock:
        raise ApprovalRecordError("approval record is expired")

    verified = VerifiedServerApprovalRecord(
        approval.approval_id, approval.approved_by, plan.target_id, plan.os, "SSH-01",
        plan.plan_id, plan.scan_id, binding.snapshot_digest, record["expires_at"], actual_sha256,
    )
    if not verified.matches(approval, binding, plan):
        raise ApprovalRecordError("approval ID, target, plan, or snapshot binding mismatch")
    return verified
