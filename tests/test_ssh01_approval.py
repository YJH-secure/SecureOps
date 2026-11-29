"""Offline validation tests for externally issued SSH-01 approval bytes."""

from dataclasses import asdict
from datetime import datetime, timezone
import hashlib
import json
import unittest
from uuid import uuid4

from core.main import DiagnosisAggregator
from remediation import Approval, build_plan
from remediation.live_ssh01 import (APPROVED_SOURCE, DESTINATION, EXPECTED_CONTENT,
                                   ApprovalBinding)
from remediation.ssh01_approval import (ApprovalRecordError,
                                        verify_server_approval_record)


class ServerApprovalRecordTests(unittest.TestCase):
    def setUp(self):
        item = {"check_id": "SSH-01", "status": "vulnerable", "evidence": "fixture",
                "recommendation": "fixture", "cvss": {
                    "assessment_status": "pending", "version": None, "vector": None,
                    "base_score": None, "rating": None, "source": None,
                    "rationale": "offline fixture"}}
        self.report = DiagnosisAggregator.from_results(
            [item], [], target_id="approval-fixture", os="ubuntu-24.04",
            schema_version="1.2").get_report()
        self.plan = build_plan(self.report, "SSH-01")
        self.approval = Approval("approval-fixture", "admin-fixture", "approval-fixture",
                                 self.plan.scan_id, self.plan.plan_id,
                                 "2099-01-01T00:00:00Z", True)
        self.binding = ApprovalBinding(
            self.approval.approval_id, self.plan.target_id, self.plan.os, "SSH-01",
            self.plan.plan_id, self.plan.scan_id, "a" * 64, APPROVED_SOURCE, DESTINATION,
            hashlib.sha256(EXPECTED_CONTENT.encode("utf-8")).hexdigest())
        self.record = {
            "approved": True,
            "independent_recovery_verified": True,
            "expires_at": self.approval.expires_at,
            "binding": asdict(self.binding),
        }
        self.raw = json.dumps(self.record, sort_keys=True, separators=(",", ":")).encode()
        self.digest = hashlib.sha256(self.raw).hexdigest()

    def verify(self, raw=None, digest=None, *, approval=None, binding=None, plan=None, now=None):
        return verify_server_approval_record(
            self.raw if raw is None else raw,
            self.digest if digest is None else digest,
            self.approval if approval is None else approval,
            self.binding if binding is None else binding,
            self.plan if plan is None else plan,
            now=now)

    def test_valid_record_binds_approval_plan_snapshot_and_file_hash(self):
        verified = self.verify()
        self.assertEqual(verified.file_sha256, self.digest)
        self.assertTrue(verified.matches(self.approval, self.binding, self.plan))

    def test_untrusted_expected_hash_is_rejected(self):
        with self.assertRaisesRegex(ApprovalRecordError, "SHA-256 mismatch"):
            self.verify(digest="0" * 64)

    def test_binding_or_plan_mismatch_is_rejected(self):
        altered = dict(self.record)
        altered["binding"] = dict(altered["binding"], snapshot_digest="b" * 64)
        raw = json.dumps(altered, sort_keys=True, separators=(",", ":")).encode()
        with self.assertRaisesRegex(ApprovalRecordError, "binding"):
            self.verify(raw=raw, digest=hashlib.sha256(raw).hexdigest())

        changed_approval = Approval(
            self.approval.approval_id, self.approval.approved_by, self.approval.target_id,
            self.approval.scan_id, "different-plan", self.approval.expires_at, True)
        with self.assertRaisesRegex(ApprovalRecordError, "binding"):
            self.verify(approval=changed_approval)

    def test_expired_approval_is_rejected(self):
        with self.assertRaisesRegex(ApprovalRecordError, "expired"):
            self.verify(now=datetime(2100, 1, 1, tzinfo=timezone.utc))

    def test_unapproved_or_unexpected_fields_are_rejected(self):
        altered = dict(self.record, approved=False)
        raw = json.dumps(altered).encode()
        with self.assertRaisesRegex(ApprovalRecordError, "shape"):
            self.verify(raw=raw, digest=hashlib.sha256(raw).hexdigest())
        altered = dict(self.record, generated_by="E")
        raw = json.dumps(altered).encode()
        with self.assertRaisesRegex(ApprovalRecordError, "shape"):
            self.verify(raw=raw, digest=hashlib.sha256(raw).hexdigest())

    def test_duplicate_json_key_is_rejected(self):
        raw = (b'{"approved":true,"approved":false,'
               b'"independent_recovery_verified":true,"expires_at":"2099-01-01T00:00:00Z",'
               b'"binding":{}}')
        with self.assertRaisesRegex(ApprovalRecordError, "duplicate"):
            self.verify(raw=raw, digest=hashlib.sha256(raw).hexdigest())


if __name__ == "__main__":
    unittest.main()
