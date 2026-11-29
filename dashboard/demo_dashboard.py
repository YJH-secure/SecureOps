"""Create a display-only preview from temporary, synthetic reports."""

import argparse
from pathlib import Path
from tempfile import TemporaryDirectory

from core.storage import ReportStore
from reportstore_dashboard import PROJECT, ReadOnlyReportStore, build

TARGETS = ("ubuntu-dashboard-mock", "rocky-dashboard-mock")


def result(check_id, status, *, assessment="not_applicable"):
    cvss = dict(assessment_status=assessment, version=None, vector=None, base_score=None,
                rating=None, source=None, rationale="합성 MOCK 평가 사유")
    if assessment == "scored":
        cvss.update(version="3.1", vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N",
                    base_score=0.0, rating="none", source="합성 MOCK 평가 벡터")
    return dict(check_id=check_id, status=status, evidence="합성 MOCK 관측값",
                recommendation="합성 MOCK 권고", cvss=cvss, details={"origin": "synthetic"})


def reports():
    ubuntu, rocky = TARGETS
    return [
        dict(schema_version="1.2", target_id=ubuntu, os="ubuntu-24.04",
             scan_id="demo-ubuntu-before", scanned_at="2026-11-28T09:00:00+09:00",
             results=[result("SSH-01", "vulnerable", assessment="pending"),
                      result("FILE-01", "needs_review")]),
        dict(schema_version="1.2", target_id=ubuntu, os="ubuntu-24.04",
             scan_id="demo-ubuntu-after", scanned_at="2026-11-28T03:00:00Z",
             results=[result("SSH-01", "pass"), result("FILE-01", "needs_review"),
                      result("ACC-01", "vulnerable", assessment="pending"),
                      result("ACC-02", "vulnerable", assessment="scored"),
                      result("FW-01", "error"), result("LOG-01", "not_applicable")]),
        dict(schema_version="1.2", target_id=rocky, os="rocky-9.8",
             scan_id="demo-rocky-only", scanned_at="2026-11-28T04:00:00Z",
             results=[result("FILE-01", "needs_review")]),
    ]


def make_preview(output):
    with TemporaryDirectory(prefix="secureops-dashboard-demo-") as temporary:
        root = Path(temporary) / "reports"
        store = ReportStore(root)
        for report in reports():
            store.save(report)
        return build(ReadOnlyReportStore(root), TARGETS, output, include_original=True, mock=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=PROJECT / "dist" / "index.html")
    args = parser.parse_args()
    make_preview(args.output)
    print(args.output)
