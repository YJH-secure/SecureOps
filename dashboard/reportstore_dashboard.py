"""Export a local, read-only ReportStore snapshot as a self-contained HTML file."""

import argparse
from copy import deepcopy
import base64
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
from string import Template
import sys
from tempfile import NamedTemporaryFile

from core.main import DiagnosisAggregator
from core.storage import ReportStore


PROJECT = Path(__file__).resolve().parent
DAY1_CSS = (PROJECT.parent / "SecureOps_D_Dashboard_MVP_Day1_20261123_091848" / "dashboard.css")
DAY1_CSS_SHA = "46b152ee428013181ab2ebf57a7b0ee165df5b6907c01cff563a9991b3545f73"
METRICS = {
    "pass": "pass_count", "vulnerable": "vulnerable_count", "error": "error_count",
    "needs_review": "needs_review_count", "not_applicable": "na_count",
}


class ReadOnlyReportStore(ReportStore):
    """Reuse the frozen read APIs without the base constructor's mkdir."""

    def __init__(self, root):
        root = Path(root).absolute()
        if root.resolve(strict=True) != root or not root.is_dir():
            raise ValueError("existing direct directory required")
        self.root = root

    def save(self, report):
        raise TypeError("dashboard store is read-only")


def report_view(report, *, include_original, include_c_details=False):
    if report["schema_version"] != "1.2":
        raise ValueError("dashboard requires schema v1.2")
    metadata = {k: report[k] for k in ("target_id", "os", "scan_id", "scanned_at")}
    summary = DiagnosisAggregator.from_results(
        report["results"], [], **metadata, schema_version="1.2"
    ).aggregate_results()
    metrics = summary["metrics"]
    scanned_at = datetime.fromisoformat(report["scanned_at"].upper().replace("Z", "+00:00"))
    view = dict(
        metadata, utc_order=scanned_at.astimezone(timezone.utc).isoformat(timespec="microseconds"),
        counts={k: metrics[v] for k, v in METRICS.items()}, pass_rate=metrics["pass_rate"],
        assessments=summary["cvss_assessment_breakdown"],
        results=[{
            "check_id": row["check_id"], "status": row["status"], "severity": row.get("severity"),
            "assessment": row["cvss"]["assessment_status"], "base_score": row["cvss"]["base_score"],
            "rating": row["cvss"]["rating"],
        } for row in report["results"]],
    )
    if include_c_details:
        for source, result in zip(report["results"], view["results"]):
            if source["check_id"] in {"FILE-01", "SVC-01", "FW-01", "LOG-01"}:
                result["c_detail"] = deepcopy({
                    key: source[key] for key in
                    ("check_id", "status", "evidence", "recommendation", "details", "cvss")
                    if key in source
                })
    if include_original:
        view["original_json"] = json.dumps(report, ensure_ascii=False, allow_nan=False, indent=2)
    return view


def snapshot(store, targets, *, scan_id=None, include_original=False, mock=False, include_c_details=False):
    targets = tuple(dict.fromkeys(targets))
    if not targets or any(type(target) is not str or not target.strip() for target in targets):
        raise ValueError("provide a non-empty target allow-list")
    if scan_id is not None and (len(targets) != 1 or not scan_id):
        raise ValueError("a specific scan requires exactly one target")
    groups = []
    for target in targets:
        group = dict(target_id=target, reports=[], error=None, selection_error=None)
        groups.append(group)
        try:
            history = store.history(target)
            if scan_id is not None:
                try:
                    chosen = store.load(target, scan_id)
                    if chosen["schema_version"] != "1.2":
                        group["selection_error"] = "다른 계약 버전의 진단입니다."
                except FileNotFoundError:
                    group["selection_error"] = "선택한 진단 보고서를 찾을 수 없습니다."
                except (ValueError, TypeError, OSError, RecursionError):
                    group["selection_error"] = "선택한 보고서를 검증하거나 읽을 수 없습니다."
            group["reports"] = [report_view(row, include_original=include_original, include_c_details=include_c_details)
                                for row in reversed(history) if row["schema_version"] == "1.2"]
            if scan_id is not None and not group["selection_error"] and not any(
                    row["scan_id"] == scan_id for row in group["reports"]):
                group["selection_error"] = "이력에서 선택한 보고서를 확인할 수 없습니다. 다시 생성해 주세요."
        except (ValueError, TypeError, OSError, RecursionError):
            # history validates the whole store. Do not present partial or zero counts as valid.
            group["error"] = "저장소 이력을 읽거나 검증할 수 없습니다. 손상·읽기 오류를 확인해 주세요."
    return dict(groups=groups, requested_scan_id=scan_id, include_original=include_original, mock=mock)


def render(data, *, css_path=DAY1_CSS):
    raw = Path(css_path).read_bytes()
    if hashlib.sha256(raw).hexdigest() != DAY1_CSS_SHA:
        raise ValueError("Day 1 stylesheet differs from the pinned source")
    style = raw.decode("utf-8").replace("\r\n", "\n")
    script = (PROJECT / "reportstore_dashboard.js").read_text(encoding="utf-8")
    integrity = lambda text: base64.b64encode(hashlib.sha256(text.encode("utf-8")).digest()).decode("ascii")
    csp = ("default-src 'none'; connect-src 'none'; base-uri 'none'; form-action 'none'; "
           f"style-src 'sha256-{integrity(style)}'; script-src 'sha256-{integrity(script)}'")
    embedded = json.dumps(data, ensure_ascii=True, allow_nan=False)
    # A JSON script element must not be terminated by values from a report.
    embedded = embedded.replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")
    return Template((PROJECT / "reportstore_template.html").read_text(encoding="utf-8")).substitute(
        CSP=csp, STYLE=style, SCRIPT=script, DATA=embedded
    )


def build(store, targets, output, **options):
    output = Path(output)
    if output.is_symlink() or output.resolve().is_relative_to(store.root):
        raise ValueError("output must be outside the input store")
    data = snapshot(store, targets, **options)
    html = render(data)
    output.parent.mkdir(parents=True, exist_ok=True)
    temporary = None
    try:
        with NamedTemporaryFile(mode="w", encoding="utf-8", newline="\n", dir=output.parent,
                                prefix=".dashboard-", delete=False) as stream:
            temporary = Path(stream.name)
            stream.write(html)
        os.replace(temporary, output)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)
    return data


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--store-copy", type=Path, required=True, help="Existing approved isolated copy")
    parser.add_argument("--target", action="append", required=True)
    parser.add_argument("--scan-id")
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--mock", action="store_true")
    parser.add_argument("--include-original", action="store_true",
                        help="Embed the full report only for approved local viewing")
    parser.add_argument("--include-c-details", action="store_true",
                        help="Embed sensitive C evidence only in an approved local snapshot")
    args = parser.parse_args()
    try:
        data = build(ReadOnlyReportStore(args.store_copy), args.target, args.output,
                     scan_id=args.scan_id, include_original=args.include_original, mock=args.mock,
                     include_c_details=args.include_c_details)
    except (ValueError, OSError) as error:
        print("대시보드 생성 실패 (" + type(error).__name__ + ")", file=sys.stderr)
        return 1
    print(args.output)
    return int(any(g["error"] or g["selection_error"] for g in data["groups"]))


if __name__ == "__main__":
    sys.exit(main())
