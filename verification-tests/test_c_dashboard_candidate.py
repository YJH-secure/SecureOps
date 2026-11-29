"""Candidate audit using only synthetic fixtures and private temporary ReportStores."""

import base64
from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from jsonschema import Draft202012Validator

from core.storage import ReportStore
from demo_dashboard import TARGETS, reports, result
from reportstore_dashboard import ReadOnlyReportStore, build


MARKERS = {
    "FILE-01": "SYNTH_FILE_EVIDENCE",
    "SVC-01": "SYNTH_SVC_ERROR",
    "FW-01": "SYNTH_FW_REVIEW",
    "LOG-01": "SYNTH_LOG_ERROR",
}
INERT = "</script><b id='inert-audit-marker'>SYNTH_LITERAL</b>"
START, END = 'id="snapshot-data">', '</script>'


def mock_reports():
    data = reports()
    newest = data[1]
    entries = {row["check_id"]: row for row in newest["results"]}
    values = {
        "FILE-01": dict(files=[dict(path="mock-document", status="needs_review",
                                   actual={"mode": "0666"}, expected={"mode": "0644"},
                                   checks=[{"check": "mode", "status": "vulnerable"}])]),
        "SVC-01": dict(execution_error="SYNTH_SVC_DETAIL"),
        "FW-01": dict(review_reason="SYNTH_FW_DETAIL"),
        "LOG-01": dict(collection_error="SYNTH_LOG_DETAIL"),
    }
    for check_id, state in (("FILE-01", "needs_review"), ("SVC-01", "error"),
                            ("FW-01", "needs_review"), ("LOG-01", "error")):
        item = entries.get(check_id)
        if item is None:
            item = result(check_id, state)
            newest["results"].append(item)
        item.update(status=state, evidence=MARKERS[check_id], recommendation="SYNTH_MANUAL_REVIEW",
                    details=values[check_id])
    entries["FILE-01"]["evidence"] += " " + INERT
    return data


def disk_hashes(root):
    return {p.name: sha256(p.read_bytes()).hexdigest() for p in root.iterdir() if p.is_file()}


def embedded(page):
    return json.loads(page.split(START, 1)[1].split(END, 1)[0])


def c_rows(data):
    return {r["check_id"]: r for r in data["groups"][0]["reports"][0]["results"] if "c_detail" in r}


class FixtureCase(unittest.TestCase):
    def setUp(self):
        self.temp = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.store_path = self.temp / "reports"
        self.store = ReportStore(self.store_path)
        self.input_reports = mock_reports()
        self.output = self.temp / "preview.html"

    def setup_input(self):
        return [self.store.save(report) for report in self.input_reports]

    def generate(self, *, details=False, original=False, mock=True):
        hashes = disk_hashes(self.store_path)
        with patch.object(ReadOnlyReportStore, "save", side_effect=AssertionError("write forbidden")) as save:
            build(ReadOnlyReportStore(self.store_path), TARGETS, self.output,
                  include_c_details=details, include_original=original, mock=mock)
        save.assert_not_called()
        self.assertEqual(disk_hashes(self.store_path), hashes)
        return self.output.read_text(encoding="utf-8")

    def run_cli(self, *flags):
        hashes = disk_hashes(self.store_path)
        args = [sys.executable, "-B", "-X", "utf8", "reportstore_dashboard.py",
                "--store-copy", str(self.store_path), "--target", TARGETS[0],
                "--target", TARGETS[1], "--output", str(self.output), *flags]
        proc = subprocess.run(args, capture_output=True, encoding="utf-8", check=False)
        self.assertEqual(disk_hashes(self.store_path), hashes)
        return proc


class CDetailExporterTests(FixtureCase):
    def test_X01_default_output_excludes_c_evidence_and_details(self):
        self.setup_input()
        response = self.run_cli("--mock")
        self.assertEqual(response.returncode, 0, response.stderr)
        page = self.output.read_text(encoding="utf-8")
        self.assertFalse(c_rows(embedded(page)))
        for marker in (*MARKERS.values(), "SYNTH_MANUAL_REVIEW", "SYNTH_LITERAL"):
            self.assertNotIn(marker, page)

    def test_X02_opt_in_cli_preserves_four_original_c_items(self):
        self.setup_input()
        response = self.run_cli("--mock", "--include-c-details")
        self.assertEqual(response.returncode, 0, response.stderr)
        page = self.output.read_text(encoding="utf-8")
        rows = c_rows(embedded(page))
        self.assertEqual(set(rows), set(MARKERS))
        for raw in self.input_reports[1]["results"]:
            if raw["check_id"] in rows:
                self.assertEqual(rows[raw["check_id"]]["c_detail"],
                                 {k: raw[k] for k in ("check_id", "status", "evidence",
                                                       "recommendation", "details", "cvss")})
        self.assertNotIn(INERT, page)
        self.assertNotIn("original_json", page.split(START, 1)[1].split(END, 1)[0])

    def test_X03_explicit_original_opt_in_is_independent_and_includes_raw_evidence(self):
        self.setup_input()
        response = self.run_cli("--include-original")
        self.assertEqual(response.returncode, 0, response.stderr)
        data = embedded(self.output.read_text(encoding="utf-8"))
        self.assertFalse(c_rows(data))
        raw = json.loads(data["groups"][0]["reports"][0]["original_json"])
        self.assertEqual(raw, self.input_reports[1])
        self.assertIn(MARKERS["FILE-01"], raw["results"][1]["evidence"])

    def test_X04_source_flag_and_cvss_distinguish_mock_copy_pending_and_zero(self):
        self.setup_input()
        for mock in (True, False):
            with self.subTest(mock=mock):
                data = embedded(self.generate(details=True, mock=mock))
                self.assertIs(data["mock"], mock)
                rows = {r["check_id"]: r for r in data["groups"][0]["reports"][0]["results"]}
                self.assertIsNone(rows["FILE-01"]["c_detail"]["cvss"]["base_score"])
                self.assertEqual((rows["ACC-01"]["assessment"], rows["ACC-01"]["base_score"]), ("pending", None))
                self.assertEqual((rows["ACC-02"]["assessment"], rows["ACC-02"]["base_score"]), ("scored", 0.0))

    def test_X05_missing_optional_details_must_keep_exporting_valid_report(self):
        del self.input_reports[1]["results"][1]["details"]
        self.setup_input()
        schema = json.loads((Path(os.environ["PYTHONPATH"]) /
            "docs/architecture/json-result-schema-v1.2.schema.json").read_bytes())
        Draft202012Validator(schema).validate(self.input_reports[1])
        response = self.run_cli("--include-c-details", "--mock")
        self.assertEqual(response.returncode, 0, response.stderr)
        data = embedded(self.output.read_text(encoding="utf-8"))
        self.assertEqual(len(data["groups"][0]["reports"]), 2)

    def test_X06_invalid_top_level_detail_type_fails_closed(self):
        paths = self.setup_input()
        self.input_reports[1]["results"][1]["details"] = []
        paths[1].write_text(json.dumps(self.input_reports[1]), encoding="utf-8")
        response = self.run_cli("--include-c-details", "--mock")
        self.assertEqual(response.returncode, 1, response.stderr)
        data = embedded(self.output.read_text(encoding="utf-8"))
        self.assertTrue(data["groups"][0]["error"])
        self.assertEqual(data["groups"][0]["reports"], [])

    def test_X07_empty_detail_objects_do_not_invent_fields(self):
        self.input_reports[1]["results"][1]["details"] = {}
        self.setup_input()
        page = self.generate(details=True)
        self.assertEqual(c_rows(embedded(page))["FILE-01"]["c_detail"]["details"], {})

    def test_X08_explicit_scan_and_source_bytes_remain_unchanged(self):
        self.setup_input()
        response = self.run_cli("--target", TARGETS[0], "--mock", "--include-c-details")
        self.assertEqual(response.returncode, 0, response.stderr)
        hashes = disk_hashes(self.store_path)
        choice = self.input_reports[0]["scan_id"]
        data = build(ReadOnlyReportStore(self.store_path), [TARGETS[0]], self.output,
                     include_c_details=True, scan_id=choice, mock=True)
        self.assertEqual(data["requested_scan_id"], choice)
        self.assertEqual(disk_hashes(self.store_path), hashes)


class CDetailBrowserTests(FixtureCase):
    def browser(self, checks, *, details=True, mock=True):
        page = self.generate(details=details, mock=mock)
        script = """
const by = id => document.getElementById(id);
const select = (id, value) => {
  by(id).value = value; by(id).dispatchEvent(new Event("change"));
};
const check = (condition, label) => { if (!condition) throw new Error(label); };
try {
""" + checks + """
  document.documentElement.dataset.audit = "pass";
} catch(e) {
  document.documentElement.dataset.audit = "fail";
  document.documentElement.dataset.auditFailure = e.message;
}
"""
        digest = base64.b64encode(sha256(script.encode()).digest()).decode("ascii")
        page = page.replace("script-src ", f"script-src 'sha256-{digest}' ", 1)
        page = page.replace("</body>", f"<script>{script}</script></body>", 1)
        self.output.write_text(page, encoding="utf-8")
        browser = os.environ["SECUREOPS_DASH_EDGE"]
        result = subprocess.run([browser, "--headless", "--disable-gpu", "--disable-background-networking",
                                 "--disable-sync", "--disable-component-update", "--no-first-run",
                                 "--host-resolver-rules=MAP * ~NOTFOUND",
                                 f"--user-data-dir={self.temp / 'edge'}", "--dump-dom", self.output.as_uri()],
                                capture_output=True, encoding="utf-8", errors="replace", timeout=25)
        tag = next((line for line in result.stdout.splitlines() if line.startswith("<html")), "")
        self.assertEqual(result.returncode, 0, tag)
        self.assertIn('data-audit="pass"', tag)

    def test_UI01_real_generator_renders_all_c_detail_boundaries(self):
        self.setup_input()
        self.browser("""
const detail = by("c-result-details").textContent;
for (const value of ["SYNTH_FILE_EVIDENCE", "0666", "0644", "하위 검사", "vulnerable",
                      "SYNTH_SVC_ERROR", "SYNTH_SVC_DETAIL", "SYNTH_FW_REVIEW", "SYNTH_FW_DETAIL",
                      "SYNTH_LOG_ERROR", "SYNTH_LOG_DETAIL", "수동 검토", "null", "0점이 아닙니다"]) {
  check(detail.includes(value), value);
}
check(!by("inert-audit-marker"), "unexpected DOM element from evidence");
check(detail.includes("SYNTH_LITERAL"), "literal evidence missing");
check(by("check-rows").textContent.includes("0.0") && by("check-rows").textContent.includes("pending"), "CVSS");
check(by("source").textContent.includes("MOCK"), "MOCK");
select("before-select", "demo-ubuntu-before");
select("after-select", "demo-ubuntu-after");
check(!by("comparison-table").hidden && by("comparison-rows").childNodes.length > 0, "compare");
select("target-select", "1");
check(by("comparison-table").hidden && by("history-rows").rows.length === 1, "Rocky");
""")

    def test_UI02_flag_off_never_adds_c_details_to_display(self):
        self.setup_input()
        self.browser("""
const detail = by("c-result-details").textContent;
check(detail.includes("상세 근거 미포함"), "omission notice");
check(!detail.includes("SYNTH_"), "off mode included evidence");
""", details=False)

    def test_UI03_valid_v12_object_shaped_files_must_not_break_d_overview(self):
        self.input_reports[1]["results"][1]["details"]["files"] = {"unexpected": "SYNTH_OBJECT"}
        self.setup_input()
        self.browser("""
check(by("fatal").hidden && !by("detail").hidden, "D overview hidden by malformed C files object");
check(by("check-rows").rows.length > 0, "D checks not rendered");
""")

    def test_UI04_null_file_row_must_not_block_history_switch(self):
        self.input_reports[2]["results"][0]["details"]["files"] = [None]
        self.setup_input()
        self.browser("""
check(by("identity").textContent.includes("demo-ubuntu-after"), "initial scan");
select("target-select", "1");
check(by("identity").textContent.includes("demo-rocky-only"), "stale D detail after switch");
check(by("comparison-table").hidden, "Rocky comparison must remain disabled");
""")

    def test_UI05_string_shaped_files_must_not_fabricate_file_rows(self):
        self.input_reports[1]["results"][1]["details"]["files"] = "SYNTH_STRING"
        self.setup_input()
        self.browser("""
const detail = by("c-result-details").textContent;
check(!detail.includes("파일별 종합 상태: undefined"), "fabricated file rows");
check(by("fatal").hidden && by("check-rows").rows.length > 0, "D checks unavailable");
""")

    def test_UI06_non_mock_is_labeled_reportstore_copy(self):
        self.setup_input()
        self.browser("""
check(by("source").textContent.includes("ReportStore 사본"), "missing ReportStore copy label");
check(!by("source").textContent.includes("실환경"), "invented live provenance");
""", mock=False)


def make_evidence(path):
    path.mkdir(exist_ok=False)
    with TemporaryDirectory() as tmp:
        root = Path(tmp) / "reports"
        store = ReportStore(root)
        for report in mock_reports():
            store.save(report)
        before = disk_hashes(root)
        for name, include in (("synthetic-default.html", False), ("synthetic-c-details.html", True)):
            build(ReadOnlyReportStore(root), TARGETS, path / name, include_c_details=include, mock=True)
        after = disk_hashes(root)
        assert before == after
        (path / "reportstore-hashes.json").write_text(json.dumps(dict(before=before, after=after), indent=2) + "\n",
                                                      encoding="utf-8")


if __name__ == "__main__":
    make_evidence(Path(sys.argv[1]))
