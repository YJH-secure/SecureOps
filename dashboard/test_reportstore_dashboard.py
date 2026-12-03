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

from core.storage import ReportStore
from demo_dashboard import TARGETS, make_preview, reports
from reportstore_dashboard import ReadOnlyReportStore, build, snapshot


class ReportStoreDashboardTests(unittest.TestCase):
    def setUp(self):
        self.scratch = Path(self.enterContext(TemporaryDirectory()))
        self.root = self.scratch / "reports"
        self.output = self.scratch / "index.html"
        self.store = ReportStore(self.root)
        self.reports = reports()
        self.paths = [self.store.save(report) for report in self.reports]
        self.reader = ReadOnlyReportStore(self.root)

    def test_explicit_scan_uses_public_load_and_preserves_json_values(self):
        expected = self.reports[0]
        with patch.object(self.reader, "load", wraps=self.reader.load) as load:
            data = snapshot(self.reader, [TARGETS[0]], scan_id=expected["scan_id"], include_original=True)
        load.assert_called_once_with(TARGETS[0], expected["scan_id"])
        self.assertIsNone(data["groups"][0]["selection_error"])
        self.assertEqual(json.loads(data["groups"][0]["reports"][1]["original_json"]), expected)

    def test_five_status_counts_and_compliance(self):
        ubuntu, rocky = snapshot(self.reader, TARGETS)["groups"]
        newest = ubuntu["reports"][0]
        self.assertEqual(newest["counts"], {"pass": 1, "vulnerable": 2, "error": 1,
                                             "needs_review": 1, "not_applicable": 1})
        self.assertEqual(newest["pass_rate"], "33.3%")
        self.assertTrue(rocky["reports"][0]["pass_rate"].startswith("N/A"))
        self.assertTrue(all(row["severity"] is None for row in newest["results"]))

    def test_cvss_pending_null_stays_distinct_from_scored_zero(self):
        newest = snapshot(self.reader, TARGETS)["groups"][0]["reports"][0]
        rows = {row["check_id"]: row for row in newest["results"]}
        self.assertEqual(rows["ACC-01"]["assessment"], "pending")
        self.assertIsNone(rows["ACC-01"]["base_score"])
        self.assertEqual((rows["ACC-02"]["assessment"], rows["ACC-02"]["base_score"]), ("scored", 0.0))
        self.assertEqual(newest["assessments"], {"scored": 1, "pending": 1, "not_applicable": 4})

    def test_history_uses_scan_ids_and_orders_by_instant(self):
        first, second = snapshot(self.reader, TARGETS)["groups"]
        self.assertEqual([row["scan_id"] for row in first["reports"]], ["demo-ubuntu-after", "demo-ubuntu-before"])
        self.assertGreater(first["reports"][0]["utc_order"], first["reports"][1]["utc_order"])
        self.assertEqual([row["scan_id"] for row in second["reports"]], ["demo-rocky-only"])

    def test_missing_scan_is_explicit_and_keeps_other_history(self):
        data = snapshot(self.reader, [TARGETS[0]], scan_id="missing")
        group = data["groups"][0]
        self.assertEqual(data["requested_scan_id"], "missing")
        self.assertIsNotNone(group["selection_error"])
        self.assertIsNone(group["error"])
        self.assertEqual(len(group["reports"]), 2)
        self.assertEqual(snapshot(self.reader, ["missing"])["groups"][0]["reports"], [])

    def test_corrupt_json_has_no_partial_history(self):
        self.paths[2].write_bytes(b"{ broken")
        for group in snapshot(self.reader, TARGETS)["groups"]:
            self.assertIsNotNone(group["error"])
            self.assertFalse(group["reports"])

    def test_v11_is_excluded_from_display_and_explicit_selection(self):
        v11 = {"schema_version": "1.1", "scan_id": "old-v11", "target_id": TARGETS[0],
               "os": "ubuntu-24.04", "scanned_at": "2026-11-27T00:00:00Z",
               "results": [{"check_id": "SSH-01", "status": "pass", "severity": "low",
                            "evidence": "합성", "recommendation": "합성"}]}
        self.store.save(v11)
        group = snapshot(self.reader, [TARGETS[0]], scan_id="old-v11")["groups"][0]
        self.assertIn("버전", group["selection_error"])
        self.assertNotIn("old-v11", [row["scan_id"] for row in group["reports"]])

    def test_source_bytes_unchanged_and_store_directory_not_created(self):
        fingerprint = lambda: {p.name: sha256(p.read_bytes()).hexdigest() for p in self.root.iterdir()}
        before = fingerprint()
        build(self.reader, TARGETS, self.output)
        self.assertEqual(fingerprint(), before)
        with self.assertRaises(TypeError):
            self.reader.save(self.reports[0])
        with self.assertRaises(ValueError):
            build(self.reader, TARGETS, self.root / "output.html")
        with self.assertRaises(FileNotFoundError):
            ReadOnlyReportStore(self.scratch / "missing-store")
        self.assertFalse((self.scratch / "missing-store").exists())
        self.assertEqual(fingerprint(), before)

    def test_original_json_opt_in_and_html_data_encoding(self):
        marker = "</script> 합성 텍스트 & <span>"
        report = self.reports[2] | {"scan_id": "special"}
        report["results"][0]["details"]["marker"] = marker
        self.store.save(report)
        build(self.reader, [TARGETS[1]], self.output)
        private = self.output.read_text(encoding="utf-8")
        self.assertNotIn("original_json", private.split('id="snapshot-data">', 1)[1].split("</script>", 1)[0])
        self.assertNotIn("marker", private)
        build(self.reader, [TARGETS[1]], self.output, include_original=True)
        embedded = self.output.read_text(encoding="utf-8").split('id="snapshot-data">', 1)[1].split("</script>", 1)[0]
        self.assertNotIn("</script>", embedded)
        selected = next(row for row in json.loads(embedded)["groups"][0]["reports"] if row["scan_id"] == "special")
        self.assertEqual(json.loads(selected["original_json"])["results"][0]["details"]["marker"], marker)

    def test_cli_missing_and_corrupt_are_nonzero_and_render_reason(self):
        def run():
            return subprocess.run([sys.executable, "-B", "-X", "utf8", "reportstore_dashboard.py",
                                   "--store-copy", str(self.root), "--target", TARGETS[0],
                                   "--scan-id", "missing", "--output", str(self.output)],
                                  capture_output=True, encoding="utf-8", check=False)

        self.assertEqual(run().returncode, 1)
        self.assertTrue(self.output.is_file())
        self.paths[0].write_bytes(b"{ broken")
        self.assertEqual(run().returncode, 1)
        embedded = self.output.read_text(encoding="utf-8").split('id="snapshot-data">', 1)[1].split("</script>", 1)[0]
        self.assertIsNotNone(json.loads(embedded)["groups"][0]["error"])


def browser_smoke():
    """Exercise the static preview's actual UI in an installed Edge executable."""
    browser = Path(os.environ["SECUREOPS_DASH_EDGE"])
    script = """
const get = id => document.getElementById(id);
const visible = id => !get(id).hidden && get(id).getClientRects().length > 0;
const choose = (id, value) => {
  get(id).value = value;
  get(id).dispatchEvent(new Event("change"));
};
const checks = [];
const expect = (condition, label) => {
  if (!condition) throw new Error(label);
  checks.push(label);
};
try {
  expect(!visible("fatal") && get("source").textContent.includes("MOCK"), "source");
  expect(visible("detail") && get("identity").textContent.includes("demo-ubuntu-after"), "latest");
  expect(get("status-cards").children.length === 5, "states");
  expect(get("check-rows").textContent.includes("0.0") &&
    get("check-rows").textContent.includes("pending"), "cvss");
  expect(JSON.parse(get("original-json").textContent).results.length === 6, "original");
  expect(!visible("comparison-table"), "no-default-comparison");
  choose("before-select", "demo-ubuntu-before");
  choose("after-select", "demo-ubuntu-after");
  expect(visible("comparison-table") && get("comparison-rows").textContent.includes("기록 없음"), "pair");
  choose("before-select", "demo-ubuntu-after");
  expect(!visible("comparison-table"), "same-scan");
  choose("after-select", "demo-ubuntu-before");
  expect(!visible("comparison-table"), "reversed");
  choose("target-select", "1");
  expect(!visible("comparison-table") && get("before-select").disabled, "single-scan");
  choose("target-select", "0");
  get("history-rows").lastElementChild.querySelector("button").click();
  expect(get("identity").textContent.includes("demo-ubuntu-before"), "select-history");
  document.documentElement.dataset.browserTest = "pass";
} catch (error) {
  document.documentElement.dataset.browserTest = "fail";
  document.documentElement.dataset.browserError = error.message;
}
document.documentElement.dataset.browserChecks = checks.join(",");
"""
    with TemporaryDirectory(prefix="secureops-dashboard-edge-") as tmp:
        root = Path(tmp)
        preview = root / "browser-check.html"
        make_preview(preview)
        integrity = base64.b64encode(sha256(script.encode("utf-8")).digest()).decode("ascii")
        html = preview.read_text(encoding="utf-8").replace("script-src ", f"script-src 'sha256-{integrity}' ", 1)
        preview.write_text(html.replace("</body>", f"<script>{script}</script></body>", 1), encoding="utf-8")
        process = subprocess.run([str(browser), "--headless", "--disable-gpu",
                                  "--disable-background-networking", "--disable-sync",
                                  "--disable-component-update", "--no-first-run",
                                  "--host-resolver-rules=MAP * ~NOTFOUND",
                                  f"--user-data-dir={root / 'profile'}", "--dump-dom", preview.as_uri()],
                                 capture_output=True, encoding="utf-8", errors="replace", timeout=25)
        opening_tag = next((line for line in process.stdout.splitlines() if line.startswith("<html")), "")
        if process.returncode or 'data-browser-test="pass"' not in opening_tag:
            raise SystemExit(f"Browser result missing or failed. Exit {process.returncode}. {opening_tag}")
        print("Edge UI PASS", opening_tag)


if __name__ == "__main__":
    browser_smoke()
