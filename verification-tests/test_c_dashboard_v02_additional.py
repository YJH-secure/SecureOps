"""Supplemental v02 checks using the unchanged D v01 test harness."""

from test_c_dashboard_candidate import CDetailBrowserTests, FixtureCase


class V02AdditionalChecks(FixtureCase):
    browser = CDetailBrowserTests.browser

    def test_E01_mixed_file_rows_render_valid_rows_only(self):
        self.input_reports[1]["results"][1]["details"]["files"] += [
            None, "string-row", [], {}, {"path": " ", "status": "pass"},
            {"path": "ghost", "status": "made_up"},
            {"path": "mock-with-raw-checks", "status": "needs_review",
             "actual": None, "checks": {"audit": "unsupported-format"}},
        ]
        self.setup_input()
        self.browser("""
const host = by("c-result-details");
const headings = Array.from(host.querySelectorAll("h3"), n => n.textContent);
check(headings.includes("mock-document") && headings.includes("mock-with-raw-checks"), "valid rows");
check(!headings.includes("ghost") && !host.textContent.includes("파일별 종합 상태: undefined"), "fake row");
check(host.textContent.includes("파일 행 6개"), "mixed-row omitted count");
check(host.textContent.includes("하위 검사 표시 형식 미지원"), "unsupported checks");
check(host.textContent.includes('"actual": null'), "explicit actual null");
check(host.textContent.includes("unsupported-format") && host.textContent.includes('"path": "ghost"'),
      "raw details altered");
check(by("fatal").hidden && by("check-rows").rows.length > 0, "D detailed results missing");
""")

    def test_E02_c_exception_after_selection_keeps_d_identity_history_and_comparison_consistent(self):
        rocky = self.input_reports[2]["results"][0]
        rocky["details"].update(force_fixture_c_exception=True, files=[])
        rocky["evidence"] = "SYNTH_ROCKY_EPHEMERAL_DETAIL"
        self.setup_input()
        self.browser("""
select("before-select", "demo-ubuntu-before");
select("after-select", "demo-ubuntu-after");
check(!by("comparison-table").hidden, "Ubuntu baseline comparison");
check(by("c-result-details").textContent.includes("SYNTH_FILE_EVIDENCE"), "Ubuntu initial detail");

const original = Object.hasOwn;
let injected = 0;
Object.hasOwn = (value, key) => {
  if (key === "files" && value?.force_fixture_c_exception === true) {
    injected++;
    throw new Error("synthetic C-only rendering exception");
  }
  return original(value, key);
};
try {
  select("target-select", "1");
  const detail = by("c-result-details").textContent;
  check(injected === 1, "C-only fault hook not exercised");
  check(detail.includes("C 상세 표시를 완료하지 못했습니다"), "C fallback missing");
  check(!detail.includes("SYNTH_FILE_EVIDENCE") && !detail.includes("SYNTH_ROCKY_EPHEMERAL_DETAIL"),
        "partial or stale C detail");
  check(by("fatal").hidden && !by("detail").hidden, "D was hidden");
  check(by("identity").textContent.includes("demo-rocky-only"), "stale D identity");
  check(by("history-rows").rows.length === 1 && by("history-rows").textContent.includes("demo-rocky-only"),
        "D history not updated");
  check(by("check-rows").rows.length === 1 && by("check-rows").textContent.includes("FILE-01"), "D rows");
  check(by("detail-note").textContent.includes("N/A"), "D summary not updated");
  check(by("comparison-table").hidden && by("after-select").disabled, "stale comparison");
  select("target-select", "0");
  check(by("identity").textContent.includes("demo-ubuntu-after") &&
        by("c-result-details").textContent.includes("SYNTH_FILE_EVIDENCE"), "switch back");
  check(by("comparison-table").hidden && !by("after-select").disabled, "comparison reset");
} finally {
  Object.hasOwn = original;
}
""")

    def test_E03_absent_details_in_browser_keep_evidence_and_d_summary(self):
        del self.input_reports[1]["results"][1]["details"]
        self.setup_input()
        self.browser("""
const file = Array.from(by("c-result-details").children).find(
  item => item.tagName === "DETAILS" && item.firstElementChild.textContent.includes("FILE-01"));
check(Boolean(file) && file.textContent.includes("SYNTH_FILE_EVIDENCE"), "file evidence lost");
check(file.textContent.includes("세부 details 미제공"), "missing detail notice");
check(!file.textContent.includes("파일별 종합 상태"), "fabricated detail");
check(by("fatal").hidden && by("check-rows").textContent.includes("FILE-01"), "D summary unavailable");
""")
