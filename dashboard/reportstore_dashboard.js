(() => {
  "use strict";
  const node = id => document.getElementById(id);
  const write = (id, value) => { node(id).textContent = value; };
  const labels = {
    pass: "정상", vulnerable: "취약", error: "오류",
    needs_review: "검토 필요", not_applicable: "해당 없음",
  };
  const cvss = result => {
    if (result.assessment === "scored") {
      return `평가 완료 · ${result.base_score.toFixed(1)} · ${result.rating}`;
    }
    return result.assessment === "pending" ? "미평가 (pending)" : "해당 없음";
  };
  const description = result => result ? `${labels[result.status]} / ${cvss(result)}` : "기록 없음";
  const addRow = (id, values) => {
    const row = node(id).insertRow();
    for (const value of values) row.insertCell().textContent = value;
    return row;
  };
  const options = (id, items) => {
    node(id).replaceChildren(...items.map(([value, label]) => new Option(label, value)));
  };
  let group;
  let data;


  const isObject = value => value !== null && typeof value === "object" && !Array.isArray(value);

  function showCDetailsUnsafe(report) {
    const host = node("c-result-details");
    host.replaceChildren();
    host.className = "provenance panel";
    if (!report) return;
    const title = document.createElement("h2");
    title.textContent = "C 모듈 상세 근거";
    host.append(title);
    const rows = report.results.filter(r => ["FILE-01","SVC-01","FW-01","LOG-01"].includes(r.check_id));
    const text = (parent, tag, value) => {
      const el = document.createElement(tag);
      el.textContent = typeof value === "string" ? value : JSON.stringify(value, null, 2);
      parent.append(el); return el;
    };
    if (!rows.length) text(host, "p", "이 보고서에는 C 모듈 결과가 없습니다.");
    for (const row of rows) {
      const box = document.createElement("details");
      text(box, "summary", row.check_id + " · " + (labels[row.status] || row.status));
      host.append(box);
      const d = row.c_detail;
      if (!isObject(d)) {text(box, "p", "상세 근거 미포함. 승인된 사본에서 --include-c-details로 다시 생성하세요. 미포함을 진단 오류로 해석하지 않습니다.");continue;}
      text(box, "p", "원본 상태를 표시합니다. 하위 pass가 종합 pass나 서비스 설치 성공을 의미하지 않습니다.");
      text(box, "h3", "진단 근거"); text(box, "pre", d.evidence);
      text(box, "h3", "권고사항"); text(box, "pre", d.recommendation);
      const cv = document.createElement("details");
      text(cv, "summary", "CVSS 원본"); text(cv, "pre", d.cvss); box.append(cv);
      if (d.cvss?.base_score == null) text(box, "p", "CVSS 점수 없음은 0점이 아닙니다.");
      const details = isObject(d.details) ? d.details : null;
      if (!details) text(box, "p", "세부 details 미제공 또는 표시 지원 형식이 아닙니다. 원본 판정은 유지합니다.");
      const hasFiles = details !== null && Object.hasOwn(details, "files");
      const files = row.check_id === "FILE-01" && hasFiles && Array.isArray(details.files) ? details.files : [];
      if (row.check_id === "FILE-01" && hasFiles && !Array.isArray(details.files)) {
        text(box, "p", "파일별 근거의 표시 지원 형식이 아닙니다. files는 배열이어야 하며 상세 원문에서 확인할 수 있습니다.");
      }
      let skipped = 0;
      for (const f of files) {
        if (!isObject(f) || typeof f.path !== "string" || !f.path.trim() ||
            typeof f.status !== "string" || !Object.hasOwn(labels, f.status)) {skipped++;continue;}
        text(box, "h3", f.path);
        text(box, "p", "파일별 종합 상태: " + f.status);
        if (Object.hasOwn(f,"actual") || Object.hasOwn(f,"expected")) {
          const values = {};
          if (Object.hasOwn(f,"actual")) values.actual = f.actual;
          if (Object.hasOwn(f,"expected")) values.expected = f.expected;
          text(box, "h4", "실제값 / 기대값"); text(box, "pre", values);
        }
        if (Array.isArray(f.checks)) {
          text(box, "h4", "하위 검사"); text(box, "pre", f.checks);
        } else if (Object.hasOwn(f,"checks")) {
          text(box, "p", "하위 검사 표시 형식 미지원. 상세 원문을 확인하세요.");
        }
      }
      if (skipped) text(box, "p", "유효한 path·status를 확인하지 못한 파일 행 " + skipped + "개는 표시에 사용하지 않았습니다. 상세 원문은 보존합니다.");
      if (!Object.hasOwn(d,"details")) continue;
      const raw = document.createElement("details");
      text(raw, "summary", "상세 원문 · 오류와 수동 검토 근거 포함");
      const scroll = document.createElement("div");scroll.className = "table-scroll";
      text(scroll, "pre", d.details);raw.append(scroll);box.append(raw);
    }
  }

  function showCDetails(report) {
    const host = node("c-result-details");
    if (!host) return;
    host.replaceChildren();
    try {
      showCDetailsUnsafe(report);
    } catch {
      host.replaceChildren();
      if (report) {
        const notice = document.createElement("p");
        notice.textContent = "C 상세 표시를 완료하지 못했습니다. D 요약·이력은 유지되며 원본 JSON에서 근거를 확인하세요.";
        host.append(notice);
      }
    }
  }

  function showDetail(report) {
    showCDetails(null);
    node("detail").hidden = !report;
    for (const id of ["identity", "status-cards", "check-rows", "original-json"]) {
      node(id).replaceChildren();
    }
    node("original").open = false;
    if (!report) return;
    for (const value of [report.target_id, report.os, report.scan_id, report.scanned_at]) {
      const item = document.createElement("span");
      item.textContent = value;
      node("identity").append(item);
    }
    for (const [status, label] of Object.entries(labels)) {
      const card = document.createElement("div");
      card.className = `status-card s-${status}`;
      const heading = document.createElement("span");
      heading.textContent = label;
      const count = document.createElement("strong");
      count.textContent = report.counts[status];
      card.append(heading, count);
      node("status-cards").append(card);
    }
    const a = report.assessments;
    write("detail-note", `이행률 ${report.pass_rate} · CVSS 평가 완료 ${a.scored} · 미평가 ${a.pending} · 해당 없음 ${a.not_applicable}`);
    for (const result of report.results) {
      addRow("check-rows", [
        result.check_id, `${labels[result.status]} (${result.status})`,
        result.severity ?? "v1.2 계약에 없음", cvss(result),
      ]);
    }
    const original = report.original_json;
    write("original-note", original
      ? "저장 보고서의 JSON 값입니다. 읽기 쉽게 들여쓰기를 적용했습니다."
      : "이 스냅샷에는 원본 JSON을 포함하지 않았습니다.");
    write("original-json", original ?? "");
    showCDetails(report);
  }

  function compare() {
    node("comparison-rows").replaceChildren();
    node("comparison-table").hidden = true;
    const reports = group.reports;
    if (reports.length < 2) {
      write("comparison-note", "비교하려면 동일 대상의 v1.2 보고서가 두 건 이상 필요합니다.");
      return;
    }
    const before = reports.find(report => report.scan_id === node("before-select").value);
    const after = reports.find(report => report.scan_id === node("after-select").value);
    if (!before || !after || !node("before-select").value || !node("after-select").value) {
      write("comparison-note", "이전과 이후 보고서를 각각 선택하세요.");
      return;
    }
    if (before.target_id !== after.target_id || before.scan_id === after.scan_id || before.utc_order >= after.utc_order) {
      write("comparison-note", "서로 다른 보고서를 진단 시각 순서대로 선택하세요.");
      return;
    }
    const older = new Map(before.results.map(row => [row.check_id, row]));
    const newer = new Map(after.results.map(row => [row.check_id, row]));
    for (const id of new Set([...older.keys(), ...newer.keys()])) {
      addRow("comparison-rows", [id, description(older.get(id)), description(newer.get(id))]);
    }
    write("comparison-note", "두 보고서의 기록을 check_id별로 표시합니다.");
    node("comparison-table").hidden = false;
  }

  function showTarget() {
    group = data.groups[Number(node("target-select").value)];
    node("history-rows").replaceChildren();
    write("history-note", group.error ?? group.selection_error ??
      `JSON v1.2 진단 ${group.reports.length}건`);
    const scans = [["", "보고서 선택"]];
    for (const report of group.reports) {
      const row = addRow("history-rows", [report.scan_id, report.os, report.scanned_at, ""]);
      const button = document.createElement("button");
      button.type = "button";
      button.className = "view-button";
      button.textContent = "결과 보기";
      button.setAttribute("aria-label", `${report.scan_id} 결과 보기`);
      button.addEventListener("click", () => showDetail(report));
      row.lastElementChild.append(button);
      scans.push([report.scan_id, report.scan_id]);
    }
    for (const id of ["before-select", "after-select"]) {
      options(id, scans);
      node(id).disabled = group.reports.length < 2;
    }
    const requested = data.requested_scan_id;
    showDetail(requested ? group.reports.find(report => report.scan_id === requested && !group.selection_error)
                         : group.reports[0]);
    compare();
  }

  try {
    data = JSON.parse(node("snapshot-data").textContent);
    write("source", data.mock ? "합성 MOCK · 로컬 표시 검증" : "ReportStore 사본 · JSON v1.2");
    options("target-select", data.groups.map((item, index) => [index, item.target_id]));
    node("target-select").addEventListener("change", showTarget);
    node("before-select").addEventListener("change", compare);
    node("after-select").addEventListener("change", compare);
    showTarget();
  } catch {
    node("fatal").hidden = false;
  }
})();
