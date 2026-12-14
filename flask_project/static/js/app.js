(() => {
  let latestReport = null;

  const fileInput = document.getElementById("fileInput");
  const fileList = document.getElementById("fileList");
  const codeEditor = document.getElementById("codeEditor");
  const filenameInput = document.getElementById("filenameInput");
  const scanError = document.getElementById("scanError");

  function setText(el, text) {
    el.textContent = text;
  }

  fileInput.addEventListener("change", () => {
    fileList.innerHTML = "";
    for (const f of fileInput.files) {
      const li = document.createElement("li");
      li.textContent = `${f.name} (${(f.size / 1024).toFixed(1)} KB)`;
      fileList.appendChild(li);
    }
  });

  document.getElementById("btnLoadSample").addEventListener("click", async () => {
    const res = await fetch("/api/sample");
    const data = await res.json();
    filenameInput.value = data.filename;
    codeEditor.value = data.content;
  });

  async function runScan() {
    setText(scanError, "");
    const formData = new FormData();
    for (const f of fileInput.files) {
      formData.append("files", f);
    }
    if (codeEditor.value.trim()) {
      formData.append("code", codeEditor.value);
      formData.append("filename", filenameInput.value.trim() || "snippet.py");
    }

    const res = await fetch("/api/scan", { method: "POST", body: formData });
    const data = await res.json();
    if (!res.ok) {
      setText(scanError, data.error || "Scan failed.");
      return;
    }
    latestReport = data;
    renderReport(data);
  }

  function renderReport(report) {
    document.getElementById("dashboard").classList.remove("hidden");
    document.getElementById("findings").classList.remove("hidden");
    document.getElementById("compare").classList.remove("hidden");

    const s = report.summary;
    const c = s.severity_counts;
    const metrics = [
      ["Files Scanned", s.total_files_scanned],
      ["Total Findings", s.total_vulnerabilities],
      ["Critical", c.critical],
      ["High", c.high],
      ["Medium", c.medium],
      ["Low", c.low],
      ["Approx. Score", `${s.score}/100`],
    ];

    const metricsGrid = document.getElementById("metricsGrid");
    metricsGrid.innerHTML = "";
    for (const [label, value] of metrics) {
      const cell = document.createElement("div");
      cell.className = "metric-cell";
      const lbl = document.createElement("div");
      lbl.className = "metric-label";
      lbl.textContent = label;
      const val = document.createElement("div");
      val.className = "metric-value";
      val.textContent = String(value);
      cell.append(lbl, val);
      metricsGrid.appendChild(cell);
    }

    setText(document.getElementById("scoreDisclaimer"), s.disclaimer);

    const toolsPanel = document.getElementById("toolsPanel");
    toolsPanel.innerHTML = "";
    for (const key of ["ast_engine", "bandit", "semgrep"]) {
      const t = report.tools[key];
      const box = document.createElement("div");
      box.className = "tool-item";
      const title = document.createElement("strong");
      title.textContent = `${t.name} — ${t.status}`;
      const msg = document.createElement("p");
      msg.className = "muted";
      msg.textContent = t.message;
      box.append(title, msg);
      toolsPanel.appendChild(box);
    }

    const tbody = document.getElementById("findingsBody");
    tbody.innerHTML = "";
    for (const finding of report.findings) {
      const tr = document.createElement("tr");
      const cells = [
        finding.id,
        finding.severity,
        finding.vulnerability_name,
        `${finding.file_name}:${finding.line_number}`,
        finding.tool,
      ];
      cells.forEach((val, idx) => {
        const td = document.createElement("td");
        td.textContent = val;
        if (idx === 1) td.className = `sev-${finding.severity}`;
        tr.appendChild(td);
      });
      tr.addEventListener("click", () => renderComparison(finding));
      tbody.appendChild(tr);
    }

    if (report.findings.length > 0) {
      renderComparison(report.findings[0]);
    } else {
      document.getElementById("comparisonDetail").textContent = "No findings to compare.";
    }
  }

  function renderComparison(finding) {
    const container = document.getElementById("comparisonDetail");
    container.innerHTML = "";

    const heading = document.createElement("h3");
    heading.textContent = `${finding.id} · ${finding.vulnerability_name} (${finding.file_name}:${finding.line_number})`;

    const exp = document.createElement("p");
    exp.textContent = `Explanation: ${finding.explanation}`;

    const impact = document.createElement("p");
    impact.textContent = `Security Impact: ${finding.security_impact}`;

    const rec = document.createElement("p");
    rec.textContent = `Recommended Solution: ${finding.recommended_solution}`;

    const grid = document.createElement("div");
    grid.className = "diff-grid";

    const beforeWrap = document.createElement("div");
    const beforeTitle = document.createElement("strong");
    beforeTitle.textContent = "Before (Vulnerable Code)";
    const beforePre = document.createElement("pre");
    beforePre.textContent = finding.before_code;
    beforeWrap.append(beforeTitle, beforePre);

    const afterWrap = document.createElement("div");
    const afterTitle = document.createElement("strong");
    afterTitle.textContent = "After (Secure Code)";
    const afterPre = document.createElement("pre");
    afterPre.textContent = finding.after_code;
    afterWrap.append(afterTitle, afterPre);

    grid.append(beforeWrap, afterWrap);

    const why = document.createElement("p");
    why.className = "muted";
    why.textContent = `Why this fixes the issue: ${finding.change_explanation}`;

    container.append(heading, exp, impact, rec, grid, why);
  }

  async function downloadReport(endpoint, filename) {
    if (!latestReport) return;
    const res = await fetch(endpoint, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(latestReport),
    });
    if (!res.ok) {
      const err = await res.json();
      setText(scanError, err.error || "Export failed.");
      return;
    }
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    a.click();
    URL.revokeObjectURL(url);
  }

  document.getElementById("btnScan").addEventListener("click", runScan);
  document.getElementById("btnScanTop").addEventListener("click", runScan);
  document.getElementById("btnExportJson").addEventListener("click", () =>
    downloadReport("/api/export/json", "securecode-report.json")
  );
  document.getElementById("btnExportPdf").addEventListener("click", () =>
    downloadReport("/api/export/pdf", "securecode-report.pdf")
  );
})();
