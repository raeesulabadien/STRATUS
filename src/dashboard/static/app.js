/* STRATUS Cloud IaC Security & Threat Intelligence — Frontend Controller */
(() => {
  "use strict";

  const state = {
    health: null,
    currentScan: null,
    currentView: "scan",
    selectedFiles: [],
    filters: {
      source: "ALL",
      severity: "ALL",
      category: "ALL",
      query: "",
    },
  };

  const $ = (id) => document.getElementById(id);

  function esc(str) {
    return String(str ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function sourceTagHtml(src) {
    if (src === "BOTH_CORROBORATED") return '<span class="src-tag src-both">CORROBORATED</span>';
    if (src === "CHECKOV_ONLY") return '<span class="src-tag src-ckv">CHECKOV ONLY</span>';
    return '<span class="src-tag src-ai">AI ONLY (FILE)</span>';
  }

  function sevBadgeHtml(sev) {
    const s = String(sev || "MEDIUM").toUpperCase();
    return `<span class="badge badge-${s.toLowerCase()}">${esc(s)}</span>`;
  }

  function postureColor(grade) {
    const map = {
      CRITICAL: "var(--coral)",
      HIGH: "var(--rust)",
      MODERATE: "var(--amber)",
      LOW: "var(--indigo)",
      HEALTHY: "var(--sage)",
    };
    return map[grade] || "var(--teal)";
  }

  // ---- View Switching (Top-Level Tabs & Clickable Home Brand) ----
  function switchView(viewName) {
    const requiresScan = ["overview", "findings", "intel"].includes(viewName);
    if (requiresScan && !state.currentScan) {
      viewName = "scan";
    }
    state.currentView = viewName;

    document.querySelectorAll(".nav-tab").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.view === viewName);
    });
    document.querySelectorAll(".page-view").forEach((sec) => {
      sec.classList.toggle("active", sec.id === "view-" + viewName);
    });

    const showContext = Boolean(state.currentScan) && ["overview", "findings", "intel"].includes(viewName);
    $("scanContextBar").classList.toggle("hidden", !showContext);
    window.scrollTo({ top: 0, behavior: "instant" });
  }

  function enableScanViews() {
    document.querySelectorAll(".nav-tab").forEach((btn) => {
      btn.disabled = false;
    });
  }

  // ---- Theme Toggle (Defaults to Clean Light Mode) ----
  function initTheme() {
    const saved = localStorage.getItem("stratus_theme_v2") || "light";
    applyTheme(saved);
    $("themeToggle").addEventListener("click", () => {
      const next = document.documentElement.getAttribute("data-theme") === "light" ? "dark" : "light";
      applyTheme(next);
      localStorage.setItem("stratus_theme_v2", next);
    });
  }

  function applyTheme(theme) {
    document.documentElement.setAttribute("data-theme", theme);
    $("themeIcon").textContent = theme === "light" ? "Dark" : "Light";
  }

  // ---- Navigation & Sub-Tabs ----
  function initNavigation() {
    $("brandHomeBtn").addEventListener("click", () => switchView("scan"));

    document.querySelectorAll(".nav-tab").forEach((btn) => {
      btn.addEventListener("click", () => {
        if (!btn.disabled) switchView(btn.dataset.view);
      });
    });

    document.querySelectorAll("[data-jump]").forEach((btn) => {
      btn.addEventListener("click", () => switchView(btn.dataset.jump));
    });

    $("btnViewAllReports").addEventListener("click", () => switchView("reports"));

    // Scan input sub-tabs
    document.querySelectorAll(".tab-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        document.querySelectorAll(".tab-btn").forEach((b) => b.classList.remove("active"));
        document.querySelectorAll(".tab-pane").forEach((p) => p.classList.remove("active"));
        btn.classList.add("active");
        $("tab-" + btn.dataset.tab).classList.add("active");
      });
    });

    // Threat Intel sub-tabs
    document.querySelectorAll(".ws-tab").forEach((btn) => {
      btn.addEventListener("click", () => {
        document.querySelectorAll(".ws-tab").forEach((b) => b.classList.remove("active"));
        document.querySelectorAll(".ws-pane").forEach((p) => p.classList.remove("active"));
        btn.classList.add("active");
        $("ws-" + btn.dataset.ws).classList.add("active");
      });
    });
  }

  // ---- Health & Scan History ----
  async function loadHealth() {
    try {
      const res = await fetch("/api/health");
      const data = await res.json();
      state.health = data;

      const catSel = $("categoryFilterSelect");
      catSel.innerHTML = '<option value="ALL">All Categories</option>';
      (data.categories || []).forEach((c) => {
        const opt = document.createElement("option");
        opt.value = c.id;
        opt.textContent = `${c.short_label} (${c.id})`;
        catSel.appendChild(opt);
      });

      const demoWrap = $("demoButtons");
      demoWrap.innerHTML = "";
      (data.samples || []).forEach((s) => {
        const btn = document.createElement("button");
        btn.type = "button";
        btn.className = "btn btn-secondary btn-sm";
        btn.textContent = `${s.name} (${s.tf_files} .tf)`;
        btn.addEventListener("click", () => {
          $("localPathInput").value = s.path;
          runPathScan(s.path, s.name);
        });
        demoWrap.appendChild(btn);
      });
    } catch (err) {
      showError("Failed to connect to STRATUS backend: " + err.message);
    }
  }

  async function loadRecentScans() {
    try {
      const res = await fetch("/api/scans?limit=25");
      const data = await res.json();
      const scans = data.scans || [];

      // Populate Home quick-resume strip (top 3)
      const homeWrap = $("homeRecentWrap");
      const homeList = $("homeRecentList");
      if (scans.length > 0) {
        homeWrap.classList.remove("hidden");
        homeList.innerHTML = scans
          .slice(0, 3)
          .map((s) => {
            const name = s.target?.name || s.scan_id;
            return `
              <button class="recent-card" data-open-scan="${esc(s.scan_id)}" type="button">
                <div class="rc-top">
                  <span class="rc-name">${esc(name)}</span>
                  ${sevBadgeHtml(s.posture_grade)}
                </div>
                <div class="rc-meta mono">${esc(s.overall_risk_score)}/100 • ${esc(s.total_findings)} findings</div>
              </button>
            `;
          })
          .join("");
      } else {
        homeWrap.classList.add("hidden");
      }

      // Populate Reports History Table
      const tbody = $("historyTbody");
      if (scans.length === 0) {
        tbody.innerHTML = '<tr><td colspan="7" class="muted" style="text-align:center;padding:24px;">No scans recorded yet. Run your first scan from the New Scan tab.</td></tr>';
      } else {
        tbody.innerHTML = scans
          .map((s) => {
            const name = s.target?.name || s.scan_id;
            const ts = String(s.timestamp_utc || "").replace("T", " ").slice(0, 19);
            return `
              <tr data-open-scan="${esc(s.scan_id)}">
                <td><strong>${esc(name)}</strong></td>
                <td class="mono muted">${esc(s.scan_id)}</td>
                <td>${sevBadgeHtml(s.posture_grade)}</td>
                <td class="mono"><strong>${esc(s.overall_risk_score)}</strong></td>
                <td class="mono">${esc(s.total_findings)}</td>
                <td class="mono muted">${esc(ts)}</td>
                <td><button class="btn btn-secondary btn-sm" type="button">Open</button></td>
              </tr>
            `;
          })
          .join("");
      }

      document.querySelectorAll("[data-open-scan]").forEach((el) => {
        el.addEventListener("click", () => loadScanById(el.dataset.openScan));
      });
    } catch (_) {}
  }

  async function loadScanById(scanId) {
    clearError();
    try {
      const res = await fetch(`/api/scans/${encodeURIComponent(scanId)}`);
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const data = await res.json();
      renderScanResult(data, true);
    } catch (err) {
      showError("Could not load scan: " + err.message);
    }
  }

  // ---- Pipeline Progress UI ----
  function setStageState(stageId, status) {
    const el = $(stageId);
    el.classList.remove("running", "done");
    if (status) el.classList.add(status);
  }

  function startProgressUi() {
    clearError();
    $("pipelineBar").classList.remove("hidden");
    $("latencyStrip").textContent = "Running Checkov and CodeBERT in parallel...";
    ["st-engines", "st-consolidate", "st-cti", "st-pdf"].forEach((id) => setStageState(id, ""));
    setStageState("st-engines", "running");
  }

  function finishProgressUi(timings) {
    ["st-engines", "st-consolidate", "st-cti", "st-pdf"].forEach((id) => setStageState(id, "done"));
    if (timings) {
      $("latencyStrip").textContent =
        `Checkov ${timings.checkov_ms}ms • CodeBERT ${timings.ai_ms}ms • Parallel ${timings.parallel_wall_ms}ms • CTI ${timings.cti_ms}ms • PDFs ${timings.pdf_ms}ms • Total ${timings.total_ms}ms`;
    }
  }

  function showError(msg) {
    const box = $("scanErrorBox");
    box.textContent = msg;
    box.classList.remove("hidden");
  }

  function clearError() {
    $("scanErrorBox").classList.add("hidden");
  }

  // ---- Scan Triggers ----
  async function runPathScan(pathVal, displayName) {
    if (!pathVal || !pathVal.trim()) {
      showError("Please enter a valid path to a .tf file or Terraform folder.");
      return;
    }
    startProgressUi();
    try {
      const res = await fetch("/api/scan/path", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ path: pathVal.trim(), display_name: displayName || null }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.detail || `Scan failed (${res.status})`);
      finishProgressUi(data.timings);
      renderScanResult(data, true);
      loadRecentScans();
    } catch (err) {
      showError(err.message);
    }
  }

  async function runCodeScan() {
    const code = $("inlineCodeInput").value;
    const filename = $("inlineFilenameInput").value.trim() || "main.tf";
    if (!code.trim()) {
      showError("Paste Terraform HCL code before running analysis.");
      return;
    }
    startProgressUi();
    try {
      const res = await fetch("/api/scan/code", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ code, filename }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.detail || `Scan failed (${res.status})`);
      finishProgressUi(data.timings);
      renderScanResult(data, true);
      loadRecentScans();
    } catch (err) {
      showError(err.message);
    }
  }

  async function runUploadScan() {
    if (!state.selectedFiles.length) {
      showError("Select at least one .tf or .zip file first.");
      return;
    }
    startProgressUi();
    const formData = new FormData();
    state.selectedFiles.forEach((f) => {
      const name = f.webkitRelativePath || f.name;
      formData.append("files", f, name);
    });
    const label = $("uploadProjectName").value.trim();
    if (label) formData.append("project_name", label);

    try {
      const res = await fetch("/api/scan/upload", { method: "POST", body: formData });
      const data = await res.json();
      if (!res.ok) throw new Error(data.detail || `Upload scan failed (${res.status})`);
      finishProgressUi(data.timings);
      renderScanResult(data, true);
      loadRecentScans();
    } catch (err) {
      showError(err.message);
    }
  }

  function handleSelectedFiles(fileList) {
    const valid = Array.from(fileList || []).filter((f) => {
      const n = (f.name || "").toLowerCase();
      return n.endsWith(".tf") || n.endsWith(".zip");
    });
    state.selectedFiles = valid;
    const bar = $("uploadSelectionBar");
    if (valid.length === 0) {
      bar.classList.add("hidden");
      showError("No .tf or .zip files detected in selection.");
      return;
    }
    clearError();
    $("uploadSummaryText").textContent = `${valid.length} file(s) ready (${valid
      .slice(0, 3)
      .map((f) => f.name)
      .join(", ")}${valid.length > 3 ? "..." : ""})`;
    bar.classList.remove("hidden");
  }

  // ---- Render Complete Scan Results ----
  function renderScanResult(data, jumpToOverview = false) {
    state.currentScan = data;
    enableScanViews();

    const cons = data.consolidated;
    const cti = data.cti;
    const es = cti.executive_summary;
    const timings = data.timings || {};

    // Context Bar
    $("resTargetName").textContent = data.target.name;
    $("resScanId").textContent = data.scan_id;
    $("resFileCount").textContent = `${data.target.files_scanned} .tf file(s)`;
    $("resTotalLatency").textContent = timings.total_ms ? `${timings.total_ms} ms` : "—";

    // Nav Findings Badge
    const totalFindings = cons.summary.total_findings || 0;
    const badge = $("navFindingsBadge");
    badge.textContent = String(totalFindings);
    badge.classList.remove("hidden");

    // Executive Risk Gauge
    const score = Number(es.overall_risk_score || 0);
    $("riskScoreVal").textContent = score.toFixed(1);
    const arc = $("gaugeArc");
    const circ = 314.16;
    arc.style.strokeDashoffset = String(circ - (Math.min(100, Math.max(0, score)) / 100) * circ);
    arc.style.stroke = postureColor(es.posture_grade);

    const pBadge = $("postureBadge");
    pBadge.className = `badge badge-${String(es.posture_grade || "healthy").toLowerCase()}`;
    pBadge.textContent = es.posture_grade;
    $("execNarrative").textContent = es.narrative;

    // Dual-Engine Coverage
    const bs = cons.summary.by_source;
    const both = bs.BOTH_CORROBORATED || 0;
    const ckv = bs.CHECKOV_ONLY || 0;
    const ai = bs.AI_ONLY || 0;
    $("cntCorroborated").textContent = String(both);
    $("cntCheckovOnly").textContent = String(ckv);
    $("cntAiOnly").textContent = String(ai);

    const total = both + ckv + ai;
    const bar = $("overlapBar");
    bar.innerHTML = "";
    if (total > 0) {
      if (both) bar.innerHTML += `<div class="ov-seg-both" style="width:${(both / total) * 100}%"></div>`;
      if (ckv) bar.innerHTML += `<div class="ov-seg-ckv" style="width:${(ckv / total) * 100}%"></div>`;
      if (ai) bar.innerHTML += `<div class="ov-seg-ai" style="width:${(ai / total) * 100}%"></div>`;
    }
    const ckvSum = cons.engines.checkov.summary || {};
    $("engineFootStats").textContent =
      `Corroboration: ${cons.summary.corroboration_rate}%  •  Checkov Passed: ${ckvSum.passed ?? 0} / Failed: ${ckvSum.failed ?? 0}  •  AI Flags: ${cons.engines.stratus_ai.total_predictions}`;

    // 6-Category Breakdown
    const catWrap = $("categoryBars");
    catWrap.innerHTML = "";
    const byCat = cons.summary.by_category || {};
    const maxCat = Math.max(1, ...Object.values(byCat).map((c) => c.total || 0));
    const catLabels = {
      IAM_RISK: "IAM Risk",
      PUBLIC_EXPOSURE: "Public Exposure",
      NETWORK_RISK: "Network Risk",
      MISSING_ENCRYPTION: "Encryption",
      LOGGING_MONITORING_RISK: "Logging & Audit",
      INSTANCE_HARDENING: "Hardening",
    };
    const catColors = {
      IAM_RISK: "var(--coral)",
      PUBLIC_EXPOSURE: "var(--rust)",
      NETWORK_RISK: "var(--amber)",
      MISSING_ENCRYPTION: "var(--indigo)",
      LOGGING_MONITORING_RISK: "var(--teal)",
      INSTANCE_HARDENING: "var(--sage)",
    };
    Object.keys(catLabels).forEach((cid) => {
      const cnt = (byCat[cid] && byCat[cid].total) || 0;
      const pct = cnt > 0 ? Math.max(6, (cnt / maxCat) * 100) : 0;
      const row = document.createElement("div");
      row.className = "cat-row";
      row.innerHTML = `
        <span class="cat-name">${esc(catLabels[cid])}</span>
        <div class="cat-track"><div class="cat-fill" style="width:${pct}%;background:${catColors[cid]}"></div></div>
        <span class="cat-cnt mono">${cnt}</span>
      `;
      catWrap.appendChild(row);
    });

    // Overview Telemetry
    $("overviewTelemetry").innerHTML = `
      <div class="tel-item"><div class="tel-val">${timings.checkov_ms ?? "—"} ms</div><div class="tel-lbl">Checkov Static</div></div>
      <div class="tel-item"><div class="tel-val">${timings.ai_ms ?? "—"} ms</div><div class="tel-lbl">CodeBERT AI</div></div>
      <div class="tel-item"><div class="tel-val">${timings.parallel_wall_ms ?? "—"} ms</div><div class="tel-lbl">Parallel Wall</div></div>
      <div class="tel-item"><div class="tel-val">${timings.cti_ms ?? "—"} ms</div><div class="tel-lbl">CTI Enrichment</div></div>
      <div class="tel-item"><div class="tel-val">${timings.pdf_ms ?? "—"} ms</div><div class="tel-lbl">PDF Generation</div></div>
      <div class="tel-item"><div class="tel-val">${timings.total_ms ?? "—"} ms</div><div class="tel-lbl">Total End-to-End</div></div>
    `;
    $("qnFindingsSub").textContent = `${totalFindings} findings (${both} corroborated, ${ckv} Checkov, ${ai} AI)`;
    $("qnIntelSub").textContent = `${(cti.mitre_attack_matrix || []).length} MITRE ATT&CK techniques & ${(cti.threat_briefings || []).length} remediation playbooks`;

    // Reports Panel Links
    $("activeArtifactsPanel").classList.remove("hidden");
    $("reportsActiveMeta").textContent = `Deliverables for ${data.target.name} (${data.scan_id})`;
    $("dlConsolidatedJson").href = data.downloads.consolidated_json;
    $("dlConsolidatedPdf").href = data.downloads.consolidated_pdf;
    $("dlCtiPdf").href = data.downloads.cti_pdf;

    // Sub-tab counts
    $("tabMitreCount").textContent = String((cti.mitre_attack_matrix || []).length);
    $("tabBriefingsCount").textContent = String((cti.threat_briefings || []).length);

    renderFindingsTable();
    renderMitreTable();
    renderBriefings();
    renderComplianceTables();

    if (jumpToOverview) {
      switchView("overview");
    }
  }

  // ---- Findings Table & Filters ----
  function renderFindingsTable() {
    if (!state.currentScan) return;
    const all = state.currentScan.cti.enriched_findings || [];
    const { source, severity, category, query } = state.filters;
    const q = query.trim().toLowerCase();

    const filtered = all.filter((f) => {
      if (source !== "ALL" && f.detection_source !== source) return false;
      if (severity !== "ALL" && f.severity !== severity) return false;
      if (category !== "ALL" && f.category !== category) return false;
      if (q) {
        const hay = [
          f.file,
          f.title,
          f.category,
          f.checkov?.check_id || "",
          f.checkov?.resource || "",
          ...(f.cti?.mitre_attack || []).map((m) => `${m.technique_id} ${m.name}`),
        ]
          .join(" ")
          .toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });

    const tbody = $("findingsTbody");
    if (filtered.length === 0) {
      tbody.innerHTML = `<tr><td colspan="8" class="muted" style="text-align:center;padding:28px;">No findings match the active filters.</td></tr>`;
      return;
    }

    tbody.innerHTML = filtered
      .map((f) => {
        const ck = f.checkov;
        const ai = f.ai;
        const lineStr = ck?.line_range ? `L${ck.line_range[0]}–${ck.line_range[1]}` : "FILE_LEVEL";
        const subLine = ck
          ? `${esc(ck.check_id)} • ${esc(ck.resource)}`
          : "File-level ML semantic signal";
        const aiConf =
          ai && ai.confidence !== null && ai.confidence !== undefined
            ? `<div><strong>${(ai.confidence * 100).toFixed(1)}%</strong></div>${
                ai.threshold ? `<div class="muted" style="font-size:11px">thr ${ai.threshold}</div>` : ""
              }`
            : '<span class="muted">—</span>';
        const mitre = (f.cti?.mitre_attack || [])
          .slice(0, 2)
          .map((m) => `<span class="mitre-chip">${esc(m.technique_id)}</span>`)
          .join("");

        return `
          <tr data-finding-id="${esc(f.finding_id)}">
            <td><span class="risk-pill">${esc(f.composite_risk_score)}</span></td>
            <td>${sourceTagHtml(f.detection_source)}</td>
            <td>${sevBadgeHtml(f.severity)}</td>
            <td class="mono"><div>${esc(f.file)}</div><div class="muted" style="font-size:11px">${esc(lineStr)}</div></td>
            <td><div><strong>${esc(f.title)}</strong></div><div class="mono muted" style="font-size:11.5px;margin-top:2px">${subLine}</div></td>
            <td class="mono" style="font-size:11.5px">${esc(f.category)}</td>
            <td class="mono">${aiConf}</td>
            <td>${mitre || '<span class="muted">—</span>'}</td>
          </tr>
        `;
      })
      .join("");

    tbody.querySelectorAll("tr[data-finding-id]").forEach((tr) => {
      tr.addEventListener("click", () => {
        const item = all.find((x) => x.finding_id === tr.dataset.findingId);
        if (item) openDrawer(item);
      });
    });
  }

  // ---- MITRE, Briefings, Compliance ----
  function renderMitreTable() {
    const rows = state.currentScan?.cti?.mitre_attack_matrix || [];
    const tbody = $("mitreTbody");
    if (!rows.length) {
      tbody.innerHTML = '<tr><td colspan="6" class="muted" style="text-align:center;padding:24px;">No MITRE ATT&CK exposures detected.</td></tr>';
      return;
    }
    tbody.innerHTML = rows
      .map(
        (m) => `
        <tr>
          <td class="mono"><strong>${esc(m.technique_id)}</strong></td>
          <td><div><strong>${esc(m.name)}</strong></div><div class="muted" style="font-size:12px;margin-top:2px">${esc(m.description)}</div></td>
          <td>${esc(m.tactic)}</td>
          <td class="mono" style="font-size:11.5px">${esc((m.categories || []).join(", "))}</td>
          <td class="mono">${m.finding_count} (${m.corroborated_count} corr.)</td>
          <td><span class="risk-pill">${esc(m.max_risk_score)}</span></td>
        </tr>
      `
      )
      .join("");
  }

  function renderBriefings() {
    const items = state.currentScan?.cti?.threat_briefings || [];
    const grid = $("briefingsGrid");
    if (!items.length) {
      grid.innerHTML = '<div class="muted" style="padding:18px;">No active attack scenarios require remediation.</div>';
      return;
    }
    grid.innerHTML = items
      .map(
        (b) => `
        <article class="briefing-card">
          <div class="briefing-top">
            <div class="briefing-title">${esc(b.priority)} — ${esc(b.label)}</div>
            <span class="risk-pill">${esc(b.max_risk_score)} / 100</span>
          </div>
          <div class="mono muted" style="font-size:11.5px">
            Files: ${esc((b.affected_files || []).join(", "))} • MITRE: ${esc((b.mitre_techniques || []).join(", "))}
          </div>
          <div class="briefing-sec"><strong>Threat Analysis:</strong> ${esc(b.threat_summary)}</div>
          <div class="briefing-sec"><strong>AWS Attack Kill-Chain:</strong> ${esc(b.attack_scenario)}</div>
          <div class="briefing-sec"><strong>Remediation:</strong> ${esc(b.remediation_summary)}</div>
          <pre class="code-block">${esc(b.remediation_hcl)}</pre>
        </article>
      `
      )
      .join("");
  }

  function renderComplianceTables() {
    const cis = state.currentScan?.cti?.cis_aws_matrix || [];
    const cwe = state.currentScan?.cti?.cwe_matrix || [];
    $("cisTbody").innerHTML = cis.length
      ? cis.map((c) => `<tr><td class="mono"><strong>${esc(c.control)}</strong></td><td>${esc(c.title)}</td><td class="mono">${c.finding_count}</td></tr>`).join("")
      : '<tr><td colspan="3" class="muted" style="text-align:center;padding:18px;">None</td></tr>';
    $("cweTbody").innerHTML = cwe.length
      ? cwe.map((c) => `<tr><td class="mono"><strong>${esc(c.id)}</strong></td><td>${esc(c.name)}</td><td class="mono">${c.finding_count}</td></tr>`).join("")
      : '<tr><td colspan="3" class="muted" style="text-align:center;padding:18px;">None</td></tr>';
  }

  // ---- CTI Slide-Over Drawer ----
  function openDrawer(f) {
    $("drawerBadges").innerHTML = `${sourceTagHtml(f.detection_source)} ${sevBadgeHtml(f.severity)} <span class="risk-pill">Risk ${esc(f.composite_risk_score)}</span>`;
    $("drawerTitle").textContent = f.title;
    const ck = f.checkov;
    const loc = ck
      ? `${f.file} • ${ck.resource}${ck.line_range ? ` (L${ck.line_range[0]}–${ck.line_range[1]})` : ""}`
      : `${f.file} • FILE_LEVEL (no fabricated line numbers)`;
    $("drawerSub").textContent = loc;

    const mitreHtml = (f.cti?.mitre_attack || [])
      .map((m) => `<div style="margin-bottom:6px"><span class="mitre-chip">${esc(m.technique_id)}</span> <strong>${esc(m.name)}</strong> <span class="muted">(${esc(m.tactic)})</span><div class="muted" style="font-size:12px">${esc(m.description)}</div></div>`)
      .join("");
    const cweHtml = (f.cti?.cwe || [])
      .map((c) => `<span class="mitre-chip">${esc(c.id)}: ${esc(c.name)}</span>`)
      .join(" ");
    const cisHtml = (f.cti?.cis_aws || [])
      .map((c) => `<div class="mono" style="font-size:12px">CIS ${esc(c.control)} — ${esc(c.title)}</div>`)
      .join("");

    $("drawerBody").innerHTML = `
      <div class="drawer-sec">
        <div class="drawer-sec-title">Threat Summary</div>
        <div>${esc(f.cti?.threat_summary)}</div>
      </div>
      <div class="drawer-sec">
        <div class="drawer-sec-title">AWS Attack Kill-Chain Scenario</div>
        <div>${esc(f.cti?.attack_scenario)}</div>
      </div>
      <div class="drawer-sec">
        <div class="drawer-sec-title">MITRE ATT&CK for Cloud (AWS)</div>
        ${mitreHtml || '<span class="muted">—</span>'}
      </div>
      <div class="drawer-sec">
        <div class="drawer-sec-title">CWE &amp; CIS AWS Foundations</div>
        <div style="margin-bottom:6px">${cweHtml || ""}</div>
        ${cisHtml || ""}
      </div>
      <div class="drawer-sec">
        <div class="drawer-sec-title">Remediation Guidance</div>
        <div>${esc(f.cti?.remediation_summary)}</div>
        <pre class="code-block">${esc(f.cti?.remediation_hcl || "")}</pre>
      </div>
    `;
    $("drawerOverlay").classList.remove("hidden");
    $("ctiDrawer").classList.remove("hidden");
  }

  function closeDrawer() {
    $("drawerOverlay").classList.add("hidden");
    $("ctiDrawer").classList.add("hidden");
  }

  // ---- Preview Modal ----
  async function openPreviewModal(title, url, isPdf) {
    $("modalTitle").textContent = title;
    $("modalDownloadBtn").href = url;
    const frame = $("pdfFrame");
    const pre = $("jsonPre");

    if (isPdf) {
      pre.classList.add("hidden");
      frame.classList.remove("hidden");
      frame.src = url + "?preview=true";
    } else {
      frame.classList.add("hidden");
      frame.src = "";
      pre.classList.remove("hidden");
      pre.textContent = "Loading JSON...";
      try {
        const res = await fetch(url + "?preview=true");
        const obj = await res.json();
        pre.textContent = JSON.stringify(obj, null, 2);
      } catch (err) {
        pre.textContent = "Failed to load JSON: " + err.message;
      }
    }
    $("previewModal").classList.remove("hidden");
  }

  function closePreviewModal() {
    $("previewModal").classList.add("hidden");
    $("pdfFrame").src = "";
  }

  // ---- Event Wiring ----
  function initEvents() {
    const dz = $("dropZone");
    ["dragenter", "dragover"].forEach((ev) =>
      dz.addEventListener(ev, (e) => {
        e.preventDefault();
        dz.classList.add("drag-over");
      })
    );
    ["dragleave", "drop"].forEach((ev) =>
      dz.addEventListener(ev, (e) => {
        e.preventDefault();
        dz.classList.remove("drag-over");
      })
    );
    dz.addEventListener("drop", (e) => handleSelectedFiles(e.dataTransfer.files));
    $("fileInput").addEventListener("change", (e) => handleSelectedFiles(e.target.files));
    $("folderInput").addEventListener("change", (e) => handleSelectedFiles(e.target.files));

    $("runUploadScanBtn").addEventListener("click", runUploadScan);
    $("runPathScanBtn").addEventListener("click", () => runPathScan($("localPathInput").value));
    $("runCodeScanBtn").addEventListener("click", runCodeScan);

    document.querySelectorAll("[data-filter-source]").forEach((btn) => {
      btn.addEventListener("click", () => {
        document.querySelectorAll("[data-filter-source]").forEach((b) => b.classList.remove("active"));
        btn.classList.add("active");
        state.filters.source = btn.dataset.filterSource;
        renderFindingsTable();
      });
    });

    document.querySelectorAll("[data-filter-sev]").forEach((btn) => {
      btn.addEventListener("click", () => {
        document.querySelectorAll("[data-filter-sev]").forEach((b) => b.classList.remove("active"));
        btn.classList.add("active");
        state.filters.severity = btn.dataset.filterSev;
        renderFindingsTable();
      });
    });

    $("categoryFilterSelect").addEventListener("change", (e) => {
      state.filters.category = e.target.value;
      renderFindingsTable();
    });

    $("searchInput").addEventListener("input", (e) => {
      state.filters.query = e.target.value;
      renderFindingsTable();
    });

    $("closeDrawerBtn").addEventListener("click", closeDrawer);
    $("drawerOverlay").addEventListener("click", closeDrawer);
    $("closeModalBtn").addEventListener("click", closePreviewModal);
    $("previewModal").addEventListener("click", (e) => {
      if (e.target === $("previewModal")) closePreviewModal();
    });

    // Quick PDF buttons in Context Bar + Reports Tab
    const bindPreview = (id, title, key, isPdf) => {
      $(id).addEventListener("click", () => {
        if (state.currentScan) openPreviewModal(title, state.currentScan.downloads[key], isPdf);
      });
    };
    bindPreview("btnQuickConsolidatedPdf", "STRATUS Consolidated Security Report (PDF)", "consolidated_pdf", true);
    bindPreview("btnQuickCtiPdf", "STRATUS Final Threat Intelligence Report (PDF)", "cti_pdf", true);
    bindPreview("btnPreviewConsolidatedJson", "STRATUS Consolidated Report (JSON)", "consolidated_json", false);
    bindPreview("btnPreviewConsolidatedPdf", "STRATUS Consolidated Security Report (PDF)", "consolidated_pdf", true);
    bindPreview("btnPreviewCtiPdf", "STRATUS Final Threat Intelligence Report (PDF)", "cti_pdf", true);

    document.addEventListener("keydown", (e) => {
      if (e.key === "Escape") {
        closeDrawer();
        closePreviewModal();
      }
    });
  }

  // ---- Boot ----
  initTheme();
  initNavigation();
  initEvents();
  loadHealth();
  loadRecentScans();
})();
