import { buildReport, renderReportHtml } from "../src/reports/reportGenerator.js";

const RING_CIRCUMFERENCE = 2 * Math.PI * 52;

const el = (id) => document.getElementById(id);

let currentTabId = null;
let currentAnalysis = null;
let currentHistory = [];
let mode = "user";

async function init() {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  if (!tab) return;
  currentTabId = tab.id;

  const response = await chrome.runtime.sendMessage({ type: "TS_GET_ANALYSIS", tabId: tab.id });

  if (!response || !response.analysis) {
    // Try a fresh run for pages that were open before the extension loaded.
    await chrome.runtime.sendMessage({ type: "TS_RUN_ANALYSIS_NOW", tabId: tab.id });
    setTimeout(async () => {
      const retry = await chrome.runtime.sendMessage({ type: "TS_GET_ANALYSIS", tabId: tab.id });
      if (retry && retry.analysis) {
        showResult(retry.analysis, retry.history);
      } else {
        showEmpty();
      }
    }, 900);
    return;
  }

  showResult(response.analysis, response.history);
}

function showEmpty() {
  el("loadingState").hidden = true;
  el("emptyState").hidden = false;
  el("resultState").hidden = true;
}

function showResult(analysis, history) {
  currentAnalysis = analysis;
  currentHistory = history || [];
  el("loadingState").hidden = true;
  el("emptyState").hidden = true;
  el("resultState").hidden = false;
  renderUserMode(analysis);
  renderDevMode(analysis);
  el("lastUpdated").textContent = `Updated ${new Date(analysis.timestamp).toLocaleTimeString()}`;
}

function riskColor(label) {
  return (
    { "VERY LOW RISK": "var(--green)", "LOW RISK": "var(--green)", "MODERATE RISK": "var(--amber)", "HIGH RISK": "#ff8a3d", "CRITICAL RISK": "var(--red)" }[
      label
    ] || "var(--cyan)"
  );
}

function renderUserMode(analysis) {
  const { scores, drift, domain, findings } = analysis;
  el("trustScoreBig").textContent = scores.trustScore;
  el("domainLabel").textContent = domain;

  const badge = el("riskBadge");
  badge.textContent = `${scores.riskLevel.emoji} ${scores.riskLevel.label}`;
  badge.style.color = riskColor(scores.riskLevel.label);
  badge.style.borderColor = riskColor(scores.riskLevel.label);

  const ring = el("ringFg");
  const offset = RING_CIRCUMFERENCE * (1 - scores.trustScore / 100);
  ring.style.stroke = riskColor(scores.riskLevel.label);
  requestAnimationFrame(() => {
    ring.style.strokeDashoffset = String(offset);
  });

  el("driftPct").textContent = drift.insufficientData ? "Learning…" : `${drift.driftScore}% (${drift.band})`;

  setBar("Security", scores.securityScore);
  setBar("Privacy", scores.privacyScore);
  setBar("Behavior", scores.behaviorScore);
  setBar("Intel", scores.intelligenceScore);

  const concerning = findings.filter((f) => f.severity === "CRITICAL" || f.severity === "HIGH" || f.severity === "MEDIUM");
  const banner = el("concernBanner");
  if (concerning.length > 0) {
    banner.classList.add("show");
    banner.textContent = `⚠ ${concerning.length} concern${concerning.length > 1 ? "s" : ""} detected`;
  } else {
    banner.classList.remove("show");
  }
}

function setBar(name, value) {
  const idSuffix = name === "Intel" ? "Intel" : name;
  const fill = el(`bar${idSuffix}`);
  const val = el(`val${idSuffix}`);
  fill.style.width = `${Math.max(2, value)}%`;
  fill.style.background = value >= 75 ? "var(--green)" : value >= 50 ? "var(--amber)" : "var(--red)";
  val.textContent = value;
}

function renderDevMode(analysis) {
  const { scores, drift, findings, explanation } = analysis;
  el("devTrust").textContent = `${scores.trustScore}/100`;
  el("devRisk").textContent = scores.riskLevel.label;
  el("devDrift").textContent = drift.insufficientData ? "insufficient data" : `${drift.driftScore}% (${drift.band})`;

  const list = el("findingsList");
  list.innerHTML = "";
  if (findings.length === 0) {
    list.innerHTML = `<div class="finding-item">No findings detected on this page.</div>`;
  }
  for (const f of findings) {
    const item = document.createElement("div");
    item.className = "finding-item";
    item.dataset.sev = f.severity;
    item.innerHTML = `
      <div class="fi-title">${f.severity} — ${escapeHtml(f.description)}</div>
      <div class="fi-meta">${escapeHtml(f.category)} · impact ${f.scoreImpact}</div>
      <div class="fi-detail">
        <div><strong>Evidence:</strong> ${escapeHtml(f.evidence)}</div>
        <div style="margin-top:4px"><strong>Fix:</strong> ${escapeHtml(f.recommendation)}</div>
      </div>`;
    item.addEventListener("click", () => item.classList.toggle("expanded"));
    list.appendChild(item);
  }

  const table = el("behaviorTable");
  const snap = analysis.behaviorSnapshot;
  table.innerHTML = `
    <tr><th>Metric</th><th>Value</th></tr>
    <tr><td>Requests</td><td>${snap.requestCount}</td></tr>
    <tr><td>External domains</td><td>${snap.externalDomainCount}</td></tr>
    <tr><td>Scripts</td><td>${snap.scriptCount}</td></tr>
    <tr><td>Third-party scripts</td><td>${snap.thirdPartyScriptCount}</td></tr>
    <tr><td>Redirects</td><td>${snap.redirectCount}</td></tr>
    <tr><td>Trackers</td><td>${snap.trackerCount}</td></tr>
  `;

  const recs = el("devRecommendations");
  recs.innerHTML = "";
  const uniqueRecs = Array.from(new Set(findings.map((f) => f.recommendation))).slice(0, 8);
  for (const r of uniqueRecs) {
    const li = document.createElement("li");
    li.textContent = r;
    recs.appendChild(li);
  }
}

function switchMode(next) {
  mode = next;
  el("modeUser").classList.toggle("active", next === "user");
  el("modeDev").classList.toggle("active", next === "dev");
  el("userMode").hidden = next !== "user";
  el("devMode").hidden = next !== "dev";
}

function showWhatChanged() {
  if (!currentAnalysis) return;
  const overlay = el("changedOverlay");
  const body = el("changedBody");
  const { drift } = currentAnalysis;
  body.innerHTML = "";

  if (drift.insufficientData) {
    body.innerHTML = `<p style="font-size:12px;color:var(--muted)">Insufficient historical data — baseline is still being established. Keep browsing this site to build a behavior baseline.</p>`;
    el("changedNote").textContent = "";
  } else {
    for (const [key, v] of Object.entries(drift.featureDeltas)) {
      const row = document.createElement("div");
      row.className = "changed-row";
      const magnitude = Math.abs(v.percentChange);
      const cls = magnitude < 5 ? "flat" : "up";
      row.innerHTML = `<span class="metric">${labelize(key)}</span><span>${v.baseline} → ${v.current}</span><span class="delta ${cls}">${v.percentChange >= 0 ? "+" : ""}${v.percentChange}%</span>`;
      body.appendChild(row);
    }
    el("changedNote").textContent =
      "Website behavior has changed compared with its established baseline. This is an anomaly signal for review — not automatic proof of malicious intent.";
  }
  overlay.hidden = false;
}

function labelize(key) {
  return key.replace(/([A-Z])/g, " $1").replace(/^./, (c) => c.toUpperCase());
}

async function generateReport() {
  if (!currentAnalysis) return;
  const report = buildReport(currentAnalysis);
  const html = renderReportHtml(report);
  const blob = new Blob([html], { type: "text/html" });
  const url = URL.createObjectURL(blob);
  chrome.tabs.create({ url });
}

function escapeHtml(str) {
  return String(str ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}

el("modeUser").addEventListener("click", () => switchMode("user"));
el("modeDev").addEventListener("click", () => switchMode("dev"));
el("whatChangedBtn").addEventListener("click", showWhatChanged);
el("closeChangedBtn").addEventListener("click", (e) => {
  e.preventDefault();
  e.stopPropagation();
  el("changedOverlay").hidden = true;
});
el("reportBtn").addEventListener("click", generateReport);
el("viewAnalysisBtn").addEventListener("click", () => switchMode("dev"));
el("openDashboardBtn").addEventListener("click", () => {
  chrome.tabs.create({ url: chrome.runtime.getURL("dashboard/dashboard.html") + `?tabId=${currentTabId}` });
});
el("runNowBtn").addEventListener("click", async () => {
  el("emptyState").hidden = true;
  el("loadingState").hidden = false;
  await chrome.runtime.sendMessage({ type: "TS_RUN_ANALYSIS_NOW", tabId: currentTabId });
  setTimeout(init, 1000);
});

init();
