import { buildReport, renderReportHtml } from "../src/reports/reportGenerator.js";
import { setConfig } from "../src/storage/storageManager.js";

const el = (id) => document.getElementById(id);
const params = new URLSearchParams(location.search);
const tabId = Number(params.get("tabId"));

let analysis = null;
let history = [];
let activeSeverity = "ALL";

async function load() {
  const targetTabId = tabId || (await getActiveOrLastTabId());
  const response = await chrome.runtime.sendMessage({ type: "TS_GET_ANALYSIS", tabId: targetTabId });
  if (!response || !response.analysis) {
    el("domainTitle").textContent = "No analysis available — browse to a page first.";
    return;
  }
  analysis = response.analysis;
  history = response.history || [];
  render();
}

async function getActiveOrLastTabId() {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  return tab ? tab.id : null;
}

function render() {
  const { scores, drift, findings, domain, explanation, config, behaviorSnapshot } = analysis;

  el("domainTitle").textContent = domain;
  el("trustNum").textContent = scores.trustScore;
  el("riskPill").textContent = `${scores.riskLevel.emoji} ${scores.riskLevel.label}`;
  el("riskPill").style.color = riskColor(scores.riskLevel.label);
  el("riskPill").style.borderColor = riskColor(scores.riskLevel.label);

  el("breakdown").innerHTML = ["security", "behavior", "privacy", "intelligence"]
    .map((k) => `<div class="item"><div class="l">${k}</div><div class="v">${scores[`${k}Score`]}</div></div>`)
    .join("");

  el("driftNum").textContent = drift.insufficientData ? "—" : `${drift.driftScore}%`;
  el("driftBand").textContent = drift.insufficientData
    ? "Insufficient historical data — baseline still being established"
    : drift.band;
  el("driftEngine").textContent = drift.engine || "local-statistical";

  renderChart(history);
  renderSeverityFilters(findings);
  renderFindings(findings);
  renderChangedTable(drift);
  renderRecommendations(findings);
  renderConfig(config);
}

function riskColor(label) {
  return { "VERY LOW RISK": "var(--green)", "LOW RISK": "var(--green)", "MODERATE RISK": "var(--amber)", "HIGH RISK": "#ff8a3d", "CRITICAL RISK": "var(--red)" }[label] || "var(--cyan)";
}

function renderChart(hist) {
  const canvas = el("historyChart");
  const ctx = canvas.getContext("2d");
  const w = canvas.width, h = canvas.height;
  ctx.clearRect(0, 0, w, h);

  if (!hist || hist.length < 2) {
    ctx.fillStyle = "#8b94ac";
    ctx.font = "13px monospace";
    ctx.fillText("Not enough history yet — keep browsing this domain to build a trend.", 20, h / 2);
    return;
  }

  const pad = 30;
  const maxY = 100, minY = 0;
  const stepX = (w - pad * 2) / (hist.length - 1);

  // grid
  ctx.strokeStyle = "#232c3d";
  ctx.lineWidth = 1;
  for (let i = 0; i <= 4; i++) {
    const y = pad + ((h - pad * 2) * i) / 4;
    ctx.beginPath();
    ctx.moveTo(pad, y);
    ctx.lineTo(w - pad, y);
    ctx.stroke();
    ctx.fillStyle = "#8b94ac";
    ctx.font = "10px monospace";
    ctx.fillText(String(100 - i * 25), 4, y + 3);
  }

  // trust score line
  ctx.strokeStyle = "#4fd1c5";
  ctx.lineWidth = 2.5;
  ctx.beginPath();
  hist.forEach((pt, i) => {
    const x = pad + i * stepX;
    const y = pad + (h - pad * 2) * (1 - pt.trustScore / 100);
    i === 0 ? ctx.moveTo(x, y) : ctx.lineTo(x, y);
  });
  ctx.stroke();

  // drift score line (dashed)
  ctx.strokeStyle = "#ffb454";
  ctx.setLineDash([5, 4]);
  ctx.lineWidth = 2;
  ctx.beginPath();
  hist.forEach((pt, i) => {
    const x = pad + i * stepX;
    const y = pad + (h - pad * 2) * (1 - pt.driftScore / 100);
    i === 0 ? ctx.moveTo(x, y) : ctx.lineTo(x, y);
  });
  ctx.stroke();
  ctx.setLineDash([]);

  // legend
  ctx.fillStyle = "#4fd1c5";
  ctx.fillRect(w - 190, 10, 10, 10);
  ctx.fillStyle = "#e7ecf7";
  ctx.font = "11px sans-serif";
  ctx.fillText("Trust Score", w - 175, 19);
  ctx.fillStyle = "#ffb454";
  ctx.fillRect(w - 90, 10, 10, 10);
  ctx.fillStyle = "#e7ecf7";
  ctx.fillText("Drift %", w - 75, 19);
}

function renderSeverityFilters(findings) {
  const sevs = ["ALL", "CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"];
  const container = el("severityFilters");
  container.innerHTML = "";
  for (const sev of sevs) {
    const btn = document.createElement("button");
    btn.textContent = sev;
    if (sev === activeSeverity) btn.classList.add("active");
    btn.addEventListener("click", () => {
      activeSeverity = sev;
      renderSeverityFilters(findings);
      renderFindings(findings);
    });
    container.appendChild(btn);
  }
}

function renderFindings(findings) {
  const container = el("findingsFull");
  const filtered = activeSeverity === "ALL" ? findings : findings.filter((f) => f.severity === activeSeverity);
  container.innerHTML = "";
  if (filtered.length === 0) {
    container.innerHTML = `<p style="color:var(--muted);font-size:12px">No findings in this category.</p>`;
    return;
  }
  for (const f of filtered) {
    const card = document.createElement("div");
    card.className = "finding-card";
    card.dataset.sev = f.severity;
    card.innerHTML = `
      <div class="fh"><span class="sev-tag">${f.severity}</span><span class="ft">${escapeHtml(f.description)}</span></div>
      <div class="fc">${escapeHtml(f.category)} · ID ${f.id} · impact −${f.scoreImpact}</div>
      <div class="fe"><strong>Evidence:</strong> ${escapeHtml(f.evidence)}</div>
      <div class="fr"><strong>Recommendation:</strong> ${escapeHtml(f.recommendation)}</div>`;
    container.appendChild(card);
  }
}

function renderChangedTable(drift) {
  const table = el("changedTable");
  if (drift.insufficientData) {
    table.innerHTML = `<tr><td>Insufficient historical data — baseline is still being established.</td></tr>`;
    return;
  }
  const rows = Object.entries(drift.featureDeltas)
    .map(([k, v]) => `<tr><td>${labelize(k)}</td><td>${v.baseline}</td><td>${v.current}</td><td>${v.delta >= 0 ? "+" : ""}${v.delta}</td><td>${v.percentChange >= 0 ? "+" : ""}${v.percentChange}%</td></tr>`)
    .join("");
  table.innerHTML = `<tr><th>Metric</th><th>Baseline</th><th>Current</th><th>Δ</th><th>%</th></tr>${rows}`;
}

function renderRecommendations(findings) {
  const list = el("recFull");
  list.innerHTML = "";
  const uniqueRecs = Array.from(new Set(findings.map((f) => f.recommendation)));
  for (const r of uniqueRecs) {
    const li = document.createElement("li");
    li.textContent = r;
    list.appendChild(li);
  }
}

function renderConfig(config) {
  const grid = el("configGrid");
  grid.innerHTML = "";
  for (const [key, value] of Object.entries(config.weights)) {
    const wrap = document.createElement("div");
    wrap.className = "config-item";
    wrap.innerHTML = `<label>${key} weight</label><input type="number" step="0.05" min="0" max="1" data-key="${key}" value="${value}" />`;
    grid.appendChild(wrap);
  }
}

el("saveConfigBtn").addEventListener("click", async () => {
  const inputs = document.querySelectorAll("#configGrid input");
  const weights = {};
  let sum = 0;
  inputs.forEach((i) => {
    const v = parseFloat(i.value) || 0;
    weights[i.dataset.key] = v;
    sum += v;
  });
  if (sum > 0) {
    for (const k of Object.keys(weights)) weights[k] = Math.round((weights[k] / sum) * 1000) / 1000;
  }
  await setConfig({ weights });
  el("saveConfigBtn").textContent = "Saved ✓";
  setTimeout(() => (el("saveConfigBtn").textContent = "Save"), 1200);
});

el("refreshBtn").addEventListener("click", load);
el("exportBtn").addEventListener("click", () => {
  if (!analysis) return;
  const report = buildReport(analysis);
  const html = renderReportHtml(report);
  const blob = new Blob([html], { type: "text/html" });
  const url = URL.createObjectURL(blob);
  chrome.tabs.create({ url });
});

function labelize(key) {
  return key.replace(/([A-Z])/g, " $1").replace(/^./, (c) => c.toUpperCase());
}
function escapeHtml(str) {
  return String(str ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}

load();
