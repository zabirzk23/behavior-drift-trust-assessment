/**
 * ReportGenerator
 * Produces a structured report object, plus renders it to a self-contained
 * printable HTML string (which the dashboard opens in a new tab / the user
 * saves as PDF via the browser's native "Print > Save as PDF" — this avoids
 * bundling a heavy PDF library inside a Manifest V3 service worker).
 */

export function buildReport(analysis) {
  const { url, domain, timestamp, scores, findings, drift, explanation, config } = analysis;
  return {
    meta: {
      domain,
      url,
      generatedAt: new Date(timestamp).toISOString(),
      tool: "TrustShield v1.0.0"
    },
    trustScore: scores.trustScore,
    riskLevel: scores.riskLevel.label,
    scoreBreakdown: {
      security: scores.securityScore,
      behavior: scores.behaviorScore,
      privacy: scores.privacyScore,
      intelligence: scores.intelligenceScore
    },
    weights: config.weights,
    behaviorDrift: {
      score: drift.driftScore,
      band: drift.band,
      insufficientData: drift.insufficientData,
      featureDeltas: drift.featureDeltas
    },
    findings: findings.map((f) => ({
      id: f.id,
      category: f.category,
      severity: f.severity,
      description: f.description,
      evidence: f.evidence,
      recommendation: f.recommendation
    })),
    explanation,
    recommendations: dedupe(findings.map((f) => f.recommendation)).slice(0, 10)
  };
}

function dedupe(arr) {
  return Array.from(new Set(arr));
}

export function renderReportHtml(report) {
  const severityColor = { CRITICAL: "#ff3b5c", HIGH: "#ff8a3d", MEDIUM: "#ffd23d", LOW: "#7fd858", INFO: "#5aa8ff" };
  const findingsHtml = report.findings
    .map(
      (f) => `
    <div class="finding sev-${f.severity}">
      <div class="finding-head">
        <span class="badge" style="background:${severityColor[f.severity]}">${f.severity}</span>
        <span class="finding-title">${escapeHtml(f.description)}</span>
      </div>
      <p class="finding-evidence"><strong>Evidence:</strong> ${escapeHtml(f.evidence)}</p>
      <p class="finding-rec"><strong>Recommendation:</strong> ${escapeHtml(f.recommendation)}</p>
    </div>`
    )
    .join("\n");

  const featureRows = Object.entries(report.behaviorDrift.featureDeltas || {})
    .map(
      ([k, v]) => `<tr><td>${escapeHtml(k)}</td><td>${v.baseline}</td><td>${v.current}</td><td>${v.delta >= 0 ? "+" : ""}${v.delta}</td><td>${v.percentChange >= 0 ? "+" : ""}${v.percentChange}%</td></tr>`
    )
    .join("\n");

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8" />
<title>TrustShield Report — ${escapeHtml(report.meta.domain)}</title>
<style>
  body { font-family: 'Segoe UI', Roboto, Arial, sans-serif; background:#0b0e14; color:#e8ecf4; margin:0; padding:40px; }
  .report { max-width: 860px; margin: 0 auto; }
  h1 { font-size: 24px; margin-bottom:4px; }
  .meta { color:#8b93a7; font-size:13px; margin-bottom:24px; }
  .score-card { display:flex; gap:24px; align-items:center; background:#141a26; border:1px solid #232b3d; border-radius:16px; padding:24px; margin-bottom:24px; }
  .score-big { font-size:56px; font-weight:800; }
  .risk-badge { display:inline-block; padding:6px 14px; border-radius:999px; font-weight:700; font-size:13px; background:#232b3d; }
  .breakdown { display:grid; grid-template-columns: repeat(4, 1fr); gap:12px; margin:20px 0; }
  .breakdown div { background:#141a26; border:1px solid #232b3d; border-radius:10px; padding:12px; text-align:center; }
  .breakdown .label { color:#8b93a7; font-size:11px; text-transform:uppercase; letter-spacing:.05em; }
  .breakdown .value { font-size:22px; font-weight:700; margin-top:4px; }
  h2 { font-size:16px; text-transform:uppercase; letter-spacing:.05em; color:#8b93a7; margin-top:36px; border-bottom:1px solid #232b3d; padding-bottom:8px; }
  .finding { background:#141a26; border:1px solid #232b3d; border-left:4px solid #444; border-radius:10px; padding:14px 16px; margin-bottom:10px; }
  .finding-head { display:flex; align-items:center; gap:10px; margin-bottom:8px; }
  .badge { color:#0b0e14; font-weight:800; font-size:11px; padding:2px 8px; border-radius:6px; }
  .finding-title { font-weight:600; }
  .finding-evidence, .finding-rec { font-size:13px; color:#c3c9d9; margin:4px 0; }
  table { width:100%; border-collapse: collapse; font-size:13px; margin-top:10px; }
  th, td { text-align:left; padding:8px; border-bottom:1px solid #232b3d; }
  th { color:#8b93a7; font-weight:600; text-transform:uppercase; font-size:11px; }
  ol { font-size:14px; line-height:1.8; }
  @media print { body { background:white; color:#111; } .score-card, .finding, .breakdown div { background:#f5f5f7; border-color:#ddd; } }
</style>
</head>
<body>
  <div class="report">
    <h1>TrustShield Security &amp; Trust Report</h1>
    <div class="meta">${escapeHtml(report.meta.domain)} · ${escapeHtml(report.meta.url)} · Generated ${escapeHtml(report.meta.generatedAt)}</div>

    <div class="score-card">
      <div class="score-big">${report.trustScore}</div>
      <div>
        <div class="risk-badge">${escapeHtml(report.riskLevel)}</div>
        <div style="margin-top:8px; color:#8b93a7; font-size:13px;">Behavior Drift: ${report.behaviorDrift.insufficientData ? "Insufficient data" : report.behaviorDrift.band + " (" + report.behaviorDrift.score + "%)"}</div>
      </div>
    </div>

    <div class="breakdown">
      <div><div class="label">Security</div><div class="value">${report.scoreBreakdown.security}</div></div>
      <div><div class="label">Behavior</div><div class="value">${report.scoreBreakdown.behavior}</div></div>
      <div><div class="label">Privacy</div><div class="value">${report.scoreBreakdown.privacy}</div></div>
      <div><div class="label">Intelligence</div><div class="value">${report.scoreBreakdown.intelligence}</div></div>
    </div>

    <h2>Findings (${report.findings.length})</h2>
    ${findingsHtml || "<p>No findings detected.</p>"}

    <h2>Behavior — What Changed?</h2>
    ${
      report.behaviorDrift.insufficientData
        ? "<p>Insufficient historical data — baseline is still being established.</p>"
        : `<table><thead><tr><th>Metric</th><th>Baseline</th><th>Current</th><th>Δ</th><th>% Change</th></tr></thead><tbody>${featureRows}</tbody></table>`
    }

    <h2>Recommendations</h2>
    <ol>${report.recommendations.map((r) => `<li>${escapeHtml(r)}</li>`).join("")}</ol>

    <p style="margin-top:40px; color:#5b6478; font-size:11px;">Generated by TrustShield — passive, permission-safe analysis. This report does not constitute a penetration test or legal security certification.</p>
  </div>
</body>
</html>`;
}

function escapeHtml(str) {
  return String(str ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}
