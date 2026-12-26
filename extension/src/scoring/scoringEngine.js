/**
 * ScoringEngine
 *
 * ─────────────────────────────────────────────────────────────────────────
 * WHY THESE WEIGHTS (documented per project requirement — see also
 * docs/scoring-model.md):
 *
 *   Security      0.35  Directly observable, verifiable technical facts
 *                        (headers, HTTPS, forms) — the most objective and
 *                        actionable signal, so it gets the largest weight.
 *   Behavior      0.30  Drift is the project's core research contribution.
 *                        Weighted almost as heavily as Security, but kept
 *                        slightly lower because drift is an ANOMALY signal,
 *                        not a confirmed vulnerability — it needs
 *                        corroboration, which the explainability layer
 *                        provides.
 *   Privacy       0.20  Important but generally lower-severity than active
 *                        security flaws; excessive tracking rarely equals
 *                        an active compromise.
 *   Intelligence  0.15  Smallest weight because our mock provider is
 *                        intentionally conservative (near-neutral for
 *                        unknown domains) to avoid false accusations —
 *                        a live, high-confidence feed would justify
 *                        raising this weight in production.
 *
 * Weights are fully configurable via storageManager.setConfig() so the
 * team can re-tune them without touching code.
 * ─────────────────────────────────────────────────────────────────────────
 */

import { DEFAULT_CONFIG } from "../storage/storageManager.js";

/**
 * Normalizes a list of raw severity-weighted findings into a single
 * 0-100 "risk contribution" using a saturating (diminishing-returns)
 * combination instead of naive summation, so e.g. five LOW findings
 * don't equal one CRITICAL, and findings never push risk past 100.
 *
 * risk = 100 * (1 - Π(1 - impact_i/100))
 *
 * @param {import('../types/types.js').Finding[]} findings
 */
export function normalizeFindingsRisk(findings) {
  if (!findings || findings.length === 0) return 0;
  let survivalProduct = 1;
  for (const f of findings) {
    const impact = clamp(f.scoreImpact, 0, 100) / 100;
    survivalProduct *= 1 - impact;
  }
  const risk = 100 * (1 - survivalProduct);
  return Math.round(clamp(risk, 0, 100));
}

/**
 * Security sub-score (0-100, higher = safer) derived from header +
 * page-resource findings only.
 */
export function computeSecurityScore(securityFindings) {
  const risk = normalizeFindingsRisk(securityFindings);
  return clamp(100 - risk, 0, 100);
}

/**
 * Behavior sub-score (0-100, higher = safer) derived from the drift score.
 * Drift of 0 -> behaviorScore 100. Drift of 100 -> behaviorScore ~10
 * (never fully zero — drift alone is never treated as absolute proof
 * of malicious behavior, per project requirement).
 */
export function computeBehaviorScore(driftResult) {
  if (driftResult.insufficientData) return 75; // neutral-leaning-good default while learning
  return clamp(Math.round(100 - driftResult.driftScore * 0.9), 10, 100);
}

/**
 * Combines the four sub-scores into the final weighted Trust Score.
 *
 * @param {{security:number, behavior:number, privacy:number, intelligence:number}} scores
 * @param {{security:number, behavior:number, privacy:number, intelligence:number}} weights
 */
export function computeTrustScore(scores, weights = DEFAULT_CONFIG.weights) {
  const trust =
    scores.security * weights.security +
    scores.behavior * weights.behavior +
    scores.privacy * weights.privacy +
    scores.intelligence * weights.intelligence;
  return clamp(Math.round(trust), 0, 100);
}

export function riskLevelFor(trustScore, bands = DEFAULT_CONFIG.riskBands) {
  for (const band of bands) {
    if (trustScore >= band.min) return band;
  }
  return bands[bands.length - 1];
}

/**
 * Builds the ranked, human-readable explanation list ("Reasons") shown in
 * both User Mode and Developer Mode, plus a signed delta vs. the previous
 * trust score if one is supplied.
 *
 * @param {import('../types/types.js').Finding[]} allFindings
 * @param {import('../types/types.js').DriftResult} driftResult
 * @param {number|null} previousTrustScore
 * @param {number} currentTrustScore
 */
export function buildExplanation(allFindings, driftResult, previousTrustScore, currentTrustScore) {
  const reasons = allFindings
    .filter((f) => f.scoreImpact > 0)
    .sort((a, b) => b.scoreImpact - a.scoreImpact)
    .slice(0, 8)
    .map((f) => ({
      label: f.description,
      impact: -f.scoreImpact,
      reason: f.evidence,
      category: f.category,
      severity: f.severity,
      recommendation: f.recommendation
    }));

  if (!driftResult.insufficientData && driftResult.driftScore >= 21) {
    reasons.push({
      label: `Behavior drift detected (${driftResult.band})`,
      impact: -(Math.round(driftResult.driftScore * 0.3)),
      reason: "Current browsing-session behavior deviates from this domain's established baseline. Drift is a signal for review, not proof of malicious intent.",
      category: "Behavior",
      severity: driftResult.driftScore >= 61 ? "HIGH" : "MEDIUM",
      recommendation: "Use the 'What Changed?' view to inspect which specific metrics moved and investigate the cause."
    });
    reasons.sort((a, b) => a.impact - b.impact);
  }

  const delta = previousTrustScore == null ? null : currentTrustScore - previousTrustScore;

  return {
    previousTrustScore,
    currentTrustScore,
    delta,
    reasons
  };
}

function clamp(n, min, max) {
  return Math.max(min, Math.min(max, n));
}
