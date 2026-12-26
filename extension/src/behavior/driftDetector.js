/**
 * Behavior Drift Detector
 *
 * Two interchangeable engines, selected by config.driftEngine:
 *
 *  1. "local-statistical" (DEFAULT, no backend required)
 *     A z-score / average-normalized-deviation anomaly score computed
 *     entirely in the browser. This is the practical, privacy-preserving
 *     default and is what the popup uses out of the box.
 *
 *  2. "isolation-forest" (OPTIONAL, requires backend/)
 *     Delegates to the FastAPI + scikit-learn IsolationForest service in
 *     backend/app/ml/drift_model.py for a research-grade anomaly score,
 *     trained on the same rolling feature history. Used for the academic
 *     /viva demonstration to show a real unsupervised ML model in the loop.
 *
 * Both engines are deliberately calibrated so behavior drift is reported
 * as an ANOMALY SIGNAL, never as a direct "this site is malicious" claim —
 * interpretation is left to the Explainability layer.
 */

import { summarizeBaseline, FEATURES } from "./baseline.js";

const BANDS = [
  { max: 20, label: "Normal" },
  { max: 40, label: "Low Drift" },
  { max: 60, label: "Moderate Drift" },
  { max: 80, label: "High Drift" },
  { max: 100, label: "Severe Drift" }
];

function bandFor(score) {
  for (const b of BANDS) if (score <= b.max) return b.label;
  return "Severe Drift";
}

/**
 * Local statistical drift engine — average absolute z-score across
 * features, squashed into 0-100 via a saturating curve so a handful of
 * wildly-off features can't blow the score past 100.
 *
 * @param {import('../types/types.js').BehaviorSnapshot} current
 * @param {import('../types/types.js').BehaviorSnapshot[]} history
 */
export function detectDriftLocal(current, history) {
  const baseline = summarizeBaseline(history);
  if (baseline.insufficientData) {
    return {
      driftScore: 0,
      band: "Insufficient Data",
      featureDeltas: {},
      insufficientData: true,
      sampleCount: baseline.sampleCount,
      message: `Insufficient historical data — baseline is still being established (${baseline.sampleCount}/3 samples collected).`
    };
  }

  const featureDeltas = {};
  let zSum = 0;
  for (const feature of FEATURES) {
    const { mean, std } = baseline.stats[feature];
    const value = current[feature] ?? 0;
    const z = Math.abs((value - mean) / std);
    zSum += z;
    featureDeltas[feature] = {
      baseline: round1(mean),
      current: value,
      delta: round1(value - mean),
      percentChange: mean === 0 ? (value === 0 ? 0 : 100) : round1(((value - mean) / mean) * 100),
      zScore: round1(z)
    };
  }
  const avgZ = zSum / FEATURES.length;

  // Saturating transform: avgZ of 0 -> 0, avgZ of ~3 -> ~100 (tanh curve)
  const driftScore = Math.round(100 * Math.tanh(avgZ / 2.2));

  return {
    driftScore: clamp(driftScore, 0, 100),
    band: bandFor(driftScore),
    featureDeltas,
    insufficientData: false,
    sampleCount: baseline.sampleCount,
    message: null
  };
}

/**
 * Calls the optional Python backend's IsolationForest endpoint.
 * Falls back to the local engine automatically if the backend is
 * unreachable (e.g. not running, offline demo, CORS blocked).
 */
export async function detectDriftRemote(current, history, backendUrl = "http://127.0.0.1:8000") {
  if (!history || history.length < 3) {
    return detectDriftLocal(current, history);
  }
  try {
    const response = await fetch(`${backendUrl}/api/v1/drift/score`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        current,
        history
      })
    });
    if (!response.ok) throw new Error(`Backend returned ${response.status}`);
    const data = await response.json();
    return {
      driftScore: data.drift_score,
      band: bandFor(data.drift_score),
      featureDeltas: data.feature_deltas,
      insufficientData: false,
      sampleCount: history.length,
      message: null,
      engine: "isolation-forest (backend)"
    };
  } catch (err) {
    console.warn("[TrustShield] IsolationForest backend unavailable, falling back to local engine:", err.message);
    const local = detectDriftLocal(current, history);
    local.engine = "local-statistical (fallback — backend unreachable)";
    return local;
  }
}

function round1(n) {
  return Math.round(n * 10) / 10;
}

function clamp(n, min, max) {
  return Math.max(min, Math.min(max, n));
}
