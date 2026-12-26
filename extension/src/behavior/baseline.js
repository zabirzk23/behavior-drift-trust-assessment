/**
 * Behavior Baseline
 * Maintains a rolling window of BehaviorSnapshots per domain and exposes
 * statistical summaries (mean, std-dev) used by the drift detector.
 */

const FEATURES = [
  "requestCount",
  "externalDomainCount",
  "scriptCount",
  "thirdPartyScriptCount",
  "redirectCount",
  "trackerCount",
  "uniqueResourceCount"
];

const MIN_SAMPLES_FOR_BASELINE = 3;

/**
 * @param {import('../types/types.js').BehaviorSnapshot[]} history
 */
export function summarizeBaseline(history) {
  if (!history || history.length < MIN_SAMPLES_FOR_BASELINE) {
    return { insufficientData: true, sampleCount: history ? history.length : 0, stats: null };
  }
  const stats = {};
  for (const feature of FEATURES) {
    const values = history.map((s) => s[feature] ?? 0);
    const mean = average(values);
    const std = stdDev(values, mean);
    stats[feature] = { mean, std: std === 0 ? 1 : std, min: Math.min(...values), max: Math.max(...values) };
  }
  return { insufficientData: false, sampleCount: history.length, stats };
}

function average(values) {
  return values.reduce((a, b) => a + b, 0) / values.length;
}

function stdDev(values, mean) {
  const variance = values.reduce((sum, v) => sum + (v - mean) ** 2, 0) / values.length;
  return Math.sqrt(variance);
}

export { FEATURES, MIN_SAMPLES_FOR_BASELINE };
