/**
 * StorageManager
 * Thin wrapper over chrome.storage.local. All data stays on-device.
 * Keys are namespaced per domain so history never mixes across sites.
 *
 * Schema:
 *   ts::baseline::<domain>        -> BehaviorSnapshot[]  (rolling window, max 30)
 *   ts::scoreHistory::<domain>    -> {timestamp, trustScore, driftScore}[]
 *   ts::lastAnalysis::<domain>    -> full analysis result (for popup reload)
 *   ts::config                    -> user-configurable weights & thresholds
 */

const MAX_BASELINE_SAMPLES = 30;
const MAX_SCORE_HISTORY = 60;

export const DEFAULT_CONFIG = {
  weights: {
    security: 0.35,
    behavior: 0.3,
    privacy: 0.2,
    intelligence: 0.15
  },
  severityWeights: {
    CRITICAL: 35,
    HIGH: 25,
    MEDIUM: 15,
    LOW: 5,
    INFO: 0
  },
  driftBands: [
    { max: 20, label: "Normal" },
    { max: 40, label: "Low Drift" },
    { max: 60, label: "Moderate Drift" },
    { max: 80, label: "High Drift" },
    { max: 100, label: "Severe Drift" }
  ],
  riskBands: [
    { min: 90, label: "VERY LOW RISK", emoji: "🟢" },
    { min: 75, label: "LOW RISK", emoji: "🟢" },
    { min: 50, label: "MODERATE RISK", emoji: "🟡" },
    { min: 25, label: "HIGH RISK", emoji: "🟠" },
    { min: 0, label: "CRITICAL RISK", emoji: "🔴" }
  ]
};

async function getAll(key) {
  const result = await chrome.storage.local.get(key);
  return result[key];
}

async function setAll(key, value) {
  await chrome.storage.local.set({ [key]: value });
}

export async function getConfig() {
  const cfg = await getAll("ts::config");
  return cfg || DEFAULT_CONFIG;
}

export async function setConfig(partialConfig) {
  const current = await getConfig();
  const merged = { ...current, ...partialConfig };
  await setAll("ts::config", merged);
  return merged;
}

export async function getBaseline(domain) {
  const data = await getAll(`ts::baseline::${domain}`);
  return data || [];
}

export async function appendBaselineSnapshot(domain, snapshot) {
  const history = await getBaseline(domain);
  history.push(snapshot);
  while (history.length > MAX_BASELINE_SAMPLES) history.shift();
  await setAll(`ts::baseline::${domain}`, history);
  return history;
}

export async function getScoreHistory(domain) {
  const data = await getAll(`ts::scoreHistory::${domain}`);
  return data || [];
}

export async function appendScoreHistory(domain, entry) {
  const history = await getScoreHistory(domain);
  history.push(entry);
  while (history.length > MAX_SCORE_HISTORY) history.shift();
  await setAll(`ts::scoreHistory::${domain}`, history);
  return history;
}

export async function getLastAnalysis(domain) {
  return (await getAll(`ts::lastAnalysis::${domain}`)) || null;
}

export async function setLastAnalysis(domain, analysis) {
  await setAll(`ts::lastAnalysis::${domain}`, analysis);
}

export async function clearDomainData(domain) {
  await chrome.storage.local.remove([
    `ts::baseline::${domain}`,
    `ts::scoreHistory::${domain}`,
    `ts::lastAnalysis::${domain}`
  ]);
}

export async function clearAllData() {
  await chrome.storage.local.clear();
}
