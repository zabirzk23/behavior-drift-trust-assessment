/**
 * TrustShield Background Service Worker (Manifest V3, ES module)
 *
 * Responsibilities:
 *  - Passively observe response headers via webRequest (no blocking/modification)
 *  - Receive DOM snapshots from the content script
 *  - Run analyzers -> scoring engine -> drift detector -> explanation
 *  - Persist baseline + score history via storageManager
 *  - Serve the latest analysis to popup.js / dashboard.js on request
 */

import { analyzeSecurityHeaders } from "../src/analyzers/securityHeadersAnalyzer.js";
import { analyzePageResources } from "../src/analyzers/pageResourceAnalyzer.js";
import { analyzePrivacy, computePrivacyScore } from "../src/analyzers/privacyAnalyzer.js";
import {
  MockThreatIntelligenceProvider,
  reputationToFindings,
  computeIntelligenceScore
} from "../src/intelligence/threatIntelligence.js";
import { detectDriftLocal, detectDriftRemote } from "../src/behavior/driftDetector.js";
import {
  computeSecurityScore,
  computeBehaviorScore,
  computeTrustScore,
  riskLevelFor,
  buildExplanation
} from "../src/scoring/scoringEngine.js";
import {
  getConfig,
  getBaseline,
  appendBaselineSnapshot,
  getScoreHistory,
  appendScoreHistory,
  getLastAnalysis,
  setLastAnalysis
} from "../src/storage/storageManager.js";

const intelProvider = new MockThreatIntelligenceProvider();

/** tabId -> { domain, headersMap } captured from webRequest for the main frame */
const headerCache = new Map();
/** tabId -> redirect count observed since last navigation */
const redirectCache = new Map();

// ---------------------------------------------------------------------------
// Passive header / redirect observation (webRequest, non-blocking)
// ---------------------------------------------------------------------------

chrome.webRequest.onHeadersReceived.addListener(
  (details) => {
    if (details.type !== "main_frame") return;
    const headersMap = {};
    for (const h of details.responseHeaders || []) {
      headersMap[h.name.toLowerCase()] = h.value ?? "";
    }
    headerCache.set(details.tabId, { url: details.url, headersMap });
  },
  { urls: ["http://*/*", "https://*/*"] },
  ["responseHeaders"]
);

chrome.webRequest.onBeforeRedirect.addListener(
  (details) => {
    if (details.type !== "main_frame") return;
    redirectCache.set(details.tabId, (redirectCache.get(details.tabId) || 0) + 1);
  },
  { urls: ["http://*/*", "https://*/*"] }
);

chrome.webNavigation.onCommitted.addListener((details) => {
  if (details.frameId === 0) {
    // New top-level navigation started — redirect count resets for this cycle.
    redirectCache.set(details.tabId, redirectCache.get(details.tabId) || 0);
  }
});

// ---------------------------------------------------------------------------
// Main pipeline — triggered when content script reports DOM data
// ---------------------------------------------------------------------------

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (message.type === "TS_PAGE_DATA" && sender.tab) {
    handlePageData(message.pageData, sender.tab.id).catch((err) =>
      console.error("[TrustShield] Pipeline error:", err)
    );
    return false;
  }

  if (message.type === "TS_GET_ANALYSIS") {
    getActiveTabAnalysis(message.tabId).then(sendResponse);
    return true; // async response
  }

  if (message.type === "TS_RUN_ANALYSIS_NOW") {
    chrome.tabs.get(message.tabId, (tab) => {
      chrome.scripting.executeScript(
        { target: { tabId: message.tabId }, files: ["content/content-script.js"] },
        () => sendResponse({ ok: true })
      );
    });
    return true;
  }

  return false;
});

async function handlePageData(pageData, tabId) {
  const domain = safeHostname(pageData.url);
  if (!domain) return;

  const config = await getConfig();
  const cached = headerCache.get(tabId);
  const headersMap = cached && safeHostname(cached.url) === domain ? cached.headersMap : {};
  const redirectCount = redirectCache.get(tabId) || pageData.redirectCount || 0;

  // --- Analyzers ---
  const headerFindings = analyzeSecurityHeaders(headersMap);
  const { findings: resourceFindings, snapshot: partialSnapshot } = analyzePageResources({
    ...pageData,
    redirectCount
  });
  const privacyFindings = analyzePrivacy({
    cookieCount: pageData.cookieCount,
    localStorageKeyCount: pageData.localStorageKeyCount,
    thirdPartyScriptCount: partialSnapshot.thirdPartyScriptCount
  });
  const reputation = await intelProvider.getDomainReputation(domain);
  const intelFindings = reputationToFindings(domain, reputation);

  const allFindings = [...headerFindings, ...resourceFindings, ...privacyFindings, ...intelFindings];

  // --- Behavior baseline + drift ---
  const snapshot = {
    timestamp: Date.now(),
    domain,
    ...partialSnapshot
  };
  const history = await getBaseline(domain);
  const driftEngine = config.driftEngine || "local-statistical";
  const drift =
    driftEngine === "isolation-forest"
      ? await detectDriftRemote(snapshot, history, config.backendUrl)
      : detectDriftLocal(snapshot, history);

  // --- Scoring ---
  const securityScore = computeSecurityScore([...headerFindings, ...resourceFindings]);
  const behaviorScore = computeBehaviorScore(drift);
  const privacyScore = computePrivacyScore({
    cookieCount: pageData.cookieCount,
    localStorageKeyCount: pageData.localStorageKeyCount,
    trackerCount: partialSnapshot.trackerCount,
    thirdPartyScriptCount: partialSnapshot.thirdPartyScriptCount
  });
  const intelligenceScore = computeIntelligenceScore(reputation);

  const trustScore = computeTrustScore(
    { security: securityScore, behavior: behaviorScore, privacy: privacyScore, intelligence: intelligenceScore },
    config.weights
  );
  const riskLevel = riskLevelFor(trustScore, config.riskBands);

  const previous = await getLastAnalysis(domain);
  const explanation = buildExplanation(
    allFindings,
    drift,
    previous ? previous.scores.trustScore : null,
    trustScore
  );

  const analysis = {
    domain,
    url: pageData.url,
    timestamp: Date.now(),
    findings: allFindings,
    drift,
    scores: {
      securityScore,
      behaviorScore,
      privacyScore,
      intelligenceScore,
      trustScore,
      riskLevel
    },
    explanation,
    config,
    behaviorSnapshot: snapshot
  };

  await appendBaselineSnapshot(domain, snapshot);
  await appendScoreHistory(domain, { timestamp: analysis.timestamp, trustScore, driftScore: drift.driftScore });
  await setLastAnalysis(domain, analysis);

  redirectCache.set(tabId, 0);

  // Push a badge update
  updateBadge(tabId, trustScore, riskLevel);
}

async function getActiveTabAnalysis(tabId) {
  return new Promise((resolve) => {
    chrome.tabs.get(tabId, async (tab) => {
      if (chrome.runtime.lastError || !tab || !tab.url) {
        resolve(null);
        return;
      }
      const domain = safeHostname(tab.url);
      if (!domain) {
        resolve(null);
        return;
      }
      const analysis = await getLastAnalysis(domain);
      const history = await getScoreHistory(domain);
      resolve({ analysis, history });
    });
  });
}

function updateBadge(tabId, trustScore, riskLevel) {
  const colorMap = {
    "VERY LOW RISK": "#2ecc71",
    "LOW RISK": "#7fd858",
    "MODERATE RISK": "#ffd23d",
    "HIGH RISK": "#ff8a3d",
    "CRITICAL RISK": "#ff3b5c"
  };
  chrome.action.setBadgeText({ tabId, text: String(trustScore) });
  chrome.action.setBadgeBackgroundColor({ tabId, color: colorMap[riskLevel.label] || "#5aa8ff" });
}

function safeHostname(url) {
  try {
    return new URL(url).hostname;
  } catch {
    return null;
  }
}
