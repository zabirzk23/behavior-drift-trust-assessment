/**
 * PrivacyAnalyzer
 * Looks only at *counts* of cookies/localStorage keys exposed by
 * document.cookie / localStorage.length — never their contents.
 * This deliberately avoids reading any actual cookie or storage values.
 */

export function analyzePrivacy({ cookieCount = 0, localStorageKeyCount = 0, thirdPartyScriptCount = 0 }) {
  const findings = [];

  if (cookieCount >= 20) {
    findings.push(mk("PRIV-COOKIE-001", "Privacy", "LOW",
      "Large number of cookies set on this page",
      `${cookieCount} cookies detected via document.cookie.`,
      "Review cookie usage; ensure non-essential cookies request consent."));
  }

  if (localStorageKeyCount >= 25) {
    findings.push(mk("PRIV-LS-001", "Privacy", "INFO",
      "Extensive use of localStorage",
      `${localStorageKeyCount} localStorage keys detected.`,
      "Confirm locally stored data does not include sensitive information."));
  }

  if (thirdPartyScriptCount >= 10) {
    findings.push(mk("PRIV-3P-001", "Privacy", "MEDIUM",
      "High third-party script exposure increases data-sharing surface",
      `${thirdPartyScriptCount} third-party scripts loaded, each a potential data recipient.`,
      "Minimize third-party script inclusion or use a tag-manager with consent gating."));
  }

  return findings;
}

/**
 * Privacy sub-score, 0-100 (higher = more private), used as an input to the
 * weighted Trust Score composite.
 */
export function computePrivacyScore({ cookieCount, localStorageKeyCount, trackerCount, thirdPartyScriptCount }) {
  let score = 100;
  score -= Math.min(30, cookieCount * 1.2);
  score -= Math.min(15, localStorageKeyCount * 0.6);
  score -= Math.min(35, trackerCount * 5);
  score -= Math.min(20, thirdPartyScriptCount * 1.5);
  return Math.max(0, Math.round(score));
}

function mk(id, category, severity, description, evidence, recommendation) {
  const map = { CRITICAL: 35, HIGH: 25, MEDIUM: 15, LOW: 5, INFO: 0 };
  return { id, category, severity, description, evidence, scoreImpact: map[severity], recommendation };
}
