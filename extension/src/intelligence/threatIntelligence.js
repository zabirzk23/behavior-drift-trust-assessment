/**
 * ThreatIntelligenceProvider abstraction.
 *
 * Real deployments would plug in a live feed (e.g. Google Safe Browsing,
 * PhishTank, VirusTotal domain reputation, an internal SOC blocklist).
 * For this mini-project we ship a MockThreatIntelligenceProvider backed by
 * a small local JSON list so the pipeline is fully demonstrable offline
 * and — critically — so we never fabricate a "malicious" verdict about a
 * real website. Unknown domains always resolve to a neutral score.
 */

/**
 * @interface ThreatIntelligenceProvider
 * getDomainReputation(domain: string) => Promise<{
 *   knownMalicious: boolean,
 *   knownPhishing: boolean,
 *   reputationScore: number, // 0-100, higher = better reputation
 *   source: string
 * }>
 */

const LOCAL_DEMO_BLOCKLIST = new Set([
  // Intentionally-fake demo-only entries used solely for the "severe drift /
  // malicious indicator" test fixture — see tests/scoring.test.js
  "malicious-demo.trustshield.local",
  "phishing-demo.trustshield.local"
]);

const LOCAL_DEMO_ALLOWLIST_BONUS = new Set([
  "google.com", "www.google.com",
  "microsoft.com", "www.microsoft.com",
  "wikipedia.org", "en.wikipedia.org",
  "github.com",
  "mozilla.org"
]);

export class MockThreatIntelligenceProvider {
  async getDomainReputation(domain) {
    if (!domain) {
      return { knownMalicious: false, knownPhishing: false, reputationScore: 60, source: "mock-local" };
    }
    if (LOCAL_DEMO_BLOCKLIST.has(domain)) {
      return { knownMalicious: true, knownPhishing: true, reputationScore: 5, source: "mock-local" };
    }
    if (LOCAL_DEMO_ALLOWLIST_BONUS.has(domain)) {
      return { knownMalicious: false, knownPhishing: false, reputationScore: 95, source: "mock-local" };
    }
    // Neutral default — we deliberately do NOT guess reputation for unknown
    // real-world domains beyond a flat neutral baseline.
    return { knownMalicious: false, knownPhishing: false, reputationScore: 70, source: "mock-local-neutral" };
  }
}

/**
 * Placeholder for a future live provider. Swap this in once an API key
 * is available; the rest of the pipeline is provider-agnostic.
 */
export class RemoteThreatIntelligenceProvider {
  constructor(apiBaseUrl, apiKey) {
    this.apiBaseUrl = apiBaseUrl;
    this.apiKey = apiKey;
  }
  async getDomainReputation(domain) {
    throw new Error("RemoteThreatIntelligenceProvider not configured for this build — use MockThreatIntelligenceProvider.");
  }
}

/**
 * @param {string} domain
 * @param {{knownMalicious:boolean, reputationScore:number}} reputation
 * @returns {import('../types/types.js').Finding[]}
 */
export function reputationToFindings(domain, reputation) {
  const findings = [];
  if (reputation.knownMalicious) {
    findings.push({
      id: "INTEL-MAL-001",
      category: "Threat Intelligence",
      severity: "CRITICAL",
      description: "Domain matches a known-malicious indicator (demo dataset)",
      evidence: `Domain "${domain}" flagged by ${reputation.source}.`,
      scoreImpact: 35,
      recommendation: "Do not proceed. Avoid entering any information on this site."
    });
  } else if (reputation.knownPhishing) {
    findings.push({
      id: "INTEL-PHISH-001",
      category: "Threat Intelligence",
      severity: "CRITICAL",
      description: "Domain matches a known phishing indicator (demo dataset)",
      evidence: `Domain "${domain}" flagged by ${reputation.source}.`,
      scoreImpact: 35,
      recommendation: "Do not enter credentials or personal information."
    });
  }
  return findings;
}

export function computeIntelligenceScore(reputation) {
  return Math.max(0, Math.min(100, Math.round(reputation.reputationScore)));
}
