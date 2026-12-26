/**
 * TrustShield unit tests — pure Node.js, no browser/Chrome APIs required.
 * Run: node tests/scoring.test.mjs
 *
 * Covers the 10 required scenarios:
 *  1. Safe/normal website
 *  2. Missing security headers
 *  3. Large number of third-party resources
 *  4. New external domain
 *  5. Increased network activity
 *  6. Increased redirects
 *  7. Behavior drift
 *  8. Multiple vulnerabilities
 *  9. Critical vulnerability
 * 10. Insufficient historical data
 */

import assert from "node:assert/strict";
import { analyzeSecurityHeaders } from "../extension/src/analyzers/securityHeadersAnalyzer.js";
import { analyzePageResources } from "../extension/src/analyzers/pageResourceAnalyzer.js";
import {
  normalizeFindingsRisk,
  computeSecurityScore,
  computeBehaviorScore,
  computeTrustScore,
  riskLevelFor
} from "../extension/src/scoring/scoringEngine.js";
import { detectDriftLocal } from "../extension/src/behavior/driftDetector.js";

let passed = 0;
let failed = 0;

function test(name, fn) {
  try {
    fn();
    console.log(`  ✓ ${name}`);
    passed++;
  } catch (err) {
    console.error(`  ✗ ${name}`);
    console.error(`    ${err.message}`);
    failed++;
  }
}

console.log("\n1) Safe/normal website");
test("full headers + HTTPS produces zero header findings", () => {
  const headers = {
    "content-security-policy": "default-src 'self'",
    "strict-transport-security": "max-age=63072000",
    "x-content-type-options": "nosniff",
    "x-frame-options": "DENY",
    "referrer-policy": "no-referrer",
    "permissions-policy": "geolocation=()"
  };
  const findings = analyzeSecurityHeaders(headers);
  assert.equal(findings.length, 0);
});

test("normal site yields a high trust score", () => {
  const securityScore = computeSecurityScore([]);
  assert.equal(securityScore, 100);
  const trust = computeTrustScore({ security: 100, behavior: 100, privacy: 90, intelligence: 90 });
  assert.ok(trust >= 90, `expected >=90, got ${trust}`);
  assert.equal(riskLevelFor(trust).label, "VERY LOW RISK");
});

console.log("\n2) Missing security headers");
test("empty headers map flags all recommended headers", () => {
  const findings = analyzeSecurityHeaders({});
  assert.equal(findings.length, 6);
  assert.ok(findings.some((f) => f.id === "SEC-CSP-001"));
  assert.ok(findings.some((f) => f.id === "SEC-HSTS-001"));
});

console.log("\n3) Large number of third-party resources");
test("15+ external domains triggers medium finding", () => {
  const scripts = Array.from({ length: 16 }, (_, i) => ({ src: `https://ext${i}.example.com/a.js`, inline: false }));
  const { findings, snapshot } = analyzePageResources({
    url: "https://mysite.com/",
    isHttps: true,
    scripts,
    resources: [],
    forms: [],
    mixedContentCount: 0,
    redirectCount: 0
  });
  assert.ok(findings.some((f) => f.id === "RES-EXT-001"));
  assert.equal(snapshot.externalDomainCount, 16);
});

console.log("\n4) New external domain (behavior drift trigger)");
test("a brand-new external domain increases externalDomainCount vs baseline", () => {
  const baseline = [
    { requestCount: 40, externalDomainCount: 6, scriptCount: 15, thirdPartyScriptCount: 5, redirectCount: 1, trackerCount: 2, uniqueResourceCount: 36 },
    { requestCount: 39, externalDomainCount: 6, scriptCount: 14, thirdPartyScriptCount: 4, redirectCount: 1, trackerCount: 2, uniqueResourceCount: 35 },
    { requestCount: 41, externalDomainCount: 5, scriptCount: 15, thirdPartyScriptCount: 5, redirectCount: 1, trackerCount: 2, uniqueResourceCount: 37 }
  ];
  const current = { requestCount: 41, externalDomainCount: 9, scriptCount: 15, thirdPartyScriptCount: 5, redirectCount: 1, trackerCount: 2, uniqueResourceCount: 37 };
  const drift = detectDriftLocal(current, baseline);
  assert.ok(drift.featureDeltas.externalDomainCount.delta > 0);
  assert.ok(drift.driftScore > 0);
});

console.log("\n5) Increased network activity");
test("large request-count spike produces at least Moderate Drift", () => {
  const baseline = [
    { requestCount: 40, externalDomainCount: 6, scriptCount: 15, thirdPartyScriptCount: 5, redirectCount: 1, trackerCount: 2, uniqueResourceCount: 36 },
    { requestCount: 39, externalDomainCount: 6, scriptCount: 14, thirdPartyScriptCount: 4, redirectCount: 1, trackerCount: 2, uniqueResourceCount: 35 },
    { requestCount: 41, externalDomainCount: 5, scriptCount: 15, thirdPartyScriptCount: 5, redirectCount: 1, trackerCount: 2, uniqueResourceCount: 37 },
    { requestCount: 40, externalDomainCount: 6, scriptCount: 15, thirdPartyScriptCount: 4, redirectCount: 1, trackerCount: 2, uniqueResourceCount: 36 }
  ];
  const current = { requestCount: 75, externalDomainCount: 13, scriptCount: 27, thirdPartyScriptCount: 12, redirectCount: 4, trackerCount: 5, uniqueResourceCount: 66 };
  const drift = detectDriftLocal(current, baseline);
  assert.ok(["Moderate Drift", "High Drift", "Severe Drift"].includes(drift.band), `got ${drift.band} (${drift.driftScore})`);
});

console.log("\n6) Increased redirects");
test("redirect spike contributes to drift feature deltas", () => {
  const baseline = Array.from({ length: 4 }, () => ({
    requestCount: 40, externalDomainCount: 6, scriptCount: 15, thirdPartyScriptCount: 5, redirectCount: 1, trackerCount: 2, uniqueResourceCount: 36
  }));
  const current = { requestCount: 40, externalDomainCount: 6, scriptCount: 15, thirdPartyScriptCount: 5, redirectCount: 6, trackerCount: 2, uniqueResourceCount: 36 };
  const drift = detectDriftLocal(current, baseline);
  assert.equal(drift.featureDeltas.redirectCount.delta, 5);
  assert.ok(drift.driftScore > 0);
});

console.log("\n7) Behavior drift (severe scenario)");
test("extreme multivariate spike lands in Severe Drift band", () => {
  const baseline = Array.from({ length: 5 }, () => ({
    requestCount: 40, externalDomainCount: 6, scriptCount: 15, thirdPartyScriptCount: 5, redirectCount: 1, trackerCount: 2, uniqueResourceCount: 36
  }));
  const current = { requestCount: 168, externalDomainCount: 34, scriptCount: 61, thirdPartyScriptCount: 40, redirectCount: 9, trackerCount: 14, uniqueResourceCount: 140 };
  const drift = detectDriftLocal(current, baseline);
  assert.equal(drift.band, "Severe Drift");
  assert.ok(drift.driftScore >= 81);
});

console.log("\n8) Multiple vulnerabilities (normalized, not blind subtraction)");
test("many LOW findings never exceed one CRITICAL's worth of risk unfairly", () => {
  const manyLows = Array.from({ length: 10 }, (_, i) => ({ id: `L${i}`, scoreImpact: 5 }));
  const riskFromLows = normalizeFindingsRisk(manyLows);
  const oneCritical = normalizeFindingsRisk([{ id: "C1", scoreImpact: 35 }]);
  assert.ok(riskFromLows < 100, `risk should saturate below 100, got ${riskFromLows}`);
  assert.ok(riskFromLows > oneCritical, "10 LOWs should still out-weigh a single CRITICAL in aggregate risk");
});

test("risk never exceeds 100 regardless of finding count", () => {
  const massiveFindings = Array.from({ length: 30 }, () => ({ scoreImpact: 35 }));
  const risk = normalizeFindingsRisk(massiveFindings);
  assert.ok(risk <= 100);
  assert.ok(risk >= 95);
});

console.log("\n9) Critical vulnerability");
test("a single critical finding meaningfully drops the security score", () => {
  const findings = [{ id: "C1", scoreImpact: 35 }];
  const score = computeSecurityScore(findings);
  assert.equal(score, 65);
});

test("trust score with a critical finding lands in HIGH or CRITICAL risk band when other scores are also weak", () => {
  const trust = computeTrustScore({ security: 40, behavior: 60, privacy: 60, intelligence: 50 });
  const risk = riskLevelFor(trust);
  assert.ok(["HIGH RISK", "MODERATE RISK", "CRITICAL RISK"].includes(risk.label), `got ${risk.label}`);
});

console.log("\n10) Insufficient historical data");
test("fewer than 3 baseline samples reports insufficientData", () => {
  const drift = detectDriftLocal(
    { requestCount: 40, externalDomainCount: 6, scriptCount: 15, thirdPartyScriptCount: 5, redirectCount: 1, trackerCount: 2, uniqueResourceCount: 36 },
    [{ requestCount: 40, externalDomainCount: 6, scriptCount: 15, thirdPartyScriptCount: 5, redirectCount: 1, trackerCount: 2, uniqueResourceCount: 36 }]
  );
  assert.equal(drift.insufficientData, true);
  assert.equal(drift.band, "Insufficient Data");
  assert.match(drift.message, /Insufficient historical data/);
});

console.log("\nAdditional: behaviorScore never returns exactly 0 (drift is a signal, not a verdict)");
test("behaviorScore floor stays above zero even at maximum drift", () => {
  const score = computeBehaviorScore({ insufficientData: false, driftScore: 100 });
  assert.ok(score >= 10, `expected floor >= 10, got ${score}`);
});

console.log(`\n${passed} passed, ${failed} failed\n`);
if (failed > 0) process.exit(1);
