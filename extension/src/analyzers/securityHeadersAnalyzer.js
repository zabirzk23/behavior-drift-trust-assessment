/**
 * SecurityHeadersAnalyzer
 * Evaluates HTTP response security headers captured passively via
 * chrome.webRequest.onHeadersReceived (background/background.js).
 * Purely observational — no requests are modified or blocked.
 */

const RECOMMENDED_HEADERS = [
  {
    name: "content-security-policy",
    id: "SEC-CSP-001",
    category: "Security Headers",
    severity: "MEDIUM",
    description: "Missing Content-Security-Policy header",
    recommendation:
      "Implement a Content-Security-Policy to restrict script/resource origins and mitigate XSS."
  },
  {
    name: "strict-transport-security",
    id: "SEC-HSTS-001",
    category: "Security Headers",
    severity: "MEDIUM",
    description: "Missing Strict-Transport-Security (HSTS) header",
    recommendation:
      "Add HSTS to force browsers to use HTTPS for all future connections to this domain."
  },
  {
    name: "x-content-type-options",
    id: "SEC-XCTO-001",
    category: "Security Headers",
    severity: "LOW",
    description: "Missing X-Content-Type-Options header",
    recommendation: "Add 'X-Content-Type-Options: nosniff' to prevent MIME-sniffing attacks."
  },
  {
    name: "x-frame-options",
    id: "SEC-XFO-001",
    category: "Security Headers",
    severity: "LOW",
    description: "Missing X-Frame-Options / frame-ancestors protection",
    recommendation: "Add X-Frame-Options or a CSP frame-ancestors directive to prevent clickjacking."
  },
  {
    name: "referrer-policy",
    id: "SEC-RP-001",
    category: "Security Headers",
    severity: "INFO",
    description: "Missing Referrer-Policy header",
    recommendation: "Set a Referrer-Policy to limit information leaked via the Referer header."
  },
  {
    name: "permissions-policy",
    id: "SEC-PP-001",
    category: "Security Headers",
    severity: "INFO",
    description: "Missing Permissions-Policy header",
    recommendation: "Set a Permissions-Policy to restrict powerful browser features (camera, geolocation, etc.)."
  }
];

/**
 * @param {Object.<string,string>} headersMap  lower-cased header name -> value
 * @returns {import('../types/types.js').Finding[]}
 */
export function analyzeSecurityHeaders(headersMap) {
  const findings = [];
  for (const rule of RECOMMENDED_HEADERS) {
    if (!headersMap || !(rule.name in headersMap)) {
      findings.push({
        id: rule.id,
        category: rule.category,
        severity: rule.severity,
        description: rule.description,
        evidence: `Header '${rule.name}' not present in response.`,
        scoreImpact: severityToImpact(rule.severity),
        recommendation: rule.recommendation
      });
    }
  }

  // Weak / permissive CSP check
  const csp = headersMap && headersMap["content-security-policy"];
  if (csp && /unsafe-inline|unsafe-eval|\*/.test(csp)) {
    findings.push({
      id: "SEC-CSP-002",
      category: "Security Headers",
      severity: "LOW",
      description: "Content-Security-Policy contains permissive directives",
      evidence: `CSP includes wildcard or unsafe-inline/unsafe-eval: "${csp.slice(0, 120)}${csp.length > 120 ? "…" : ""}"`,
      scoreImpact: severityToImpact("LOW"),
      recommendation: "Tighten CSP by removing 'unsafe-inline', 'unsafe-eval', and wildcard '*' sources."
    });
  }

  return findings;
}

function severityToImpact(severity) {
  const map = { CRITICAL: 35, HIGH: 25, MEDIUM: 15, LOW: 5, INFO: 0 };
  return map[severity] ?? 0;
}
