/**
 * PageResourceAnalyzer
 * Consumes the raw DOM-observation payload produced by content-script.js
 * (scripts, iframes, forms, resource origins) and turns it into
 * Findings + a normalized BehaviorSnapshot feature vector.
 *
 * All inputs are the kind of information any page can already see about
 * itself (document.scripts, performance.getEntriesByType, location, etc.)
 * — nothing here requires elevated permissions or touches user data.
 */

const KNOWN_TRACKER_PATTERNS = [
  /google-analytics\.com/i,
  /googletagmanager\.com/i,
  /doubleclick\.net/i,
  /facebook\.net/i,
  /connect\.facebook\.com/i,
  /hotjar\.com/i,
  /segment\.(io|com)/i,
  /mixpanel\.com/i,
  /amplitude\.com/i,
  /criteo\.com/i,
  /taboola\.com/i,
  /outbrain\.com/i,
  /adsystem\.amazon/i,
  /scorecardresearch\.com/i
];

const SUSPICIOUS_URL_PATTERNS = [
  { regex: /\d{1,3}(\.\d{1,3}){3}/, reason: "raw IP address in place of a domain name" },
  { regex: /-{2,}|\.{2,}/, reason: "unusual repeated punctuation in the domain" },
  { regex: /[a-z0-9]{20,}\./i, reason: "abnormally long random-looking subdomain" },
  { regex: /xn--/i, reason: "punycode/IDN domain (possible homograph attempt)" },
  { regex: /(login|verify|secure|account|update).{0,3}[-.](?!.*\.(google|microsoft|apple|amazon)\.)/i, reason: "credential-themed wording combined with a non-brand domain" }
];

/**
 * @param {{
 *   url: string,
 *   isHttps: boolean,
 *   scripts: {src: string, inline: boolean}[],
 *   resources: {url: string, type: string}[],
 *   forms: {action: string, hasPasswordField: boolean, isHttps: boolean}[],
 *   mixedContentCount: number,
 *   cookieCount: number,
 *   localStorageKeyCount: number,
 *   redirectCount: number
 * }} pageData
 * @returns {{findings: import('../types/types.js').Finding[], snapshot: Partial<import('../types/types.js').BehaviorSnapshot>}}
 */
export function analyzePageResources(pageData) {
  const findings = [];
  const pageDomain = safeHostname(pageData.url);

  // --- HTTPS usage ---
  if (!pageData.isHttps) {
    findings.push(mk("RES-HTTPS-001", "Transport Security", "HIGH",
      "Page is not served over HTTPS",
      `Page URL uses plain HTTP: ${pageData.url}`,
      "Migrate the site to HTTPS with a valid TLS certificate."));
  }

  // --- Mixed content ---
  if (pageData.mixedContentCount > 0) {
    findings.push(mk("RES-MIXED-001", "Transport Security", "MEDIUM",
      "Mixed content detected on an HTTPS page",
      `${pageData.mixedContentCount} resource(s) loaded over HTTP on an HTTPS page.`,
      "Serve all sub-resources (scripts, images, iframes) over HTTPS."));
  }

  // --- External domains & scripts ---
  const externalDomains = new Set();
  const externalScriptDomains = new Set();
  let thirdPartyScriptCount = 0;
  let trackerCount = 0;

  for (const script of pageData.scripts) {
    if (script.inline || !script.src) continue;
    const d = safeHostname(script.src);
    if (d && d !== pageDomain) {
      externalDomains.add(d);
      externalScriptDomains.add(d);
      thirdPartyScriptCount++;
      if (KNOWN_TRACKER_PATTERNS.some((re) => re.test(d))) trackerCount++;
    }
  }

  for (const resource of pageData.resources || []) {
    const d = safeHostname(resource.url);
    if (d && d !== pageDomain) {
      externalDomains.add(d);
      if (KNOWN_TRACKER_PATTERNS.some((re) => re.test(d))) trackerCount++;
    }
  }

  if (externalDomains.size >= 15) {
    findings.push(mk("RES-EXT-001", "Third-Party Exposure", "MEDIUM",
      "Large number of distinct external domains contacted",
      `${externalDomains.size} distinct external domains observed loading resources.`,
      "Audit third-party integrations and remove unnecessary vendors."));
  } else if (externalDomains.size >= 8) {
    findings.push(mk("RES-EXT-002", "Third-Party Exposure", "LOW",
      "Moderate number of external domains contacted",
      `${externalDomains.size} distinct external domains observed loading resources.`,
      "Review third-party script sources for necessity and trustworthiness."));
  }

  if (trackerCount >= 5) {
    findings.push(mk("RES-TRK-001", "Privacy", "LOW",
      "Multiple known tracking/analytics resources present",
      `${trackerCount} requests matched known tracker/analytics domain patterns.`,
      "Review privacy policy / consent management for tracking scripts."));
  }

  // --- Suspicious domain pattern on external script hosts ---
  for (const d of externalScriptDomains) {
    for (const pattern of SUSPICIOUS_URL_PATTERNS) {
      if (pattern.regex.test(d)) {
        findings.push(mk("RES-SUSP-001", "Suspicious Indicators", "MEDIUM",
          "Script loaded from a domain with a suspicious naming pattern",
          `Domain "${d}" matched pattern: ${pattern.reason}.`,
          "Manually verify the legitimacy of this third-party script source before trusting it."));
        break;
      }
    }
  }

  // --- Forms posting credentials over HTTP or to a different origin ---
  for (const form of pageData.forms || []) {
    if (form.hasPasswordField && !form.isHttps) {
      findings.push(mk("RES-FORM-001", "Data Exposure", "CRITICAL",
        "Password field submitted over an insecure connection",
        `Form action "${form.action}" is not HTTPS while containing a password field.`,
        "Never collect credentials over HTTP. Enforce HTTPS for all authentication forms."));
    } else if (form.hasPasswordField) {
      const formDomain = safeHostname(form.action);
      if (formDomain && formDomain !== pageDomain) {
        findings.push(mk("RES-FORM-002", "Data Exposure", "HIGH",
          "Login form submits to a different domain than the page",
          `Form action domain "${formDomain}" differs from page domain "${pageDomain}".`,
          "Confirm the destination domain is a legitimate, first-party-owned authentication endpoint."));
      }
    }
  }

  const snapshot = {
    requestCount: (pageData.resources || []).length,
    externalDomainCount: externalDomains.size,
    scriptCount: pageData.scripts.length,
    thirdPartyScriptCount,
    redirectCount: pageData.redirectCount || 0,
    trackerCount,
    uniqueResourceCount: new Set((pageData.resources || []).map((r) => r.url)).size,
    externalDomains: Array.from(externalDomains),
    scriptSrcs: pageData.scripts.filter((s) => s.src).map((s) => s.src)
  };

  return { findings, snapshot };
}

function mk(id, category, severity, description, evidence, recommendation) {
  const map = { CRITICAL: 35, HIGH: 25, MEDIUM: 15, LOW: 5, INFO: 0 };
  return { id, category, severity, description, evidence, scoreImpact: map[severity], recommendation };
}

function safeHostname(url) {
  try {
    return new URL(url).hostname;
  } catch {
    return null;
  }
}
