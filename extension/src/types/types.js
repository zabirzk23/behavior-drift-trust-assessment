/**
 * TrustShield — Shared Type Definitions
 * Written as JSDoc typedefs so the extension runs directly in Chrome with
 * zero build step, while still giving editors/TS-aware tooling full
 * IntelliSense (this is functionally equivalent to hand-written .ts
 * interfaces compiled to .js — see docs/architecture.md for the rationale).
 */

/**
 * @typedef {"CRITICAL"|"HIGH"|"MEDIUM"|"LOW"|"INFO"} Severity
 */

/**
 * @typedef {Object} Finding
 * @property {string} id
 * @property {string} category
 * @property {Severity} severity
 * @property {string} description
 * @property {string} evidence
 * @property {number} scoreImpact       // 0-100 raw severity weight before normalization
 * @property {string} recommendation
 */

/**
 * @typedef {Object} BehaviorSnapshot
 * @property {number} timestamp
 * @property {string} domain
 * @property {number} requestCount
 * @property {number} externalDomainCount
 * @property {number} scriptCount
 * @property {number} thirdPartyScriptCount
 * @property {number} redirectCount
 * @property {number} trackerCount
 * @property {number} uniqueResourceCount
 * @property {string[]} externalDomains
 * @property {string[]} scriptSrcs
 */

/**
 * @typedef {Object} DriftResult
 * @property {number} driftScore        // 0-100
 * @property {"Normal"|"Low Drift"|"Moderate Drift"|"High Drift"|"Severe Drift"|"Insufficient Data"} band
 * @property {Object.<string, number>} featureDeltas
 * @property {boolean} insufficientData
 */

/**
 * @typedef {Object} ScoreBreakdown
 * @property {number} securityScore     // 0-100, higher = safer
 * @property {number} behaviorScore     // 0-100
 * @property {number} privacyScore      // 0-100
 * @property {number} intelligenceScore // 0-100
 * @property {number} trustScore        // 0-100 weighted composite
 * @property {string} riskLevel
 */

/**
 * @typedef {Object} ExplanationEntry
 * @property {string} label
 * @property {number} impact   // signed, negative = score decrease
 * @property {string} reason
 */

export {};
