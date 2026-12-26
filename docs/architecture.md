# TrustShield — Architecture

## 1. One-line summary
A Manifest V3 Chrome extension that passively analyzes the website a user is
browsing, builds a per-domain behavior baseline, detects drift from that
baseline, and combines it with security/privacy/reputation checks into a
single, fully-explainable 0–100 **Trust Score** — shown in a simple **User
Mode** and a technical **Developer Mode**.

## 2. Why "Option A": honeypot-inspired but browser-native
The original mini-project framing considered a network honeypot as the
primary data source. For a browser-extension deliverable that a user can
actually demo on real, live websites, TrustShield instead uses the
**browser itself as the sensor**: every page visited is passively observed
(never attacked, never probed) the same way a honeypot passively observes
inbound traffic. The behavior-drift / trust-scoring / explainability
pipeline is the same research contribution described in the honeypot
version of the project — only the sensor changed, from a decoy network
service to a browsing session. See `docs/scoring-model.md` for how each
signal maps onto the same theoretical model.

## 3. High-level data flow

```
┌─────────────────┐     TS_PAGE_DATA      ┌───────────────────────┐
│ content-script.js│ ─────────────────────▶│  background.js        │
│ (DOM observation) │                       │  (service worker)     │
└─────────────────┘                       │                        │
                                           │ 1. securityHeaders     │
┌─────────────────┐  onHeadersReceived    │    Analyzer            │
│ webRequest API    │ ─────────────────────▶│ 2. pageResource        │
│ (passive)          │                       │    Analyzer            │
└─────────────────┘                       │ 3. privacyAnalyzer     │
                                           │ 4. threatIntelligence  │
                                           │ 5. baseline + drift    │
                                           │    Detector             │
                                           │ 6. scoringEngine        │
                                           │ 7. storageManager       │
                                           └───────────┬────────────┘
                                                        │ TS_GET_ANALYSIS
                                     ┌──────────────────┴───────────────┐
                                     ▼                                   ▼
                              popup.html/js                      dashboard.html/js
                              (User + Dev mode)                 (full Developer Mode
                                                                  + score history chart
                                                                  + config editor)
```

## 4. Module responsibilities

| Module | Responsibility |
|---|---|
| `content/content-script.js` | Reads only structural/meta page info (scripts, resource timing, form structure, cookie/localStorage *counts*). Never reads field values, passwords, or tokens. |
| `background/background.js` | Orchestrates the whole pipeline; the only place with `webRequest`/`storage` access. |
| `src/analyzers/securityHeadersAnalyzer.js` | Checks presence/quality of CSP, HSTS, X-Content-Type-Options, X-Frame-Options, Referrer-Policy, Permissions-Policy. |
| `src/analyzers/pageResourceAnalyzer.js` | HTTPS usage, mixed content, external domain/script counts, suspicious domain patterns, insecure login forms. Produces the raw `BehaviorSnapshot`. |
| `src/analyzers/privacyAnalyzer.js` | Cookie/localStorage volume, tracker exposure → Privacy sub-score. |
| `src/intelligence/threatIntelligence.js` | `ThreatIntelligenceProvider` interface + `MockThreatIntelligenceProvider`, swappable for a real feed later. |
| `src/behavior/baseline.js` | Rolling per-domain feature statistics (mean/std) from stored `BehaviorSnapshot`s. |
| `src/behavior/driftDetector.js` | Local statistical drift engine (default) + optional call-out to the backend's Isolation Forest engine. |
| `src/scoring/scoringEngine.js` | Normalized risk aggregation, the four sub-scores, the weighted Trust Score, and the ranked "Reasons" explanation list. |
| `src/reports/reportGenerator.js` | Builds the structured report + renders a printable/exportable HTML report. |
| `src/storage/storageManager.js` | `chrome.storage.local` wrapper; all data stays on-device by default. |
| `backend/app/ml/drift_model.py` | Optional scikit-learn `IsolationForest` drift engine for the academic demo. |

## 5. Why no backend is required by default
Per the project brief ("prefer entirely-in-extension where possible"),
TrustShield's default configuration (`driftEngine: "local-statistical"`)
needs **zero network calls** beyond the pages the user already visits — all
storage, scoring, and drift detection run inside the extension. The FastAPI
+ IsolationForest backend is an **opt-in** research add-on used to
demonstrate a genuine unsupervised ML model for the viva; the extension
auto-falls-back to the local engine if the backend isn't running.

## 6. Extensibility points
- **New analyzer**: drop a new file in `src/analyzers/`, export a function
  returning `Finding[]`, wire it into `background.js`'s pipeline.
- **New threat-intel source**: implement `getDomainReputation(domain)` and
  swap `MockThreatIntelligenceProvider` for your class in `background.js`.
- **New drift engine**: implement the same `{driftScore, band,
  featureDeltas, insufficientData}` contract and select it via
  `config.driftEngine`.
