# TrustShield
### Behavior Drift-Based Explainable Trust Assessment for Adaptive Cyber Threat Intelligence

A working Chrome/Chromium Manifest V3 extension that scores the
trustworthiness of any website you browse (0–100), explains every point of
that score, detects when a site's behavior drifts from its own history,
and generates a shareable security report — plus an optional Python +
scikit-learn backend for a research-grade Isolation Forest drift engine.

**This is a defensive tool.** It only reads information a page already
exposes about itself (scripts, headers, resource counts, cookie/storage
*counts*). It never touches passwords, form values, tokens, or performs
any exploitation, scanning, or authentication bypass.

---

## 1. Project structure

```
trustshield/
├── extension/                  ← the Chrome extension (load this unpacked)
│   ├── manifest.json
│   ├── background/background.js        (service worker — orchestrates everything)
│   ├── content/content-script.js        (passive DOM observation)
│   ├── popup/                           (User Mode + Developer Mode popup)
│   ├── dashboard/                       (full-page Developer Dashboard)
│   ├── src/
│   │   ├── analyzers/     securityHeadersAnalyzer.js, pageResourceAnalyzer.js, privacyAnalyzer.js
│   │   ├── behavior/      baseline.js, driftDetector.js
│   │   ├── scoring/       scoringEngine.js
│   │   ├── intelligence/  threatIntelligence.js
│   │   ├── reports/       reportGenerator.js
│   │   ├── storage/       storageManager.js
│   │   └── types/         types.js (JSDoc type definitions)
│   └── icons/
├── backend/                    ← OPTIONAL FastAPI + IsolationForest service
│   └── app/{main.py, api/, ml/, models/, database/, data/}
├── docs/                       architecture.md, scoring-model.md, api.md
├── tests/                      scoring.test.mjs (run with plain Node)
└── README.md                   ← you are here
```

> **Note on TypeScript:** the extension is written in modern JavaScript
> with full JSDoc type annotations (`src/types/types.js`) rather than
> compiled `.ts` files. This is functionally equivalent TypeScript-style
> typing, but loads directly in Chrome with **zero build step** — a
> deliberate simplification for a B.Tech mini-project (no bundler
> required, no `npm run build` that can fail on the demo day). If you'd
> like a `tsc`-compiled version instead, every file can be renamed `.ts`
> as-is; the JSDoc annotations already match TypeScript syntax closely.

---

## 2. Installing the extension (2 minutes)

1. Open Chrome (or any Chromium browser) and go to `chrome://extensions`.
2. Toggle **Developer mode** on (top-right).
3. Click **Load unpacked**.
4. Select the `extension/` folder.
5. Pin the TrustShield icon (puzzle-piece icon → pin).
6. Visit any website. The badge on the icon shows the live Trust Score.
   Click the icon to open the popup.

No backend, no `npm install`, no build step required for this default mode.

---

## 3. Using it

- **Popup (click the toolbar icon)** — toggle **User** / **Developer** at
  the top.
  - *User Mode*: circular Trust Score, risk badge, drift %, four sub-score
    bars, a concerns banner, and three buttons: **View Analysis**,
    **What Changed?**, **Generate Report**.
  - *Developer Mode*: full findings list (click to expand evidence +
    fix), the raw behavior snapshot table, and a link to the full
    Developer Dashboard.
- **"What Changed?"** — an overlay comparing every behavior-baseline
  feature (requests, external domains, scripts, redirects, trackers)
  baseline → current, with % change.
- **Developer Dashboard** (`Open Full Dashboard ↗` inside Developer Mode)
  — full-page view with a Trust Score / Drift history chart, filterable
  findings, the same "what changed" table, and an editable scoring-weights
  panel.
- **Generate Report** — opens a self-contained, printable HTML report in
  a new tab. Use the browser's **Print → Save as PDF** to export it as a
  PDF (deliberately avoids bundling a heavy PDF library inside a Manifest
  V3 service worker).

---

## 4. Building a demonstrable baseline

Trust Score and Behavior Drift both need at least **3 visits** to a
domain before the baseline is considered established (fewer than that,
the UI clearly shows *"Insufficient historical data — baseline is still
being established"* rather than guessing).

**Fastest way to demo drift live:** open the popup's Developer Mode,
note the current behavior snapshot, then reload the page a few times —
each reload feeds a new snapshot into the rolling baseline
(`chrome.storage.local`, max 30 samples per domain). To *simulate* a
drift event for the presentation, browse a page that legitimately loads
more third-party scripts (e.g. a news site with an ad-heavy version vs. a
reader-mode version), or use the offline demo dataset below.

---

## 5. Offline demo dataset (no live browsing needed)

`backend/app/data/demo_profiles.json` contains four ready-made behavior
profiles — **Normal**, **Low Drift**, **Moderate Drift**, **Severe
Drift** — each with a rolling baseline history and a "current" snapshot
engineered to land in that exact band. These map 1:1 onto the drift bands
described in `docs/scoring-model.md`, and are also used directly by the
Node unit tests (`tests/scoring.test.mjs`) so the scoring math for each
band is verified automatically.

To see them in the extension console without deploying anything: open the
popup's dev tools (`right-click → Inspect`), and run:
```js
import("./src/behavior/driftDetector.js").then(({ detectDriftLocal }) => {
  const profile = /* paste one profile object from demo_profiles.json */;
  console.log(detectDriftLocal(profile.current, profile.history));
});
```

---

## 6. Running the optional backend (Isolation Forest)

```bash
cd backend
python3 -m venv venv && source venv/bin/activate   # optional but recommended
pip install -r requirements.txt
uvicorn app.main:app --reload --port 8000
```

Visit `http://127.0.0.1:8000/docs` for interactive Swagger docs.
Then, to have the extension actually use it, open the extension's
background console (`chrome://extensions` → TrustShield → "service
worker" link) and run:
```js
import("./src/storage/storageManager.js").then(({ setConfig }) =>
  setConfig({ driftEngine: "isolation-forest", backendUrl: "http://127.0.0.1:8000" })
);
```
The extension automatically falls back to the local statistical engine if
the backend is ever unreachable — safe to leave running or not.

---

## 7. Running the tests

```bash
node tests/scoring.test.mjs
```
Covers all 10 required scenarios: normal site, missing headers, large
third-party resource count, new external domain, increased network
activity, increased redirects, behavior drift, multiple vulnerabilities
(normalized aggregation), a critical vulnerability, and insufficient
historical data. All pure-function tests — no Chrome runtime needed.

---

## 8. How scoring works (summary — full detail in `docs/scoring-model.md`)

```
Trust Score = Security×0.35 + Behavior×0.30 + Privacy×0.20 + Intelligence×0.15
```
- Findings combine via a **saturating risk model**
  (`risk = 100 × (1 − Π(1 − impact_i/100))`), not blind subtraction — so
  findings never drive the score negative or let ten LOWs outweigh one
  CRITICAL.
- Weights are configurable from the Developer Dashboard and re-normalize
  to sum to 1.0 automatically.

## 9. How behavior drift works (summary)

Per domain, up to 30 recent visits are summarized into per-feature
mean/std. A new visit's z-scores across 7 features are averaged and
squashed into a 0–100 drift score via `tanh`. **Drift is explicitly never
treated as proof of malicious behavior** — it lowers the Behavior
sub-score (floor of 10, never 0) and surfaces as an explainable "reason,"
always paired with the specific metrics that moved.

---

## 10. B.Tech viva — likely questions & answers

**Q: Why Isolation Forest for drift detection?**
A: It's unsupervised — we never have labeled "malicious session" data,
only "what this domain normally does." Isolation Forest isolates
anomalies via random partitioning; anomalous points need fewer splits to
isolate and get a shorter average path length, hence a higher anomaly
score. It also naturally captures multivariate interactions (many
features shifting slightly at once) that independent per-feature
thresholds would miss.

**Q: Why not just subtract vulnerability weights from 100?**
A: Naive subtraction lets minor findings dogpile past what's realistic
and can drive scores negative or meaningless. We use a saturating
"survival" combination (`docs/scoring-model.md §2`) so risk is bounded
and dominated by the most severe finding while still accounting for
volume.

**Q: How do you avoid false "this site is malicious" claims?**
A: Three structural guards: (1) the mock threat-intelligence provider
defaults to a neutral ~70/100 for any unrecognized domain rather than
guessing, (2) `computeBehaviorScore()` has a hard floor of 10 so drift
alone can never zero out a score, and (3) every "Behavior drift detected"
explanation is worded as a signal for review, not a verdict.

**Q: What data does the extension collect, and where does it go?**
A: Only structural metadata (script/resource counts, header presence,
cookie/localStorage *counts*, form structure minus values) — never
credentials or message content — stored locally in `chrome.storage.local`
on the user's own machine. Nothing leaves the browser unless the optional
backend is explicitly enabled.

**Q: Why is behavior drift 30% of the Trust Score and not more, given it's the core contribution?**
A: It's weighted almost as heavily as Security (35%) deliberately, but
kept slightly below it because drift is an anomaly signal requiring
interpretation, while Security findings (missing HSTS, insecure forms)
are directly verifiable facts. See `docs/scoring-model.md §3`.

**Q: How would you extend this to a real honeypot deployment?**
A: The `ThreatIntelligenceProvider` interface and the drift detector's
feature-vector contract are both engine/source-agnostic by design — a
honeypot's connection logs would simply feed the same
`BehaviorSnapshot`-shaped feature vectors into `baseline.js` /
`driftDetector.js` instead of a browsing session, with zero changes
needed to the scoring or explainability layers.

---

## 11. Future improvements

- Real threat-intelligence integration (Google Safe Browsing / PhishTank
  API) behind the existing `ThreatIntelligenceProvider` interface.
- SHAP/LIME-based feature-attribution for the Isolation Forest engine
  (currently uses z-score deltas as a transparent, lightweight
  explainability proxy — a natural next step toward the original
  "Explainable Trust Assessment" framing).
- Cross-device baseline sync via an authenticated backend.
- Packaging as a signed, Chrome-Web-Store-ready `.crx`.
- A native PDF export (e.g. via a headless-browser print step in the
  optional backend) instead of "Print → Save as PDF."

---

## 12. Suggested screenshots for your presentation

1. Popup — User Mode, a real low-risk site (e.g. a static docs page).
2. Popup — User Mode, a site with several concerns (ad-heavy news site).
3. "What Changed?" overlay with visible % deltas.
4. Popup — Developer Mode, findings list with one expanded.
5. Full Developer Dashboard — score history chart with a visible dip.
6. Generated HTML report opened in a new tab.
7. `chrome://extensions` showing the loaded unpacked extension + permissions.
8. (Optional) FastAPI `/docs` Swagger page hitting `/api/v1/drift/score`.
# Behavior Drift-Based Explainable Trust Assessment for Adaptive Cyber Threat Intelligence

## Small Description

A browser-based security extension that monitors webpage behaviour, identifies potentially suspicious activities, and provides explainable trust assessments to help users understand possible cyber threats while browsing.

## About

**Behavior Drift-Based Explainable Trust Assessment for Adaptive Cyber Threat Intelligence** is a project designed to improve browser security through webpage behaviour monitoring and explainable trust assessment.

Traditional security approaches may not always provide users with clear explanations about suspicious webpage activities. This project addresses this challenge by monitoring selected webpage behaviours, such as hidden iframe creation, suspicious overlays, unexpected pop-ups, clipboard access attempts, and DOM modifications.

The collected behavioural evidence is analysed using predefined rules to assess webpage trust. The extension provides human-readable explanations through its dashboard, helping users understand the reasons behind the assessment.

## Features

- Monitors selected webpage activities.
- Identifies potentially suspicious behavioural indicators.
- Uses rule-based behavioural analysis.
- Updates trust assessment based on accumulated evidence.
- Provides human-readable explanations.
- Supports browser-level security awareness.
- Designed to support adaptive cyber threat intelligence.

## Requirements

- **Operating System:** Windows 10/11 or Linux.
- **Browser:** Google Chrome or a compatible Chromium-based browser.
- **Programming Language:** JavaScript.
- **Frontend Technologies:** HTML and CSS.
- **Browser Integration:** Browser Extension APIs.
- **Development Environment:** Visual Studio Code.
- **Version Control:** Git and GitHub.
- **Additional Requirements:** A compatible browser for loading and testing the extension.

*Note: Update this list according to the technologies and dependencies actually used in your implementation.*

## System Architecture

The system follows a behaviour-monitoring and trust-assessment workflow:

1. User visits a webpage.
2. Browser extension monitors selected webpage activities.
3. Behavioural events are collected.
4. Predefined rules analyse the detected events.
5. Trust assessment is updated based on accumulated evidence.
6. Explainable results are displayed through the extension dashboard.

**Architecture Diagram:** Add your actual project architecture diagram here.

## Output

### Output 1 – Browser Extension Interface

The user accesses the browser extension to view its monitoring and trust-assessment features.

<img width="680" height="666" alt="image" src="https://github.com/user-attachments/assets/fe93d1b0-b95a-4263-8c96-aeed253d611f" />


### Output 2 – Webpage Behaviour Monitoring

The extension monitors selected webpage activities and records detected behavioural indicators.
<img width="1208" height="579" alt="image" src="https://github.com/user-attachments/assets/660dcf30-a254-403d-b35b-f9894f895f3b" />


### Output 3 – Trust Assessment

The system evaluates collected behavioural evidence and updates the webpage trust assessment according to its implemented rules.

<img width="1170" height="507" alt="image" src="https://github.com/user-attachments/assets/2e3a98db-e9a1-4240-9083-e7746fec10a7" />

### Output 4 – Explainable Results
<img width="942" height="617" alt="image" src="https://github.com/user-attachments/assets/1bebee58-4677-4b97-999b-f131e4dcccc2" />


The dashboard displays detected activities and human-readable explanations to help users understand the assessment.

**Screenshots:** Add actual screenshots of your working browser extension and dashboard here.

## Results and Impact

The project demonstrates a behaviour-based approach to identifying potentially suspicious webpage activities. By combining behavioural monitoring, rule-based analysis, and explainable trust assessment, it helps users understand possible webpage security risks.

The project aims to improve browser security awareness and provide transparent information about suspicious webpage behaviour.

## Future Enhancements

- Improve behavioural analysis techniques.
- Explore machine learning methods for identifying changing webpage behaviour.
- Enhance real-time monitoring and threat detection.
- Improve the accuracy and explainability of trust assessments.

## Articles Published / References

1. A. L. Buczak and E. Guven, “A survey of data mining and machine learning methods for cyber security intrusion detection,” *IEEE Communications Surveys & Tutorials*, vol. 18, no. 2, pp. 1153–1176, 2016. DOI: [10.1109/COMST.2015.2494502](https://doi.org/10.1109/COMST.2015.2494502).

2. G. Rjoub et al., “A survey on explainable artificial intelligence for cybersecurity,” *IEEE Transactions on Network and Service Management*, vol. 20, no. 4, pp. 5115–5140, 2023. DOI: [10.1109/TNSM.2023.3282740](https://doi.org/10.1109/TNSM.2023.3282740).

3. M. A. Shyaa et al., “Evolving cybersecurity frontiers: A comprehensive survey on concept drift and feature dynamics aware machine and deep learning in intrusion detection systems,” *Engineering Applications of Artificial Intelligence*, vol. 137, Art. no. 109143, 2024. DOI: [10.1016/j.engappai.2024.109143](https://doi.org/10.1016/j.engappai.2024.109143).
