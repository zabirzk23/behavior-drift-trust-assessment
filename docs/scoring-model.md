# TrustShield — Scoring Model

## 1. Severity → raw impact weights

| Severity | Raw weight |
|---|---|
| CRITICAL | 35 |
| HIGH | 25 |
| MEDIUM | 15 |
| LOW | 5 |
| INFO | 0 |

## 2. Why findings are NOT simply summed

Naively subtracting every finding's weight from 100 breaks down fast: ten
LOW findings (10 × 5 = 50) would look worse than two HIGH findings
(2 × 25 = 50) even though two active HIGH-severity issues are clearly the
bigger real-world problem, and any site with enough minor findings could be
driven to a negative or meaningless score.

Instead, findings are combined with a **saturating "survival" model**,
the same style of formula used for combining independent probabilities:

```
risk = 100 × (1 − Π(1 − impact_i / 100))
```

Each finding is treated as an independent chance of contributing to
overall risk. Combining them this way means:

- Risk **saturates** and can never exceed 100, no matter how many findings pile up.
- A single CRITICAL (35) still dominates the score.
- Multiple LOW findings compound, but with diminishing marginal effect —
  the 10th LOW finding barely moves the needle, unlike the 1st.

`Security Score = 100 − risk(security + resource findings)`

## 3. Trust Score composite

```
Trust Score = Security Score  × 0.35
            + Behavior Score  × 0.30
            + Privacy Score   × 0.20
            + Intelligence Score × 0.15
```

### Why these weights
- **Security — 0.35 (largest):** Directly observable, verifiable technical
  facts (missing HSTS, insecure login form, mixed content). The most
  objective, actionable signal — highest confidence, highest weight.
- **Behavior — 0.30:** This is the project's core research contribution
  (behavior-drift detection). Weighted almost as heavily as Security, but
  slightly lower because drift is an *anomaly* signal that needs
  interpretation, not a confirmed vulnerability on its own.
- **Privacy — 0.20:** Real but generally lower-severity than active
  security flaws — excessive tracking is a privacy concern, rarely an
  active compromise.
- **Intelligence — 0.15 (smallest):** The mock threat-intelligence
  provider is intentionally conservative (near-neutral ~70/100 for any
  unknown domain) specifically so the system never falsely brands a real
  website malicious. A live, high-confidence feed would justify raising
  this weight in a production deployment.

Weights are stored in `chrome.storage.local` via `storageManager.js`
(`DEFAULT_CONFIG.weights`) and are editable from the Developer Dashboard's
"Scoring Configuration" panel — they auto-normalize to sum to 1.0 on save.

## 4. Risk-level bands

| Trust Score | Level |
|---|---|
| 90–100 | VERY LOW RISK |
| 75–89 | LOW RISK |
| 50–74 | MODERATE RISK |
| 25–49 | HIGH RISK |
| 0–24 | CRITICAL RISK |

## 5. Behavior Drift Score

Two interchangeable engines (see `src/behavior/driftDetector.js`):

**a) Local statistical engine (default)** — for each of 7 behavior
features (request count, external domains, scripts, third-party scripts,
redirects, trackers, unique resources), computes a z-score against the
domain's rolling baseline (mean/std of up to 30 prior visits), averages
the |z| across features, then squashes it into 0–100 with a `tanh` curve
so a handful of extreme features can't blow the score past 100:

```
driftScore = round(100 × tanh(avg(|z|) / 2.2))
```

**b) Isolation Forest engine (optional, `backend/`)** — fits a
scikit-learn `IsolationForest` on the same rolling feature history and
scores the current snapshot's anomaly via `decision_function`, remapped to
0–100. See `backend/app/ml/drift_model.py` for the full rationale.

| Drift Score | Band |
|---|---|
| 0–20 | Normal |
| 21–40 | Low Drift |
| 41–60 | Moderate Drift |
| 61–80 | High Drift |
| 81–100 | Severe Drift |

With fewer than 3 historical samples for a domain, both engines report
`insufficientData: true` and the UI shows: *"Insufficient historical data —
baseline is still being established."*

## 6. Behavior Score (drift → sub-score)

```
behaviorScore = clamp(round(100 − driftScore × 0.9), 10, 100)
```

The floor of 10 is deliberate: even at maximal drift, the Behavior Score
never reaches 0. **Drift is a signal for review, never a standalone
verdict of malicious intent** — this is enforced structurally in the
scoring engine, not just in the UI copy.

## 7. Explainability

Every score change is traceable to specific `Finding`s and/or the drift
delta. `scoringEngine.buildExplanation()` ranks findings by impact,
attaches evidence + recommendation to each, and (when relevant) adds a
synthesized "Behavior drift detected" reason. No score is ever presented
without an accompanying reason list — this is treated as a hard
requirement, not a nice-to-have.
