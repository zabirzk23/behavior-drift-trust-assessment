"""
Isolation Forest based behavior-drift scorer.

Rationale (for the viva):
  Isolation Forest is an unsupervised anomaly-detection algorithm that
  isolates observations by randomly partitioning the feature space.
  Anomalies (here: sessions whose behavior differs sharply from a
  domain's established baseline) require fewer partitions to isolate,
  so they get a shorter average path length across the forest's trees
  and therefore a higher anomaly score.

  This fits the "behavior drift" problem well because:
    - It needs no labeled "malicious" examples — we only ever have
      "what this domain normally does", which matches the project's
      explicit requirement to never assert malice from drift alone.
    - It naturally handles multivariate feature interactions (a small
      change in every feature at once vs. one huge outlier feature)
      better than independent per-feature thresholds.

  Trained fresh, per domain, per request, on that domain's rolling
  BehaviorSnapshot history (typically 3-30 samples) — deliberately
  small and local rather than a single global model, since "normal"
  behavior is domain-specific.
"""

from typing import Any

import numpy as np
from sklearn.ensemble import IsolationForest

FEATURES = [
    "requestCount",
    "externalDomainCount",
    "scriptCount",
    "thirdPartyScriptCount",
    "redirectCount",
    "trackerCount",
    "uniqueResourceCount",
]


def _vectorize(snapshot: dict) -> list[float]:
    return [float(snapshot.get(f, 0)) for f in FEATURES]


def score_drift(current: dict, history: list[dict]) -> dict[str, Any]:
    """
    Fits a small IsolationForest on `history` and scores `current` against
    it, returning a 0-100 drift score plus per-feature deltas (kept in the
    same shape the extension's local engine produces, so the UI is
    engine-agnostic).
    """
    X_history = np.array([_vectorize(s) for s in history])
    x_current = np.array(_vectorize(current)).reshape(1, -1)

    n_estimators = min(100, max(20, len(history) * 4))
    model = IsolationForest(
        n_estimators=n_estimators,
        contamination="auto",
        random_state=42,
    )
    model.fit(X_history)

    # decision_function: higher = more normal, lower/negative = more anomalous
    raw_score = model.decision_function(x_current)[0]

    # Normalize decision_function (~[-0.5, 0.5] typical range) into 0-100
    # drift score where 0 = perfectly normal, 100 = maximally anomalous.
    drift_score = int(round(_clamp(50 - raw_score * 100, 0, 100)))

    means = X_history.mean(axis=0)
    stds = X_history.std(axis=0)
    stds[stds == 0] = 1.0

    feature_deltas = {}
    for i, feature in enumerate(FEATURES):
        mean = float(means[i])
        value = float(x_current[0, i])
        delta = value - mean
        pct = 0.0 if mean == 0 else round((delta / mean) * 100, 1)
        feature_deltas[feature] = {
            "baseline": round(mean, 1),
            "current": value,
            "delta": round(delta, 1),
            "percentChange": pct,
            "zScore": round(float((value - mean) / stds[i]), 2),
        }

    return {
        "drift_score": drift_score,
        "feature_deltas": feature_deltas,
        "n_estimators": n_estimators,
        "training_samples": len(history),
    }


def _clamp(value: float, lo: float, hi: float) -> float:
    return max(lo, min(hi, value))
