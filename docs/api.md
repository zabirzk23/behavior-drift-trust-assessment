# TrustShield Backend API (optional)

Base URL (local dev): `http://127.0.0.1:8000`

The extension works fully without this backend. Enable it only to
demonstrate the scikit-learn `IsolationForest` drift engine — set
`driftEngine: "isolation-forest"` in the extension config (Developer
Dashboard → Scoring Configuration is for weights only; drift engine is set
via `storageManager.setConfig({ driftEngine: "isolation-forest" })` from
the console, or edit `DEFAULT_CONFIG` directly for the demo).

## `GET /health`
Returns `{ "status": "healthy" }`. Use to confirm the server is up before a demo.

## `POST /api/v1/drift/score`
Computes an Isolation-Forest-based drift score for one domain.

**Request body**
```json
{
  "current": {
    "domain": "example.com",
    "requestCount": 75, "externalDomainCount": 13, "scriptCount": 27,
    "thirdPartyScriptCount": 12, "redirectCount": 4, "trackerCount": 5,
    "uniqueResourceCount": 66
  },
  "history": [
    { "requestCount": 40, "externalDomainCount": 6, "scriptCount": 15, "thirdPartyScriptCount": 5, "redirectCount": 1, "trackerCount": 2, "uniqueResourceCount": 36 },
    { "requestCount": 39, "externalDomainCount": 6, "scriptCount": 14, "thirdPartyScriptCount": 4, "redirectCount": 1, "trackerCount": 2, "uniqueResourceCount": 35 },
    { "requestCount": 41, "externalDomainCount": 5, "scriptCount": 15, "thirdPartyScriptCount": 5, "redirectCount": 1, "trackerCount": 2, "uniqueResourceCount": 37 }
  ]
}
```

**Response `200`**
```json
{
  "drift_score": 78,
  "feature_deltas": {
    "requestCount": { "baseline": 40.0, "current": 75.0, "delta": 35.0, "percentChange": 87.5, "zScore": 27.28 }
  },
  "n_estimators": 20,
  "training_samples": 3
}
```

**Response `422`** if `history` has fewer than 3 samples (mirrors the
extension's own "insufficient data" rule).

## `POST /api/v1/reports/save`
Persists a generated report to the local SQLite dev database.
```json
{ "domain": "example.com", "report": { "...": "full report object from reportGenerator.js" } }
```

## `GET /api/v1/reports/?domain=example.com`
Lists saved reports, optionally filtered by domain.
