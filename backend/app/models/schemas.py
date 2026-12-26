from typing import Optional

from pydantic import BaseModel


class BehaviorSnapshot(BaseModel):
    timestamp: Optional[int] = None
    domain: Optional[str] = None
    requestCount: int = 0
    externalDomainCount: int = 0
    scriptCount: int = 0
    thirdPartyScriptCount: int = 0
    redirectCount: int = 0
    trackerCount: int = 0
    uniqueResourceCount: int = 0
    externalDomains: Optional[list[str]] = None
    scriptSrcs: Optional[list[str]] = None


class DriftRequest(BaseModel):
    current: BehaviorSnapshot
    history: list[BehaviorSnapshot]


class FeatureDelta(BaseModel):
    baseline: float
    current: float
    delta: float
    percentChange: float
    zScore: float


class DriftResponse(BaseModel):
    drift_score: int
    feature_deltas: dict[str, FeatureDelta]
    n_estimators: int
    training_samples: int


class ReportSaveRequest(BaseModel):
    domain: str
    report: dict
