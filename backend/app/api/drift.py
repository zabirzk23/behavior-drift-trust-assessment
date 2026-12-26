from fastapi import APIRouter, HTTPException

from app.database.db import log_drift_request
from app.ml.drift_model import score_drift
from app.models.schemas import DriftRequest, DriftResponse

router = APIRouter()


@router.post("/score", response_model=DriftResponse)
def compute_drift(payload: DriftRequest):
    if len(payload.history) < 3:
        raise HTTPException(
            status_code=422,
            detail="Insufficient historical data — baseline is still being established (need >= 3 samples).",
        )

    current = payload.current.model_dump()
    history = [h.model_dump() for h in payload.history]

    result = score_drift(current, history)
    log_drift_request(
        domain=current.get("domain") or "unknown",
        drift_score=result["drift_score"],
        training_samples=result["training_samples"],
    )
    return result
