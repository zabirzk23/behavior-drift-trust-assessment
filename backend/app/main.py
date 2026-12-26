"""
TrustShield Backend — optional research-grade drift-scoring service.

The extension works fully standalone (local-statistical drift engine).
This backend is only needed if you switch the extension's config to
`driftEngine: "isolation-forest"`, to demonstrate a real scikit-learn
IsolationForest model for the B.Tech viva / academic evaluation.

Run:
    cd backend
    pip install -r requirements.txt
    uvicorn app.main:app --reload --port 8000
"""

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.drift import router as drift_router
from app.api.reports import router as reports_router
from app.database.db import init_db

app = FastAPI(
    title="TrustShield Backend",
    description="Behavior-drift scoring service (Isolation Forest) for the TrustShield browser extension.",
    version="1.0.0",
)

# The extension runs as an unpacked chrome-extension:// origin, so CORS is
# opened broadly for local development only. Restrict this in any real
# deployment.
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(drift_router, prefix="/api/v1/drift", tags=["drift"])
app.include_router(reports_router, prefix="/api/v1/reports", tags=["reports"])


@app.on_event("startup")
def on_startup():
    init_db()


@app.get("/")
def root():
    return {
        "service": "TrustShield Backend",
        "status": "ok",
        "docs": "/docs",
    }


@app.get("/health")
def health():
    return {"status": "healthy"}
