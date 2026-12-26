from fastapi import APIRouter

from app.database.db import list_reports, save_report
from app.models.schemas import ReportSaveRequest

router = APIRouter()


@router.post("/save")
def create_report(payload: ReportSaveRequest):
    report_id = save_report(payload.domain, payload.report)
    return {"id": report_id, "status": "saved"}


@router.get("/")
def get_reports(domain: str | None = None):
    return list_reports(domain)
