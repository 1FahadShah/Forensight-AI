"""Forensic report generation API routes."""

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel
from typing import List, Optional, Dict, Any

router = APIRouter()


class ReportRequest(BaseModel):
    title: str
    case_id: str
    investigator: str
    evidence_ids: List[str]
    analysis_ids: Optional[List[str]] = None
    format: str = "pdf"  # pdf | html


class ReportResponse(BaseModel):
    report_id: str
    status: str
    download_url: Optional[str] = None


_reports: Dict[str, ReportResponse] = {}


@router.post("/generate", response_model=ReportResponse)
async def generate_report(req: ReportRequest):
    """Generate a forensic report from evidence and analysis results."""
    report_id = f"report-{len(_reports) + 1}"
    _reports[report_id] = ReportResponse(
        report_id=report_id,
        status="generated",
        download_url=f"/api/v1/reports/{report_id}/download",
    )
    return _reports[report_id]


@router.get("/{report_id}", response_model=ReportResponse)
async def get_report(report_id: str):
    if report_id not in _reports:
        raise HTTPException(status_code=404, detail="Report not found")
    return _reports[report_id]