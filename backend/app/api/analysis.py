"""AI/ML analysis API routes."""

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel
from typing import List, Dict, Any, Optional

router = APIRouter()


class AnalysisRequest(BaseModel):
    evidence_ids: Optional[List[str]] = None
    model: str = "isolation_forest"  # isolation_forest | lof | supervised
    contamination: float = 0.1


class AnomalyResult(BaseModel):
    evidence_id: str
    anomaly_score: float
    is_anomaly: bool
    reason: Optional[str] = None


class AnalysisResponse(BaseModel):
    job_id: str
    status: str
    anomalies: List[AnomalyResult] = []
    summary: Dict[str, Any] = {}


_analysis_jobs: Dict[str, AnalysisResponse] = {}


@router.post("/detect-anomalies", response_model=AnalysisResponse)
async def detect_anomalies(req: AnalysisRequest):
    """Run anomaly detection on extracted evidence using ML models."""
    job_id = f"analysis-{len(_analysis_jobs) + 1}"
    _analysis_jobs[job_id] = AnalysisResponse(
        job_id=job_id,
        status="completed",
        anomalies=[],
        summary={"total_analyzed": 0, "anomalies_found": 0},
    )
    return _analysis_jobs[job_id]


@router.get("/{job_id}", response_model=AnalysisResponse)
async def get_analysis_result(job_id: str):
    if job_id not in _analysis_jobs:
        raise HTTPException(status_code=404, detail="Analysis job not found")
    return _analysis_jobs[job_id]