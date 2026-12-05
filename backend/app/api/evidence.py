"""Evidence acquisition and management API routes.

Endpoints for uploading forensic evidence files, computing SHA-256
integrity hashes, verifying integrity, and managing chain-of-custody
records. Replaces the previous in-memory placeholder with persistent
SQLAlchemy storage.
"""

from fastapi import APIRouter, HTTPException, Depends, UploadFile, File, Form
from fastapi.responses import FileResponse
from sqlalchemy.orm import Session
from typing import List, Optional
import os
import shutil
import tempfile
from pathlib import Path
from app.db.session import get_db
from app.db.models import Evidence
from app.models.evidence import (
    EvidenceItemCreate,
    EvidenceItemResponse,
    IntegrityRecordResponse,
    CustodyEventCreate,
    CustodyEventResponse,
)
from app.services.evidence_service import (
    acquire_evidence,
    verify_integrity,
    add_custody_event,
    list_evidence_for_case,
    get_evidence,
    list_integrity_records,
    list_custody_events,
)

router = APIRouter()


@router.post("/upload", response_model=EvidenceItemResponse, status_code=201)
async def upload_evidence(
    case_id: str = Form(..., description="ID of the case this evidence belongs to"),
    original_filename: str = Form(..., description="Original filename"),
    evidence_type: str = Form(
        ...,
        description="sqlite_db | wal | rollback_journal | audit_log | sql_log | app_log | auth_log | csv | json | system_log | other",
    ),
    source: Optional[str] = Form(None, description="Where the evidence originated"),
    acquisition_method: str = Form("upload", description="upload | import | copy | other"),
    performed_by: Optional[str] = Form(None, description="Investigator performing acquisition"),
    file: UploadFile = File(..., description="Evidence file to upload"),
    db: Session = Depends(get_db),
):
    """Upload a forensic evidence file. The original is preserved on disk,
    its SHA-256 hash is computed, and an acquisition custody event is recorded."""
    # Validate case exists
    from app.db.models import Case
    case = db.query(Case).filter(Case.id == case_id).first()
    if not case:
        raise HTTPException(status_code=404, detail=f"Case {case_id} not found")

    # Save uploaded file to a temporary location
    suffix = Path(file.filename or original_filename).suffix
    with tempfile.NamedTemporaryFile(delete=False, suffix=suffix) as tmp:
        shutil.copyfileobj(file.file, tmp)
        tmp_path = tmp.name

    try:
        evidence_in = EvidenceItemCreate(
            case_id=case_id,
            original_filename=original_filename,
            evidence_type=evidence_type,
            source=source,
            acquisition_method=acquisition_method,
        )
        db_evidence = acquire_evidence(
            db=db,
            case_id=case_id,
            uploaded_file_path=tmp_path,
            original_filename=original_filename,
            evidence_type=evidence_type,
            source=source,
            acquisition_method=acquisition_method,
            performed_by=performed_by,
        )
        return EvidenceItemResponse.model_validate(db_evidence)
    finally:
        os.unlink(tmp_path)


@router.get("/case/{case_id}", response_model=List[EvidenceItemResponse])
def list_case_evidence(case_id: str, db: Session = Depends(get_db)):
    """List all evidence acquired for a case."""
    return list_evidence_for_case(db, case_id)


@router.get("/{evidence_id}", response_model=EvidenceItemResponse)
def get_evidence_item(evidence_id: str, db: Session = Depends(get_db)):
    """Get evidence metadata by ID."""
    evidence = get_evidence(db, evidence_id)
    if not evidence:
        raise HTTPException(status_code=404, detail="Evidence not found")
    return evidence


@router.get("/{evidence_id}/download")
def download_evidence(evidence_id: str, db: Session = Depends(get_db)):
    """Download the original stored evidence file (read-only)."""
    evidence = get_evidence(db, evidence_id)
    if not evidence:
        raise HTTPException(status_code=404, detail="Evidence not found")
    path = Path(evidence.storage_path)
    if not path.exists():
        raise HTTPException(status_code=404, detail="Evidence file not found on disk")
    return FileResponse(path, filename=evidence.original_filename)


@router.post("/{evidence_id}/verify", response_model=IntegrityRecordResponse)
def verify_evidence_integrity(evidence_id: str, performed_by: Optional[str] = None, db: Session = Depends(get_db)):
    """Re-compute SHA-256 and compare against the acquisition hash. Records
    the result as an integrity record and a custody event."""
    try:
        record = verify_integrity(db, evidence_id, performed_by=performed_by)
        return record
    except ValueError as e:
        raise HTTPException(status_code=404, detail=str(e))


@router.get("/{evidence_id}/integrity", response_model=List[IntegrityRecordResponse])
def get_integrity_history(evidence_id: str, db: Session = Depends(get_db)):
    """List all integrity verification records for an evidence object."""
    return list_integrity_records(db, evidence_id)


@router.post("/{evidence_id}/custody", response_model=CustodyEventResponse, status_code=201)
def record_custody_event(evidence_id: str, event: CustodyEventCreate, db: Session = Depends(get_db)):
    """Append a chain-of-custody event (accessed, analyzed, transferred, etc.)."""
    try:
        return add_custody_event(db, evidence_id, event)
    except ValueError as e:
        raise HTTPException(status_code=404, detail=str(e))


@router.get("/{evidence_id}/custody", response_model=List[CustodyEventResponse])
def get_custody_history(evidence_id: str, db: Session = Depends(get_db)):
    """List all chain-of-custody events for an evidence object."""
    return list_custody_events(db, evidence_id)