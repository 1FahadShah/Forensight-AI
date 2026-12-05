"""SQLite forensic analysis API routes.

Endpoints for analyzing acquired SQLite evidence files:
- Schema extraction (tables, columns, indexes)
- Record extraction
- WAL file parsing
- Integrity verification
- Deleted record candidate recovery

All analysis operates on read-only copies of evidence files to preserve
the original forensic artifact.
"""

from fastapi import APIRouter, HTTPException, Depends
from sqlalchemy.orm import Session
from typing import Optional
from app.db.session import get_db
from app.db.models import Evidence, Artifact, WALRecord
from app.services.sqlite_analyzer import SQLiteAnalyzer
from app.models.sqlite import SQLiteAnalysisResponse

router = APIRouter()


@router.post("/evidence/{evidence_id}/analyze", response_model=SQLiteAnalysisResponse)
def analyze_sqlite_evidence(
    evidence_id: str,
    performed_by: Optional[str] = None,
    db: Session = Depends(get_db),
):
    """Perform complete forensic analysis of a SQLite database evidence file.

    Extracts schema, records, WAL entries, runs integrity check, and
    attempts deleted record recovery. All results are persisted to the
    platform database for traceability.
    """
    evidence = db.query(Evidence).filter(Evidence.id == evidence_id).first()
    if not evidence:
        raise HTTPException(status_code=404, detail="Evidence not found")

    if evidence.evidence_type != "sqlite_db":
        raise HTTPException(
            status_code=400,
            detail=f"Evidence {evidence_id} is not a SQLite database (type: {evidence.evidence_type})",
        )

    from app.services.evidence_service import add_custody_event
    from app.models.evidence import CustodyEventCreate

    add_custody_event(
        db,
        evidence_id,
        CustodyEventCreate(
            evidence_id=evidence_id,
            event_type="analyzed",
            performed_by=performed_by,
            description=f"SQLite forensic analysis performed on {evidence.original_filename}",
        ),
    )

    analyzer = SQLiteAnalyzer(evidence)
    result = analyzer.analyze(db)
    return result


@router.get("/evidence/{evidence_id}/artifacts", response_model=list)
def list_sqlite_artifacts(
    evidence_id: str,
    db: Session = Depends(get_db),
):
    """List all forensic artifacts extracted from a SQLite evidence file."""
    evidence = db.query(Evidence).filter(Evidence.id == evidence_id).first()
    if not evidence:
        raise HTTPException(status_code=404, detail="Evidence not found")

    artifacts = db.query(Artifact).filter(Artifact.evidence_id == evidence_id).all()
    return [
        {
            "artifact_id": a.artifact_id,
            "artifact_type": a.artifact_type,
            "name": a.name,
            "description": a.description,
            "extracted_at": a.extracted_at,
            "record_count": a.record_count,
            "page_count": a.page_count,
            "is_recovered": a.is_recovered,
            "recovery_confidence": a.recovery_confidence,
        }
        for a in artifacts
    ]


@router.get("/evidence/{evidence_id}/schema")
def get_sqlite_schema(
    evidence_id: str,
    db: Session = Depends(get_db),
):
    """Get the extracted schema for a SQLite evidence file."""
    evidence = db.query(Evidence).filter(Evidence.id == evidence_id).first()
    if not evidence:
        raise HTTPException(status_code=404, detail="Evidence not found")

    schema_artifact = (
        db.query(Artifact)
        .filter(Artifact.evidence_id == evidence_id, Artifact.artifact_type == "schema")
        .first()
    )
    if not schema_artifact:
        raise HTTPException(status_code=404, detail="No schema extracted for this evidence")

    from app.db.models import DatabaseSchema
    columns = (
        db.query(DatabaseSchema)
        .filter(DatabaseSchema.artifact_id == schema_artifact.id)
        .order_by(DatabaseSchema.table_name, DatabaseSchema.column_order)
        .all()
    )

    tables = {}
    for col in columns:
        if col.table_name not in tables:
            tables[col.table_name] = []
        tables[col.table_name].append(
            {
                "column_name": col.column_name,
                "data_type": col.data_type,
                "is_nullable": col.is_nullable,
                "is_primary_key": col.is_primary_key,
                "column_order": col.column_order,
            }
        )

    return {
        "evidence_id": evidence_id,
        "evidence_name": evidence.original_filename,
        "tables": tables,
    }


@router.get("/evidence/{evidence_id}/records")
def get_sqlite_records(
    evidence_id: str,
    table_name: Optional[str] = None,
    limit: int = 100,
    db: Session = Depends(get_db),
):
    """Get extracted records from a SQLite evidence file."""
    evidence = db.query(Evidence).filter(Evidence.id == evidence_id).first()
    if not evidence:
        raise HTTPException(status_code=404, detail="Evidence not found")

    from app.db.models import ExtractedRecord
    query = db.query(ExtractedRecord).join(Artifact).filter(Artifact.evidence_id == evidence_id)
    if table_name:
        query = query.filter(ExtractedRecord.table_name == table_name)

    records = query.limit(limit).all()
    return [
        {
            "table_name": r.table_name,
            "row_id": r.row_id,
            "record_data": r.record_data,
            "extracted_at": r.extracted_at,
        }
        for r in records
    ]


@router.get("/evidence/{evidence_id}/deleted")
def get_deleted_record_candidates(
    evidence_id: str,
    db: Session = Depends(get_db),
):
    """Get deleted record candidates recovered from a SQLite evidence file."""
    evidence = db.query(Evidence).filter(Evidence.id == evidence_id).first()
    if not evidence:
        raise HTTPException(status_code=404, detail="Evidence not found")

    from app.db.models import DeletedRecordCandidate
    candidates = (
        db.query(DeletedRecordCandidate)
        .join(Artifact)
        .filter(Artifact.evidence_id == evidence_id)
        .all()
    )
    return [
        {
            "table_name": c.table_name,
            "page_number": c.page_number,
            "cell_index": c.cell_index,
            "record_data": c.record_data,
            "recovery_method": c.recovery_method,
            "confidence_score": c.confidence_score,
            "is_validated": c.is_validated,
            "validation_notes": c.validation_notes,
        }
        for c in candidates
    ]


@router.get("/evidence/{evidence_id}/wal")
def get_wal_records(
    evidence_id: str,
    db: Session = Depends(get_db),
):
    """Get WAL (Write-Ahead Log) records from a SQLite evidence file."""
    evidence = db.query(Evidence).filter(Evidence.id == evidence_id).first()
    if not evidence:
        raise HTTPException(status_code=404, detail="Evidence not found")

    wal_records = (
        db.query(WALRecord)
        .join(Artifact)
        .filter(Artifact.evidence_id == evidence_id)
        .all()
    )
    return [
        {
            "frame_number": r.frame_number,
            "page_number": r.page_number,
            "record_type": r.record_type,
            "table_name": r.table_name,
            "record_data": r.record_data,
            "timestamp": r.timestamp,
        }
        for r in wal_records
    ]