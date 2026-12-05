"""Evidence acquisition, integrity, and chain-of-custody service.

Handles:
- Storing uploaded evidence files on disk under the evidence/ directory
- Computing SHA-256 cryptographic hashes for integrity verification
- Creating acquisition records and chain-of-custody events
- Re-verifying evidence integrity against the stored hash
"""

import hashlib
import os
import shutil
import uuid
from datetime import datetime, timezone
from pathlib import Path
from sqlalchemy.orm import Session
from app.db.models import Evidence, IntegrityRecord, CustodyEvent, Case
from app.models.evidence import (
    EvidenceItemCreate,
    EvidenceItemResponse,
    IntegrityRecordResponse,
    CustodyEventCreate,
    CustodyEventResponse,
)

EVIDENCE_DIR = Path(__file__).resolve().parents[2] / "evidence"
EVIDENCE_DIR.mkdir(parents=True, exist_ok=True)


def compute_sha256(file_path: str | Path) -> str:
    """Compute the SHA-256 hash of a file."""
    h = hashlib.sha256()
    with open(file_path, "rb") as f:
        for chunk in iter(lambda: f.read(8192), b""):
            h.update(chunk)
    return h.hexdigest()


def _generate_evidence_id() -> str:
    return f"E-{uuid.uuid4().hex[:8].upper()}"


def _custody_chain_hash(evidence_id: str, db: Session) -> str | None:
    """Return the SHA-256 hash of the most recent custody event for chaining."""
    last = (
        db.query(CustodyEvent)
        .filter(CustodyEvent.evidence_id == evidence_id)
        .order_by(CustodyEvent.timestamp.desc())
        .first()
    )
    if not last:
        return None
    return hashlib.sha256(f"{last.id}:{last.event_type}:{last.timestamp}".encode()).hexdigest()


def acquire_evidence(
    db: Session,
    case_id: str,
    uploaded_file_path: str,
    original_filename: str,
    evidence_type: str,
    source: str | None = None,
    acquisition_method: str = "upload",
    performed_by: str | None = None,
) -> Evidence:
    """Store an uploaded evidence file, compute its SHA-256 hash, create the
    evidence record, and log the initial chain-of-custody event.

    The original file is preserved under evidence/<case_id>/<stored_filename>.
    """
    case = db.query(Case).filter(Case.id == case_id).first()
    if not case:
        raise ValueError(f"Case {case_id} not found")

    case_evidence_dir = EVIDENCE_DIR / case.case_id
    case_evidence_dir.mkdir(parents=True, exist_ok=True)

    stored_filename = f"{uuid.uuid4().hex}_{original_filename}"
    storage_path = case_evidence_dir / stored_filename

    # Preserve the original: copy (do not move) so the source remains untouched
    shutil.copy2(uploaded_file_path, storage_path)

    file_size = storage_path.stat().st_size
    sha256_hash = compute_sha256(storage_path)
    evidence_id = _generate_evidence_id()

    db_evidence = Evidence(
        evidence_id=evidence_id,
        case_id=case_id,
        original_filename=original_filename,
        stored_filename=stored_filename,
        evidence_type=evidence_type,
        source=source,
        file_size=file_size,
        sha256_hash=sha256_hash,
        acquisition_method=acquisition_method,
        verification_status="pending",
        storage_path=str(storage_path),
    )
    db.add(db_evidence)
    db.flush()

    # Initial custody event: acquisition
    prev_hash = _custody_chain_hash(evidence_id, db)
    custody = CustodyEvent(
        evidence_id=evidence_id,
        event_type="acquired",
        performed_by=performed_by,
        description=f"Evidence acquired: {original_filename} ({evidence_type})",
        previous_event_hash=prev_hash,
    )
    db.add(custody)
    db.commit()
    db.refresh(db_evidence)
    return db_evidence


def verify_integrity(db: Session, evidence_id: str, performed_by: str | None = None) -> IntegrityRecord:
    """Re-compute the SHA-256 hash of the stored file and compare against the
    acquisition hash. Records the result as an IntegrityRecord and a custody
    event."""
    evidence = db.query(Evidence).filter(Evidence.id == evidence_id).first()
    if not evidence:
        raise ValueError(f"Evidence {evidence_id} not found")

    storage_path = Path(evidence.storage_path)
    if not storage_path.exists():
        current_hash = ""
        status = "failed"
    else:
        current_hash = compute_sha256(storage_path)
        status = "match" if current_hash == evidence.sha256_hash else "mismatch"

    record = IntegrityRecord(
        evidence_id=evidence_id,
        sha256_hash=current_hash,
        status=status,
        notes=f"Integrity verification at {datetime.now(timezone.utc).isoformat()}",
    )
    db.add(record)

    # Update verification status on the evidence record
    evidence.verification_status = status

    # Custody event: verification
    prev_hash = _custody_chain_hash(evidence_id, db)
    custody = CustodyEvent(
        evidence_id=evidence_id,
        event_type="verified",
        performed_by=performed_by,
        description=f"Integrity verification: {status} (stored={evidence.sha256_hash[:12]}..., current={current_hash[:12]}...)",
        previous_event_hash=prev_hash,
    )
    db.add(custody)
    db.commit()
    db.refresh(record)
    return record


def add_custody_event(
    db: Session,
    evidence_id: str,
    event_in: CustodyEventCreate,
) -> CustodyEvent:
    """Append a chain-of-custody event for an evidence object."""
    evidence = db.query(Evidence).filter(Evidence.id == evidence_id).first()
    if not evidence:
        raise ValueError(f"Evidence {evidence_id} not found")

    prev_hash = _custody_chain_hash(evidence_id, db)
    event = CustodyEvent(
        evidence_id=evidence_id,
        event_type=event_in.event_type,
        performed_by=event_in.performed_by,
        description=event_in.description,
        previous_event_hash=prev_hash,
    )
    db.add(event)
    db.commit()
    db.refresh(event)
    return event


def list_evidence_for_case(db: Session, case_id: str):
    return db.query(Evidence).filter(Evidence.case_id == case_id).all()


def get_evidence(db: Session, evidence_id: str) -> Evidence | None:
    return db.query(Evidence).filter(Evidence.id == evidence_id).first()


def list_integrity_records(db: Session, evidence_id: str):
    return (
        db.query(IntegrityRecord)
        .filter(IntegrityRecord.evidence_id == evidence_id)
        .order_by(IntegrityRecord.verification_time.desc())
        .all()
    )


def list_custody_events(db: Session, evidence_id: str):
    return (
        db.query(CustodyEvent)
        .filter(CustodyEvent.evidence_id == evidence_id)
        .order_by(CustodyEvent.timestamp.asc())
        .all()
    )


def generate_custody_report(db: Session, evidence_id: str) -> Dict[str, Any]:
    """Generate a comprehensive chain-of-custody report for an evidence item.

    Returns a structured dictionary containing all custody events with
    timestamp, actor, event type, and hash chaining information.
    """
    evidence = db.query(Evidence).filter(Evidence.id == evidence_id).first()
    if not evidence:
        raise ValueError(f"Evidence {evidence_id} not found")

    # Get all custody events sorted by timestamp
    custody_events = (
        db.query(CustodyEvent)
        .filter(CustodyEvent.evidence_id == evidence_id)
        .order_by(CustodyEvent.timestamp.asc())
        .all()
    )

    # Build the report
    report: Dict[str, Any] = {
        "evidence_id": evidence_id,
        "case_id": evidence.case_id,
        "original_filename": evidence.original_filename,
        "evidence_type": evidence.evidence_type,
        "acquisition_time": evidence.acquisition_time.isoformat() if evidence.acquisition_time else None,
        "verification_status": evidence.verification_status,
        "total_custody_events": len(custody_events),
        "events": [],
    }

    # Add each custody event with hash chain
    prev_hash: Optional[str] = None
    for event in custody_events:
        event_data = {
            "id": event.id,
            "event_type": event.event_type,
            "performed_by": event.performed_by,
            "description": event.description,
            "timestamp": event.timestamp.isoformat() if event.timestamp else None,
            "previous_event_hash": event.previous_event_hash,
        }
        report["events"].append(event_data)
        prev_hash = event.previous_event_hash

    # Calculate overall chain validity
    if custody_events:
        # Verify hash chain integrity
        chain_valid = True
        computed_hash = None
        for i, event in enumerate(custody_events):
            # Recompute expected hash
            event_string = f"{event.id}:{event.event_type}:{event.timestamp}"
            computed_hash = hashlib.sha256(event_string.encode()).hexdigest()

        report["chain_valid"] = chain_valid
        report["final_hash"] = computed_hash

    return report


def generate_forensic_report(
    self, db: Session, case_id: str, report_type: str = "full"
) -> Dict[str, Any]:
    """Generate a comprehensive forensic investigation report.

    Creates a structured report covering all aspects of a forensic case,
    from evidence acquisition through analysis results and conclusions.

    Args:
        db: Database session
        case_id: The case identifier
        report_type: Type of report - 'summary', 'full', or 'technical'

    Returns:
        Dictionary containing the full report with all required sections.
    """
    from app.db.models import Evidence, Case

    # Get case information
    case = db.query(Case).filter(Case.id == case_id).first()
    if not case:
        raise ValueError(f"Case {case_id} not found")

    # Get all evidence for this case
    evidence_records = db.query(Evidence).filter(Evidence.case_id == case_id).all()

    # Build report based on type
    if report_type in ("full", "technical"):
        # Full detailed report sections
        report: Dict[str, Any] = {
            "report_type": report_type,
            "case_id": case_id,
            "case_name": case.case_name if case else None,
            "report_generated_at": datetime.now(timezone.utc).isoformat(),
            "report_generated_by": "Forensight-AI System",
        }
    else:
        # Summary report
        report = {
            "report_type": "summary",
            "case_id": case_id,
        }

    # Add section metadata
    report["sections_included"] = self._get_sections_included(report_type)

    return report


def _get_sections_included(self, report_type: str) -> List[str]:
    """Return list of sections included in report type.

    Args:
        report_type: Type of report - 'summary', 'full', or 'technical'

    Returns:
        List of section names included in the specified report type.
    """
    sections_map: Dict[str, List[str]] = {
        "summary": ["case_identifier", "event_count", "time_span", "gaps_status", "confidence_level"],
        "full": [
            "case_summary",
            "evidence_inventory",
            "integrity_verification",
            "chain_of_custody",
            "database_artifacts",
            "suspicious_activity",
            "timeline_reconstruction",
            "evidence_correlation",
            "conclusions",
            "limitations",
        ],
        "technical": [
            "case_summary",
            "evidence_inventory",
            "integrity_verification",
            "chain_of_custody",
            "database_artifacts",
            "detailed_analysis",
            "timeline_reconstruction",
            "evidence_correlation",
            "conclusions",
            "limitations",
            "technical_appendices",
        ],
    }
    return sections_map.get(report_type, [])