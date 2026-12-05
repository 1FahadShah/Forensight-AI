"""Case management service for Forensight AI.

Handles creating, listing, and retrieving forensic investigation cases.
Each case is a container for evidence, findings, and reconstruction results.
"""

from sqlalchemy.orm import Session
from app.db.models import Case
from app.models.case import CaseCreate, CaseUpdate, CaseResponse
import uuid


def generate_case_id() -> str:
    """Generate a human-readable case ID (e.g. F-001)."""
    return f"F-{uuid.uuid4().hex[:8].upper()}"


def create_case(db: Session, case_in: CaseCreate) -> Case:
    db_case = Case(
        case_id=case_in.case_id or generate_case_id(),
        title=case_in.title,
        description=case_in.description,
        investigator_name=case_in.investigator_name,
        status=case_in.status,
    )
    db.add(db_case)
    db.commit()
    db.refresh(db_case)
    return db_case


def get_case(db: Session, case_id: str) -> Case | None:
    return db.query(Case).filter(Case.id == case_id).first()


def get_case_by_case_id(db: Session, case_id: str) -> Case | None:
    return db.query(Case).filter(Case.case_id == case_id).first()


def list_cases(db: Session, skip: int = 0, limit: int = 100):
    return db.query(Case).offset(skip).limit(limit).all()


def update_case(db: Session, case_id: str, case_in: CaseUpdate) -> Case | None:
    db_case = get_case(db, case_id)
    if not db_case:
        return None
    for field, value in case_in.model_dump(exclude_unset=True).items():
        setattr(db_case, field, value)
    db.commit()
    db.refresh(db_case)
    return db_case


def delete_case(db: Session, case_id: str) -> bool:
    db_case = get_case(db, case_id)
    if not db_case:
        return False
    db.delete(db_case)
    db.commit()
    return True