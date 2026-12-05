"""Case management API routes.

Endpoints for creating, listing, retrieving, and updating forensic
investigation cases. Each case is the container for evidence, findings,
and incident reconstruction.
"""

from fastapi import APIRouter, HTTPException, Depends
from sqlalchemy.orm import Session
from typing import List
from app.db.session import get_db
from app.db.models import Case
from app.models.case import CaseCreate, CaseUpdate, CaseResponse
from app.services.case_service import (
    create_case,
    get_case,
    get_case_by_case_id,
    list_cases,
    update_case,
    delete_case,
    generate_case_id,
)

router = APIRouter()


@router.post("/", response_model=CaseResponse, status_code=201)
def create_new_case(case_in: CaseCreate, db: Session = Depends(get_db)):
    """Create a new forensic investigation case."""
    if not case_in.case_id:
        case_in.case_id = generate_case_id()
    existing = get_case_by_case_id(db, case_in.case_id)
    if existing:
        raise HTTPException(status_code=400, detail=f"Case {case_in.case_id} already exists")
    return create_case(db, case_in)


@router.get("/", response_model=List[CaseResponse])
def list_all_cases(skip: int = 0, limit: int = 100, db: Session = Depends(get_db)):
    """List all investigation cases."""
    return list_cases(db, skip=skip, limit=limit)


@router.get("/{case_id}", response_model=CaseResponse)
def get_case_details(case_id: str, db: Session = Depends(get_db)):
    """Get a case by its internal UUID."""
    case = get_case(db, case_id)
    if not case:
        raise HTTPException(status_code=404, detail="Case not found")
    return case


@router.get("/by-case-id/{case_id}", response_model=CaseResponse)
def get_case_by_id(case_id: str, db: Session = Depends(get_db)):
    """Get a case by its human-readable case ID (e.g. F-001)."""
    case = get_case_by_case_id(db, case_id)
    if not case:
        raise HTTPException(status_code=404, detail="Case not found")
    return case


@router.put("/{case_id}", response_model=CaseResponse)
def update_existing_case(case_id: str, case_in: CaseUpdate, db: Session = Depends(get_db)):
    """Update case details."""
    case = update_case(db, case_id, case_in)
    if not case:
        raise HTTPException(status_code=404, detail="Case not found")
    return case


@router.delete("/{case_id}", status_code=204)
def delete_existing_case(case_id: str, db: Session = Depends(get_db)):
    """Delete a case and all associated evidence."""
    success = delete_case(db, case_id)
    if not success:
        raise HTTPException(status_code=404, detail="Case not found")
    return None