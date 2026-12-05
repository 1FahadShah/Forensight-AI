"""Evidence correlation API routes for Module 5.

Endpoints for managing the entity-relationship graph:
- Create/query entities (user, account, session, query, table, record,
  event, finding, incident, evidence)
- Create/query relationships between entities
- Auto-correlate evidence files into the graph
- Investigation pivoting from any entity
- Case-level correlation summary
"""

from fastapi import APIRouter, HTTPException, Depends
from sqlalchemy.orm import Session
from typing import Optional, List
from app.db.session import get_db
from app.db.models import Case, Evidence, CorrelationEntity, CorrelationRelationship
from app.models.correlation import (
    EntityCreate,
    EntityResponse,
    RelationshipCreate,
    RelationshipResponse,
    CorrelationPath,
    InvestigationPivot,
    CorrelationResponse,
)
from app.services.correlation_service import CorrelationService

router = APIRouter()


def _get_service(db: Session, case_id: str) -> CorrelationService:
    case = db.query(Case).filter(Case.id == case_id).first()
    if not case:
        raise HTTPException(status_code=404, detail=f"Case {case_id} not found")
    return CorrelationService(db, case_id)


# --- Entity endpoints ---

@router.post("/cases/{case_id}/entities", response_model=EntityResponse, status_code=201)
def create_entity(
    case_id: str,
    entity_in: EntityCreate,
    db: Session = Depends(get_db),
):
    """Create a new correlation entity in a case."""
    service = _get_service(db, case_id)
    entity = service.create_entity(
        entity_type=entity_in.entity_type,
        name=entity_in.name,
        properties=entity_in.properties,
    )
    return EntityResponse.model_validate(entity)


@router.get("/cases/{case_id}/entities", response_model=List[EntityResponse])
def list_entities(
    case_id: str,
    entity_type: Optional[str] = None,
    db: Session = Depends(get_db),
):
    """List all correlation entities for a case, optionally filtered by type."""
    service = _get_service(db, case_id)
    entities = service.list_entities(entity_type=entity_type)
    return [EntityResponse.model_validate(e) for e in entities]


@router.get("/cases/{case_id}/entities/{entity_id}", response_model=EntityResponse)
def get_entity(
    case_id: str,
    entity_id: str,
    db: Session = Depends(get_db),
):
    """Get a correlation entity by internal ID."""
    service = _get_service(db, case_id)
    entity = service.get_entity(entity_id)
    if not entity:
        raise HTTPException(status_code=404, detail="Entity not found")
    return EntityResponse.model_validate(entity)


@router.get("/cases/{case_id}/entities/by-id/{display_id}", response_model=EntityResponse)
def get_entity_by_display_id(
    case_id: str,
    display_id: str,
    db: Session = Depends(get_db),
):
    """Get a correlation entity by human-readable ID (e.g. U-001, S-001)."""
    service = _get_service(db, case_id)
    entity = service.get_entity_by_display_id(display_id)
    if not entity:
        raise HTTPException(status_code=404, detail="Entity not found")
    return EntityResponse.model_validate(entity)


# --- Relationship endpoints ---

@router.post("/cases/{case_id}/relationships", response_model=RelationshipResponse, status_code=201)
def create_relationship(
    case_id: str,
    rel_in: RelationshipCreate,
    db: Session = Depends(get_db),
):
    """Create a relationship between two correlation entities."""
    service = _get_service(db, case_id)
    source = service.get_entity(rel_in.source_entity_id)
    target = service.get_entity(rel_in.target_entity_id)
    if not source or not target:
        raise HTTPException(status_code=404, detail="Source or target entity not found")
    rel = service.create_relationship(
        source_entity_id=rel_in.source_entity_id,
        target_entity_id=rel_in.target_entity_id,
        relationship_type=rel_in.relationship_type,
        evidence_source=rel_in.evidence_source,
        confidence=rel_in.confidence,
        properties=rel_in.properties,
    )
    return RelationshipResponse.model_validate(rel)


@router.get("/cases/{case_id}/entities/{entity_id}/relationships", response_model=List[RelationshipResponse])
def get_entity_relationships(
    case_id: str,
    entity_id: str,
    direction: str = "both",
    db: Session = Depends(get_db),
):
    """Get all relationships for an entity (outgoing, incoming, or both)."""
    service = _get_service(db, case_id)
    rels = service.get_relationships_for_entity(entity_id, direction=direction)
    return [RelationshipResponse.model_validate(r) for r in rels]


# --- Auto-correlation from evidence ---

@router.post("/cases/{case_id}/evidence/{evidence_id}/correlate")
def correlate_evidence(
    case_id: str,
    evidence_id: str,
    db: Session = Depends(get_db),
):
    """Auto-generate entities and relationships from an acquired evidence file.

    Analyzes extracted records and WAL records to build the entity graph:
    users, tables, records, events, and their relationships.
    """
    service = _get_service(db, case_id)
    evidence = db.query(Evidence).filter(Evidence.id == evidence_id).first()
    if not evidence:
        raise HTTPException(status_code=404, detail="Evidence not found")
    if evidence.case_id != case_id:
        raise HTTPException(status_code=400, detail="Evidence does not belong to this case")
    result = service.correlate_evidence(evidence_id)
    return result


# --- Investigation pivoting ---

@router.get("/cases/{case_id}/entities/{entity_id}/pivot", response_model=InvestigationPivot)
def pivot_from_entity(
    case_id: str,
    entity_id: str,
    max_depth: int = 2,
    db: Session = Depends(get_db),
):
    """Traverse the correlation graph from an entity to find related entities.

    Use this for investigation pivoting: start from a suspicious user,
    session, or record and explore all connected entities.
    """
    service = _get_service(db, case_id)
    return service.pivot_from_entity(entity_id, max_depth=max_depth)


# --- Case summary ---

@router.get("/cases/{case_id}/correlation/summary", response_model=CorrelationResponse)
def get_correlation_summary(
    case_id: str,
    db: Session = Depends(get_db),
):
    """Get overall correlation statistics for a case.

    Returns entity count, relationship count, and evidence-to-incident
    paths for the investigation dashboard.
    """
    service = _get_service(db, case_id)
    return service.get_correlation_summary()