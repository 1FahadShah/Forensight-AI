"""Pydantic schemas for evidence correlation and investigation intelligence.

Supports the evidence-to-finding lineage:
Evidence -> Extracted Event -> Detection Finding -> Correlation ->
Reconstructed Event -> Incident Report

Entities: User, Account, Session, SQL Query, Database, Table, Record,
Transaction, Artifact, Event, Finding, Incident, Evidence Source.
"""

from pydantic import BaseModel, Field
from typing import Optional, List, Dict, Any
from datetime import datetime


# --- Entity nodes ---

class EntityBase(BaseModel):
    entity_type: str = Field(..., description="user | account | session | query | table | record | event | finding | incident | evidence")
    name: str = Field(..., description="Human-readable entity name")
    properties: Dict[str, Any] = Field(default_factory=dict, description="Entity attributes")


class EntityCreate(EntityBase):
    case_id: str = Field(..., description="Case this entity belongs to")


class EntityResponse(EntityBase):
    id: str
    entity_id: str = Field(..., description="Human-readable ID, e.g. U-001, S-001, Q-001")
    case_id: str
    created_at: datetime

    class Config:
        from_attributes = True


# --- Relationship edges ---

class RelationshipBase(BaseModel):
    source_entity_id: str = Field(..., description="ID of source entity")
    target_entity_id: str = Field(..., description="ID of target entity")
    relationship_type: str = Field(..., description="executed | accessed | modified | generated | contains | supports | contradicts | occurred_before | occurred_after")
    evidence_source: Optional[str] = Field(None, description="Evidence file that supports this relationship")
    confidence: float = Field(default=1.0, description="Confidence in relationship 0.0-1.0")
    properties: Dict[str, Any] = Field(default_factory=dict, description="Relationship attributes")


class RelationshipCreate(RelationshipBase):
    pass


class RelationshipResponse(RelationshipBase):
    id: str
    created_at: datetime

    class Config:
        from_attributes = True


# --- Correlation results ---

class CorrelationPath(BaseModel):
    path_id: str
    entities: List[EntityResponse]
    relationships: List[RelationshipResponse]
    total_confidence: float = Field(..., description="Aggregate confidence of the path")
    description: str = Field(..., description="Human-readable path description")


class InvestigationPivot(BaseModel):
    """Result of pivoting from one entity to related entities."""
    root_entity: EntityResponse
    related_entities: List[EntityResponse]
    relationships: List[RelationshipResponse]
    depth: int = Field(..., description="Traversal depth")


class CorrelationResponse(BaseModel):
    evidence_id: str
    total_entities: int
    total_relationships: int
    paths: List[CorrelationPath]
    summary: str