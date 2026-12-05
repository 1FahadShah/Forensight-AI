"""Pydantic models for forensic evidence items (acquisition + integrity)."""

from pydantic import BaseModel, Field
from typing import Optional, Dict, Any
from datetime import datetime


class EvidenceBase(BaseModel):
    source_table: str = Field(..., description="Table the evidence originated from")
    record_id: Optional[str] = None
    operation: str = Field(..., description="INSERT | UPDATE | DELETE | SELECT")
    timestamp: datetime
    user: Optional[str] = None
    data: Dict[str, Any] = Field(default_factory=dict)


class EvidenceCreate(EvidenceBase):
    pass


class EvidenceResponse(EvidenceBase):
    id: str
    hash: str = Field(..., description="SHA-256 hash for chain of custody")

    class Config:
        from_attributes = True


# --- Evidence acquisition schemas ---

class EvidenceItemBase(BaseModel):
    evidence_id: str = Field(..., description="Unique evidence identifier, e.g. E-001")
    original_filename: str = Field(..., description="Original filename as uploaded")
    evidence_type: str = Field(
        ...,
        description="sqlite_db | wal | rollback_journal | audit_log | sql_log | app_log | auth_log | csv | json | system_log | other",
    )
    source: Optional[str] = Field(None, description="Where the evidence originated")
    acquisition_method: Optional[str] = Field(
        None, description="upload | import | copy | other"
    )


class EvidenceItemCreate(EvidenceItemBase):
    case_id: str = Field(..., description="ID of the case this evidence belongs to")
    evidence_id: Optional[str] = Field(
        None, description="Auto-generated if not provided"
    )


class EvidenceItemResponse(EvidenceItemBase):
    id: str
    case_id: str
    stored_filename: str
    file_size: Optional[int] = None
    sha256_hash: str
    acquisition_time: datetime
    verification_status: str
    storage_path: str

    class Config:
        from_attributes = True


# --- Integrity verification schemas ---

class IntegrityRecordBase(BaseModel):
    evidence_id: str
    sha256_hash: str
    status: str  # match | mismatch
    notes: Optional[str] = None


class IntegrityRecordResponse(IntegrityRecordBase):
    id: str
    verification_time: datetime

    class Config:
        from_attributes = True


# --- Chain of custody schemas ---

class CustodyEventBase(BaseModel):
    evidence_id: str
    event_type: str  # acquired | accessed | analyzed | transferred | verified
    performed_by: Optional[str] = None
    description: Optional[str] = None


class CustodyEventCreate(CustodyEventBase):
    pass


class CustodyEventResponse(CustodyEventBase):
    id: str
    timestamp: datetime
    previous_event_hash: Optional[str] = None

    class Config:
        from_attributes = True