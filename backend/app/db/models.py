"""SQLAlchemy ORM models for Forensight AI platform metadata.

These tables represent the forensic investigation workspace:
- Case: an investigation container
- Evidence: an acquired evidence file with metadata and SHA-256 hash
- IntegrityRecord: hash verification history for chain of custody
- CustodyEvent: tamper-evident handling events for each evidence object
"""

from sqlalchemy import Column, String, DateTime, ForeignKey, Text, Integer, Boolean, Float
from sqlalchemy.orm import relationship
from sqlalchemy.sql import func
from app.db.session import Base
import uuid


def _guid() -> str:
    return str(uuid.uuid4())


class Case(Base):
    __tablename__ = "cases"

    id = Column(String, primary_key=True, default=_guid)
    case_id = Column(String, unique=True, index=True, nullable=False)  # e.g. "F-001"
    title = Column(String, nullable=False)
    description = Column(Text, nullable=True)
    investigator_name = Column(String, nullable=True)
    status = Column(String, default="open")  # open | closed | archived
    created_at = Column(DateTime(timezone=True), server_default=func.now())
    updated_at = Column(DateTime(timezone=True), onupdate=func.now())

    evidence = relationship("Evidence", back_populates="case", cascade="all, delete-orphan")


class Evidence(Base):
    __tablename__ = "evidence"

    id = Column(String, primary_key=True, default=_guid)
    evidence_id = Column(String, unique=True, index=True, nullable=False)  # e.g. "E-001"
    case_id = Column(String, ForeignKey("cases.id"), nullable=False)
    original_filename = Column(String, nullable=False)
    stored_filename = Column(String, nullable=False)  # filename on disk
    evidence_type = Column(String, nullable=False)  # sqlite_db | wal | rollback_journal | audit_log | sql_log | app_log | auth_log | csv | json | system_log | other
    source = Column(String, nullable=True)  # where the evidence came from
    acquisition_time = Column(DateTime(timezone=True), server_default=func.now())
    file_size = Column(Integer, nullable=True)  # bytes
    sha256_hash = Column(String, nullable=False)  # SHA-256 of the stored file
    acquisition_method = Column(String, nullable=True)  # upload | import | copy | other
    verification_status = Column(String, default="pending")  # pending | verified | failed
    storage_path = Column(String, nullable=False)  # relative path to stored file

    case = relationship("Case", back_populates="evidence")
    integrity_records = relationship("IntegrityRecord", back_populates="evidence", cascade="all, delete-orphan")
    custody_events = relationship("CustodyEvent", back_populates="evidence", cascade="all, delete-orphan")
    artifacts = relationship("Artifact", back_populates="evidence", cascade="all, delete-orphan")


class IntegrityRecord(Base):
    __tablename__ = "integrity_records"

    id = Column(String, primary_key=True, default=_guid)
    evidence_id = Column(String, ForeignKey("evidence.id"), nullable=False)
    verification_time = Column(DateTime(timezone=True), server_default=func.now())
    sha256_hash = Column(String, nullable=False)
    status = Column(String, nullable=False)  # match | mismatch
    notes = Column(Text, nullable=True)

    evidence = relationship("Evidence", back_populates="integrity_records")


class CustodyEvent(Base):
    __tablename__ = "custody_events"

    id = Column(String, primary_key=True, default=_guid)
    evidence_id = Column(String, ForeignKey("evidence.id"), nullable=False)
    event_type = Column(String, nullable=False)  # acquired | accessed | analyzed | transferred | verified
    performed_by = Column(String, nullable=True)
    timestamp = Column(DateTime(timezone=True), server_default=func.now())
    description = Column(Text, nullable=True)
    previous_event_hash = Column(String, nullable=True)  # hash of prior custody event for tamper evidence

    evidence = relationship("Evidence", back_populates="custody_events")


class Artifact(Base):
    __tablename__ = "artifacts"

    id = Column(String, primary_key=True, default=_guid)
    artifact_id = Column(String, unique=True, index=True, nullable=False)
    evidence_id = Column(String, ForeignKey("evidence.id"), nullable=False)
    artifact_type = Column(String, nullable=False)
    name = Column(String, nullable=True)
    description = Column(Text, nullable=True)
    extracted_at = Column(DateTime(timezone=True), server_default=func.now())
    record_count = Column(Integer, nullable=True)
    page_count = Column(Integer, nullable=True)
    is_recovered = Column(Boolean, default=False)
    recovery_confidence = Column(Float, nullable=True)
    storage_path = Column(String, nullable=True)

    evidence = relationship("Evidence", back_populates="artifacts")
    schema_info = relationship("DatabaseSchema", back_populates="artifact", uselist=False, cascade="all, delete-orphan")
    extracted_records = relationship("ExtractedRecord", back_populates="artifact", cascade="all, delete-orphan")
    wal_records = relationship("WALRecord", back_populates="artifact", cascade="all, delete-orphan")
    deleted_candidates = relationship("DeletedRecordCandidate", back_populates="artifact", cascade="all, delete-orphan")


class DatabaseSchema(Base):
    __tablename__ = "database_schemas"

    id = Column(String, primary_key=True, default=_guid)
    artifact_id = Column(String, ForeignKey("artifacts.id"), nullable=False)
    table_name = Column(String, nullable=False)
    column_name = Column(String, nullable=False)
    data_type = Column(String, nullable=True)
    is_nullable = Column(Boolean, default=True)
    is_primary_key = Column(Boolean, default=False)
    column_order = Column(Integer, default=0)

    artifact = relationship("Artifact", back_populates="schema_info")


class ExtractedRecord(Base):
    __tablename__ = "extracted_records"

    id = Column(String, primary_key=True, default=_guid)
    artifact_id = Column(String, ForeignKey("artifacts.id"), nullable=False)
    table_name = Column(String, nullable=False)
    row_id = Column(Integer, nullable=True)
    record_data = Column(Text, nullable=True)
    extracted_at = Column(DateTime(timezone=True), server_default=func.now())

    artifact = relationship("Artifact", back_populates="extracted_records")


class WALRecord(Base):
    __tablename__ = "wal_records"

    id = Column(String, primary_key=True, default=_guid)
    artifact_id = Column(String, ForeignKey("artifacts.id"), nullable=False)
    frame_number = Column(Integer, nullable=True)
    page_number = Column(Integer, nullable=True)
    record_type = Column(String, nullable=True)
    table_name = Column(String, nullable=True)
    record_data = Column(Text, nullable=True)
    timestamp = Column(String, nullable=True)

    artifact = relationship("Artifact", back_populates="wal_records")


class DeletedRecordCandidate(Base):
    __tablename__ = "deleted_record_candidates"

    id = Column(String, primary_key=True, default=_guid)
    artifact_id = Column(String, ForeignKey("artifacts.id"), nullable=False)
    table_name = Column(String, nullable=True)
    page_number = Column(Integer, nullable=True)
    cell_index = Column(Integer, nullable=True)
    record_data = Column(Text, nullable=True)
    recovery_method = Column(String, nullable=True)
    confidence_score = Column(Float, nullable=True)
    is_validated = Column(Boolean, default=False)
    validation_notes = Column(Text, nullable=True)

    artifact = relationship("Artifact", back_populates="deleted_candidates")


class CorrelationEntity(Base):
    __tablename__ = "correlation_entities"

    id = Column(String, primary_key=True, default=_guid)
    entity_id = Column(String, unique=True, index=True, nullable=False)
    case_id = Column(String, ForeignKey("cases.id"), nullable=False)
    entity_type = Column(String, nullable=False)
    name = Column(String, nullable=False)
    properties = Column(Text, nullable=True)
    created_at = Column(DateTime(timezone=True), server_default=func.now())

    outgoing_relationships = relationship("CorrelationRelationship", foreign_keys="CorrelationRelationship.source_entity_id", back_populates="source_entity", cascade="all, delete-orphan")
    incoming_relationships = relationship("CorrelationRelationship", foreign_keys="CorrelationRelationship.target_entity_id", back_populates="target_entity", cascade="all, delete-orphan")


class CorrelationRelationship(Base):
    __tablename__ = "correlation_relationships"

    id = Column(String, primary_key=True, default=_guid)
    case_id = Column(String, ForeignKey("cases.id"), nullable=False)
    source_entity_id = Column(String, ForeignKey("correlation_entities.id"), nullable=False)
    target_entity_id = Column(String, ForeignKey("correlation_entities.id"), nullable=False)
    relationship_type = Column(String, nullable=False)
    evidence_source = Column(String, nullable=True)
    confidence = Column(Float, default=1.0)
    properties = Column(Text, nullable=True)
    created_at = Column(DateTime(timezone=True), server_default=func.now())

    source_entity = relationship("CorrelationEntity", foreign_keys=[source_entity_id], back_populates="outgoing_relationships")
    target_entity = relationship("CorrelationEntity", foreign_keys=[target_entity_id], back_populates="incoming_relationships")