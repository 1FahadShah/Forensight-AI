"""Pydantic schemas for SQLite forensic artifact analysis."""

from pydantic import BaseModel, Field
from typing import Optional, List, Dict, Any
from datetime import datetime


class ColumnInfo(BaseModel):
    column_name: str = Field(..., description="Column name")
    data_type: Optional[str] = Field(None, description="SQLite data type")
    is_nullable: bool = Field(default=True, description="Whether column allows NULL")
    is_primary_key: bool = Field(default=False, description="Whether column is part of PRIMARY KEY")
    column_order: int = Field(default=0, description="Ordinal position of column")


class TableSchema(BaseModel):
    table_name: str = Field(..., description="Table name")
    columns: List[ColumnInfo] = Field(default_factory=list, description="List of columns")
    row_count: Optional[int] = Field(None, description="Approximate row count")


class DatabaseSchemaResponse(BaseModel):
    database_name: str = Field(..., description="SQLite database filename")
    page_size: int = Field(..., description="SQLite page size in bytes")
    page_count: int = Field(..., description="Total number of pages")
    tables: List[TableSchema] = Field(default_factory=list, description="List of table schemas")
    indexes: List[str] = Field(default_factory=list, description="List of index names")


class ExtractedRecordResponse(BaseModel):
    table_name: str = Field(..., description="Source table name")
    row_id: Optional[int] = Field(None, description="SQLite rowid")
    record_data: Dict[str, Any] = Field(default_factory=dict, description="Column values")
    extracted_at: datetime


class WALRecordResponse(BaseModel):
    frame_number: Optional[int] = Field(None, description="WAL frame number")
    page_number: Optional[int] = Field(None, description="Database page number")
    record_type: Optional[str] = Field(None, description="insert | update | delete | commit")
    table_name: Optional[str] = Field(None, description="Affected table name")
    record_data: Optional[Dict[str, Any]] = Field(None, description="Record data from WAL frame")
    timestamp: Optional[str] = Field(None, description="Raw timestamp string")


class DeletedRecordCandidateResponse(BaseModel):
    table_name: Optional[str] = Field(None, description="Likely source table")
    page_number: Optional[int] = Field(None, description="Page where candidate was found")
    cell_index: Optional[int] = Field(None, description="Cell index within page")
    record_data: Optional[Dict[str, Any]] = Field(None, description="Recovered column values")
    recovery_method: str = Field(..., description="freelist_scan | unallocated_scan | wal_scan")
    confidence_score: float = Field(..., description="Confidence score 0.0-1.0")
    is_validated: bool = Field(default=False, description="Whether recovery was validated")
    validation_notes: Optional[str] = Field(None, description="Validation notes")


class IntegrityCheckResponse(BaseModel):
    database_name: str
    integrity_check_result: str  # "ok" or error message
    is_valid: bool
    page_count: int
    page_size: int


class SQLiteAnalysisResponse(BaseModel):
    evidence_id: str
    artifact_id: str
    database_schema: DatabaseSchemaResponse
    record_count: int
    wal_record_count: int
    deleted_candidate_count: int
    integrity_check: IntegrityCheckResponse
    analysis_completed_at: datetime