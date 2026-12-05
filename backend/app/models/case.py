"""Pydantic schemas for forensic case management."""

from pydantic import BaseModel, Field
from typing import Optional
from datetime import datetime


class CaseBase(BaseModel):
    case_id: str = Field(..., description="Unique case identifier, e.g. F-001")
    title: str = Field(..., description="Human-readable case title")
    description: Optional[str] = None
    investigator_name: Optional[str] = None
    status: str = Field(default="open", description="open | closed | archived")


class CaseCreate(CaseBase):
    pass


class CaseUpdate(BaseModel):
    title: Optional[str] = None
    description: Optional[str] = None
    investigator_name: Optional[str] = None
    status: Optional[str] = None


class CaseResponse(CaseBase):
    id: str
    created_at: datetime
    updated_at: Optional[datetime] = None

    class Config:
        from_attributes = True