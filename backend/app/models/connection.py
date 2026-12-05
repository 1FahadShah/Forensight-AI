"""Pydantic models for database connections."""

from pydantic import BaseModel, Field
from typing import Optional


class DatabaseConnectionBase(BaseModel):
    name: str
    db_type: str = Field(..., description="mysql | postgresql | mssql | sqlite | oracle")
    host: Optional[str] = None
    port: Optional[int] = None
    username: Optional[str] = None
    database: Optional[str] = None


class DatabaseConnectionCreate(DatabaseConnectionBase):
    password: Optional[str] = None
    connection_string: Optional[str] = None


class DatabaseConnectionResponse(DatabaseConnectionBase):
    id: str

    class Config:
        from_attributes = True