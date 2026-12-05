"""Forensight-AI — AI-Powered Database Forensics Platform.

FastAPI application entry point. Wires together API routers, core config,
database initialization, and application lifespan events.
"""

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy.orm import Session

from app.core.config import settings
from app.db.session import engine, Base, get_db
from app.db import models  # noqa: F401  (ensures models are registered with Base)
from app.api import evidence, analysis, reports, db_connections, cases, sqlite_analysis, correlation

# Create all database tables on startup (platform metadata: cases, evidence,
# integrity records, custody events). This is separate from forensic evidence
# files which are stored on disk under the evidence/ directory.
Base.metadata.create_all(bind=engine)

app = FastAPI(
    title="Forensight-AI",
    description="AI-Powered Database Forensics Platform for MSc Final Year Project",
    version="1.0.0",
    docs_url="/docs",
    redoc_url="/redoc",
)

# CORS middleware for frontend communication
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Register API routers
app.include_router(db_connections.router, prefix="/api/v1/connections", tags=["Database Connections"])
app.include_router(cases.router, prefix="/api/v1/cases", tags=["Case Management"])
app.include_router(evidence.router, prefix="/api/v1/evidence", tags=["Evidence Acquisition"])
app.include_router(analysis.router, prefix="/api/v1/analysis", tags=["AI/ML Analysis"])
app.include_router(reports.router, prefix="/api/v1/reports", tags=["Forensic Reports"])
app.include_router(
    sqlite_analysis.router, prefix="/api/v1/sqlite", tags=["SQLite Forensic Analysis"]
)
app.include_router(
    correlation.router, prefix="/api/v1/correlation", tags=["Evidence Correlation"]
)


@app.get("/")
async def root():
    return {
        "name": "Forensight-AI",
        "version": "1.0.0",
        "status": "operational",
        "docs": "/docs",
    }


@app.get("/health")
async def health_check():
    return {"status": "healthy"}