"""Database session and engine setup for Forensight AI platform storage.

This database stores platform metadata: cases, evidence records, integrity
verification history, and chain-of-custody events. It is conceptually
separate from the forensic evidence files being investigated (which may
themselves be SQLite databases, WAL files, logs, etc.).
"""

from sqlalchemy import create_engine
from sqlalchemy.ext.declarative import declarative_base
from sqlalchemy.orm import sessionmaker

# Platform metadata database (SQLite). Suitable for an MSc research prototype.
# Each case's evidence files are stored on disk under evidence/; this DB
# stores only metadata, hashes, and custody records.
SQLALCHEMY_DATABASE_URL = "sqlite:///./forensight_platform.db"

engine = create_engine(
    SQLALCHEMY_DATABASE_URL, connect_args={"check_same_thread": False}
)

SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)

Base = declarative_base()


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()