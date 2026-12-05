"""SQLite forensic artifact analyzer.

Provides read-only forensic examination of SQLite database files including:
- SQLite header and page structure inspection
- Schema extraction (tables, columns, indexes)
- Record extraction from tables
- Write-Ahead Log (WAL) frame parsing
- Integrity checking via PRAGMA integrity_check
- Deleted record candidate recovery from free/unallocated pages

All operations are read-only and operate on a copy of the evidence file
to preserve the original forensic artifact.
"""

import json
import os
import shutil
import sqlite3
import struct
import tempfile
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from app.db.session import SessionLocal
from app.db.models import Artifact, DatabaseSchema, ExtractedRecord, WALRecord, DeletedRecordCandidate, Evidence
from app.models.sqlite import (
    ColumnInfo,
    TableSchema,
    DatabaseSchemaResponse,
    ExtractedRecordResponse,
    WALRecordResponse,
    DeletedRecordCandidateResponse,
    IntegrityCheckResponse,
    SQLiteAnalysisResponse,
)

SQLITE_PAGE_HEADER_SIZE = 8
SQLITE_CELL_POINTER_SIZE = 2


class SQLiteAnalyzer:
    """Read-only forensic analyzer for SQLite database files."""

    def __init__(self, evidence: Evidence, work_dir: Optional[str] = None):
        self.evidence = evidence
        self.evidence_id = evidence.id
        self.storage_path = Path(evidence.storage_path)
        self.work_dir = Path(work_dir) if work_dir else Path(tempfile.gettempdir()) / "forensight_sqlite"
        self.work_dir.mkdir(parents=True, exist_ok=True)
        self._db_path: Optional[Path] = None
        self._page_size: Optional[int] = None

    def _prepare_working_copy(self) -> Path:
        """Create a read-only working copy of the evidence file for analysis.

        The original evidence file is never modified. Analysis operates
        exclusively on the copy.
        """
        if self._db_path and self._db_path.exists():
            return self._db_path

        copy_name = f"{uuid.uuid4().hex}_{self.evidence.original_filename}"
        self._db_path = self.work_dir / copy_name
        shutil.copy2(self.storage_path, self._db_path)
        os.chmod(self._db_path, 0o444)
        return self._db_path

    def _get_page_size(self, conn: sqlite3.Connection) -> int:
        """Read the SQLite page size from the database header."""
        cursor = conn.execute("PRAGMA page_size")
        row = cursor.fetchone()
        return int(row[0]) if row else 4096

    def analyze(self, db: SessionLocal) -> SQLiteAnalysisResponse:
        """Perform complete forensic analysis of the SQLite evidence file.

        Returns a SQLiteAnalysisResponse containing schema, records, WAL
        entries, deleted candidates, and integrity check results.
        All extracted artifacts are persisted to the platform database
        for traceability and chain of custody.
        """
        db_path = self._prepare_working_copy()

        conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
        try:
            integrity = self._run_integrity_check(conn)
            page_size = self._get_page_size(conn)
            cursor = conn.execute("PRAGMA page_count")
            page_count = int(cursor.fetchone()[0])

            schema_response, schema_artifact = self._extract_schema(conn, db)

            total_records = 0
            for table_schema in schema_response.tables:
                records = self._extract_table_records(conn, table_schema.table_name, schema_artifact, db)
                total_records += len(records)

            wal_records = []
            wal_path = Path(str(self.storage_path) + "-wal")
            if wal_path.exists():
                wal_records = self._parse_wal_file(wal_path, schema_artifact, db)

            deleted_candidates = self._recover_deleted_records(conn, schema_artifact, db)

            artifact_id = str(uuid.uuid4())
            analysis_artifact = Artifact(
                artifact_id=f"A-{uuid.uuid4().hex[:8].upper()}",
                evidence_id=self.evidence_id,
                artifact_type="sqlite_analysis",
                name=self.evidence.original_filename,
                description=f"Complete forensic analysis of SQLite database {self.evidence.original_filename}",
                record_count=total_records,
                page_count=page_count,
                is_recovered=False,
                recovery_confidence=None,
                storage_path=str(self._db_path),
            )
            db.add(analysis_artifact)
            db.commit()
            db.refresh(analysis_artifact)

            wal_responses = [
                WALRecordResponse(
                    frame_number=r.frame_number,
                    page_number=r.page_number,
                    record_type=r.record_type,
                    table_name=r.table_name,
                    record_data=json.loads(r.record_data) if r.record_data else None,
                    timestamp=r.timestamp,
                )
                for r in wal_records
            ]

            deleted_responses = [
                DeletedRecordCandidateResponse(
                    table_name=c.table_name,
                    page_number=c.page_number,
                    cell_index=c.cell_index,
                    record_data=json.loads(c.record_data) if c.record_data else None,
                    recovery_method=c.recovery_method,
                    confidence_score=c.confidence_score,
                    is_validated=c.is_validated,
                    validation_notes=c.validation_notes,
                )
                for c in deleted_candidates
            ]

            return SQLiteAnalysisResponse(
                evidence_id=self.evidence_id,
                artifact_id=analysis_artifact.artifact_id,
                database_schema=schema_response,
                record_count=total_records,
                wal_record_count=len(wal_responses),
                deleted_candidate_count=len(deleted_responses),
                integrity_check=integrity,
                analysis_completed_at=datetime.now(timezone.utc),
            )
        finally:
            conn.close()

    def _run_integrity_check(self, conn: sqlite3.Connection) -> IntegrityCheckResponse:
        """Run PRAGMA integrity_check on the database."""
        cursor = conn.execute("PRAGMA integrity_check")
        result = cursor.fetchone()[0]
        is_valid = result == "ok"
        page_size = self._get_page_size(conn)
        cursor = conn.execute("PRAGMA page_count")
        page_count = int(cursor.fetchone()[0])

        return IntegrityCheckResponse(
            database_name=self.evidence.original_filename,
            integrity_check_result=result,
            is_valid=is_valid,
            page_count=page_count,
            page_size=page_size,
        )

    def _extract_schema(
        self, conn: sqlite3.Connection, db: SessionLocal
    ) -> Tuple[DatabaseSchemaResponse, Artifact]:
        """Extract database schema from sqlite_master table."""
        cursor = conn.execute(
            "SELECT type, name, tbl_name, sql FROM sqlite_master WHERE type IN ('table', 'index') ORDER BY type, name"
        )
        rows = cursor.fetchall()

        tables: List[TableSchema] = []
        indexes: List[str] = []

        for row in rows:
            obj_type, obj_name, tbl_name, sql = row
            if obj_type == "table" and obj_name and not obj_name.startswith("sqlite_"):
                columns = self._extract_table_columns(conn, obj_name)
                tables.append(
                    TableSchema(
                        table_name=obj_name,
                        columns=columns,
                    )
                )
            elif obj_type == "index" and obj_name:
                indexes.append(obj_name)

        page_size = self._get_page_size(conn)
        cursor = conn.execute("PRAGMA page_count")
        page_count = int(cursor.fetchone()[0])

        schema_response = DatabaseSchemaResponse(
            database_name=self.evidence.original_filename,
            page_size=page_size,
            page_count=page_count,
            tables=tables,
            indexes=indexes,
        )

        schema_artifact = Artifact(
            artifact_id=f"A-{uuid.uuid4().hex[:8].upper()}",
            evidence_id=self.evidence_id,
            artifact_type="schema",
            name=self.evidence.original_filename,
            description=f"Schema extracted from {self.evidence.original_filename}",
            record_count=len(tables),
            page_count=page_count,
            is_recovered=False,
            recovery_confidence=None,
            storage_path=str(self._db_path),
        )
        db.add(schema_artifact)
        db.flush()

        for table in tables:
            for col in table.columns:
                db_schema = DatabaseSchema(
                    artifact_id=schema_artifact.id,
                    table_name=table.table_name,
                    column_name=col.column_name,
                    data_type=col.data_type,
                    is_nullable=col.is_nullable,
                    is_primary_key=col.is_primary_key,
                    column_order=col.column_order,
                )
                db.add(db_schema)

        db.commit()
        return schema_response, schema_artifact

    def _extract_table_columns(self, conn: sqlite3.Connection, table_name: str) -> List[ColumnInfo]:
        """Extract column definitions for a table using PRAGMA table_info."""
        cursor = conn.execute(f'PRAGMA table_info("{table_name}")')
        rows = cursor.fetchall()
        columns = []
        for idx, row in enumerate(rows):
            columns.append(
                ColumnInfo(
                    column_name=row[1],
                    data_type=row[2],
                    is_nullable=bool(row[3] == 0),
                    is_primary_key=bool(row[5] > 0),
                    column_order=idx,
                )
            )
        return columns

    def _extract_table_records(
        self, conn: sqlite3.Connection, table_name: str, artifact: Artifact, db: SessionLocal
    ) -> List[ExtractedRecordResponse]:
        """Extract all records from a table and persist to platform DB."""
        cursor = conn.execute(f'SELECT * FROM "{table_name}"')
        column_names = [desc[0] for desc in cursor.description] if cursor.description else []
        rows = cursor.fetchall()

        responses: List[ExtractedRecordResponse] = []
        for row_idx, row in enumerate(rows):
            record_data = {}
            for col_name, value in zip(column_names, row):
                record_data[col_name] = value

            response = ExtractedRecordResponse(
                table_name=table_name,
                row_id=row_idx,
                record_data=record_data,
                extracted_at=datetime.now(timezone.utc),
            )
            responses.append(response)

            db_record = ExtractedRecord(
                artifact_id=artifact.id,
                table_name=table_name,
                row_id=row_idx,
                record_data=json.dumps(record_data, default=str),
            )
            db.add(db_record)

        db.commit()
        return responses

    def _parse_wal_file(
        self, wal_path: Path, artifact: Artifact, db: SessionLocal
    ) -> List[WALRecord]:
        """Parse a SQLite Write-Ahead Log file for forensic artifacts.

        The WAL format consists of:
        - 32-byte header
        - Frames of (24-byte frame header + page-size data)

        This is a basic parser that extracts frame metadata and
        attempts to identify record types from page content.
        """
        records: List[WALRecord] = []

        try:
            wal_size = wal_path.stat().st_size
            if wal_size < 32:
                return records

            with open(wal_path, "rb") as f:
                header = f.read(32)
                magic = struct.unpack(">I", header[0:4])[0]

                if magic not in (0x377F0682, 0x377F0683):
                    return records

                page_size = struct.unpack(">I", header[8:12])[0] or 4096

                frame_offset = 32
                frame_number = 0
                while frame_offset + 24 + page_size <= wal_size:
                    f.seek(frame_offset)
                    frame_header = f.read(24)
                    page_number = struct.unpack(">I", frame_header[0:4])[0]
                    frame_number += 1

                    page_data = f.read(page_size)

                    record_type = "unknown"
                    if len(page_data) > 0:
                        first_byte = page_data[0]
                        if first_byte == 0x0D:
                            record_type = "insert"

                    table_name = None
                    try:
                        for i in range(min(len(page_data) - 4, 512)):
                            chunk = page_data[i:i + 4]
                            if chunk in (b"tabl", b"TABLE", b"Table"):
                                table_name = f"table_at_offset_{i}"
                                break
                    except Exception:
                        pass

                    wal_record = WALRecord(
                        artifact_id=artifact.id,
                        frame_number=frame_number,
                        page_number=page_number,
                        record_type=record_type,
                        table_name=table_name,
                        record_data=json.dumps({"hex_preview": page_data[:64].hex()}, default=str),
                        timestamp=None,
                    )
                    db.add(wal_record)
                    records.append(
                        WALRecordResponse(
                            frame_number=frame_number,
                            page_number=page_number,
                            record_type=record_type,
                            table_name=table_name,
                            record_data={"hex_preview": page_data[:64].hex()},
                            timestamp=None,
                        )
                    )

                    frame_offset += 24 + page_size

            db.commit()
        except Exception:
            pass

        return records

    def _recover_deleted_records(
        self, conn: sqlite3.Connection, artifact: Artifact, db: SessionLocal
    ) -> List[DeletedRecordCandidateResponse]:
        """Attempt to recover deleted records from free/unallocated pages.

        SQLite stores deleted records in:
        - Freelist pages (pages marked as free)
        - Free blocks within used pages (gaps left by deleted cells)

        This implementation scans freelist pages and attempts to parse
        cell content. Recovery is best-effort and results are marked
        as candidates requiring validation.
        """
        candidates: List[DeletedRecordCandidateResponse] = []

        try:
            cursor = conn.execute("PRAGMA freelist_count")
            freelist_count = int(cursor.fetchone()[0])

            if freelist_count == 0:
                return candidates

            page_size = self._get_page_size(conn)
            cursor = conn.execute("PRAGMA freelist")
            freelist_pages = [int(row[0]) for row in cursor.fetchall()]

            for page_no in freelist_pages[:50]:
                try:
                    db_path = self._prepare_working_copy()
                    offset = (page_no - 1) * page_size
                    with open(db_path, "rb") as f:
                        f.seek(offset)
                        page_data = f.read(page_size)

                    cell_count = 0
                    for offset_in_page in range(8, len(page_data) - 2, 2):
                        if offset_in_page + 2 > len(page_data):
                            break
                        if page_data[offset_in_page] != 0x00 and page_data[offset_in_page + 1] != 0x00:
                            cell_count += 1
                            if cell_count > 5:
                                break

                    if cell_count > 0:
                        candidate = DeletedRecordCandidate(
                            artifact_id=artifact.id,
                            table_name=None,
                            page_number=page_no,
                            cell_index=cell_count - 1,
                            record_data=json.dumps({"freelist_page": page_no, "cells_found": cell_count}, default=str),
                            recovery_method="freelist_scan",
                            confidence_score=0.3,
                            is_validated=False,
                            validation_notes="Recovered from freelist page - requires manual validation",
                        )
                        db.add(candidate)
                        candidates.append(
                            DeletedRecordCandidateResponse(
                                table_name=None,
                                page_number=page_no,
                                cell_index=cell_count - 1,
                                record_data={"freelist_page": page_no, "cells_found": cell_count},
                                recovery_method="freelist_scan",
                                confidence_score=0.3,
                                is_validated=False,
                                validation_notes="Recovered from freelist page - requires manual validation",
                            )
                        )
                except Exception:
                    continue

            db.commit()
        except Exception:
            pass

        return candidates