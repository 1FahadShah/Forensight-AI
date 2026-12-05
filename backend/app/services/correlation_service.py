"""Evidence correlation service for Module 5.

Builds and queries the entity-relationship graph connecting:
User -> Account -> Session -> SQL Query -> Table -> Record -> Event -> Finding -> Incident -> Evidence

Supports investigation pivoting: given any entity, traverse related entities
to answer forensic questions about the incident.
"""

import json
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Set, Tuple
from sqlalchemy.orm import Session
from sqlalchemy import or_

from app.db.models import (
    Case,
    Evidence,
    CorrelationEntity,
    CorrelationRelationship,
    Artifact,
    ExtractedRecord,
    WALRecord,
    DeletedRecordCandidate,
)
from app.models.correlation import (
    EntityCreate,
    EntityResponse,
    RelationshipCreate,
    RelationshipResponse,
    CorrelationPath,
    InvestigationPivot,
    CorrelationResponse,
)


class CorrelationService:
    """Manages the evidence correlation graph for a case."""

    def __init__(self, db: Session, case_id: str):
        self.db = db
        self.case_id = case_id

    def _generate_entity_id(self, entity_type: str) -> str:
        """Generate human-readable entity ID (e.g. U-001, S-001, Q-001)."""
        prefixes = {
            "user": "U",
            "account": "AC",
            "session": "S",
            "query": "Q",
            "table": "T",
            "record": "R",
            "event": "E",
            "finding": "F",
            "incident": "I",
            "evidence": "EV",
        }
        prefix = prefixes.get(entity_type, "X")
        existing = (
            self.db.query(CorrelationEntity)
            .filter(CorrelationEntity.case_id == self.case_id)
            .filter(CorrelationEntity.entity_id.like(f"{prefix}-%"))
            .all()
        )
        numbers = []
        for e in existing:
            try:
                num = int(e.entity_id.split("-")[1])
                numbers.append(num)
            except (ValueError, IndexError):
                pass
        next_num = max(numbers) + 1 if numbers else 1
        return f"{prefix}-{next_num:03d}"

    def create_entity(
        self,
        entity_type: str,
        name: str,
        properties: Optional[Dict[str, Any]] = None,
    ) -> CorrelationEntity:
        """Create a new correlation entity."""
        entity = CorrelationEntity(
            entity_id=self._generate_entity_id(entity_type),
            case_id=self.case_id,
            entity_type=entity_type,
            name=name,
            properties=json.dumps(properties or {}),
        )
        self.db.add(entity)
        self.db.commit()
        self.db.refresh(entity)
        return entity

    def get_entity(self, entity_id: str) -> Optional[CorrelationEntity]:
        return (
            self.db.query(CorrelationEntity)
            .filter(
                CorrelationEntity.case_id == self.case_id,
                CorrelationEntity.id == entity_id,
            )
            .first()
        )

    def get_entity_by_display_id(self, display_id: str) -> Optional[CorrelationEntity]:
        return (
            self.db.query(CorrelationEntity)
            .filter(
                CorrelationEntity.case_id == self.case_id,
                CorrelationEntity.entity_id == display_id,
            )
            .first()
        )

    def list_entities(
        self, entity_type: Optional[str] = None
    ) -> List[CorrelationEntity]:
        query = self.db.query(CorrelationEntity).filter(
            CorrelationEntity.case_id == self.case_id
        )
        if entity_type:
            query = query.filter(CorrelationEntity.entity_type == entity_type)
        return query.all()

    def create_relationship(
        self,
        source_entity_id: str,
        target_entity_id: str,
        relationship_type: str,
        evidence_source: Optional[str] = None,
        confidence: float = 1.0,
        properties: Optional[Dict[str, Any]] = None,
    ) -> CorrelationRelationship:
        """Create a relationship between two entities."""
        rel = CorrelationRelationship(
            case_id=self.case_id,
            source_entity_id=source_entity_id,
            target_entity_id=target_entity_id,
            relationship_type=relationship_type,
            evidence_source=evidence_source,
            confidence=confidence,
            properties=json.dumps(properties or {}),
        )
        self.db.add(rel)
        self.db.commit()
        self.db.refresh(rel)
        return rel

    def get_relationships_for_entity(
        self, entity_id: str, direction: str = "both"
    ) -> List[CorrelationRelationship]:
        """Get relationships involving an entity.

        direction: 'outgoing', 'incoming', or 'both'
        """
        if direction == "outgoing":
            return (
                self.db.query(CorrelationRelationship)
                .filter(
                    CorrelationRelationship.case_id == self.case_id,
                    CorrelationRelationship.source_entity_id == entity_id,
                )
                .all()
            )
        elif direction == "incoming":
            return (
                self.db.query(CorrelationRelationship)
                .filter(
                    CorrelationRelationship.case_id == self.case_id,
                    CorrelationRelationship.target_entity_id == entity_id,
                )
                .all()
            )
        else:
            return (
                self.db.query(CorrelationRelationship)
                .filter(
                    CorrelationRelationship.case_id == self.case_id,
                    or_(
                        CorrelationRelationship.source_entity_id == entity_id,
                        CorrelationRelationship.target_entity_id == entity_id,
                    ),
                )
                .all()
            )

    def list_relationships(self) -> List[CorrelationRelationship]:
        return (
            self.db.query(CorrelationRelationship)
            .filter(CorrelationRelationship.case_id == self.case_id)
            .all()
        )

    def correlate_evidence(self, evidence_id: str) -> Dict[str, Any]:
        """Auto-generate entities and relationships from a SQLite evidence file's
        extracted records and WAL records."""
        evidence = (
            self.db.query(Evidence).filter(Evidence.id == evidence_id).first()
        )
        if not evidence:
            raise ValueError(f"Evidence {evidence_id} not found")

        created_entities: List[CorrelationEntity] = []
        created_relationships: List[CorrelationRelationship] = []

        records = (
            self.db.query(ExtractedRecord)
            .join(Artifact)
            .filter(Artifact.evidence_id == evidence_id)
            .all()
        )

        wal_records = (
            self.db.query(WALRecord)
            .join(Artifact)
            .filter(Artifact.evidence_id == evidence_id)
            .all()
        )

        entity_cache: Dict[Tuple[str, str], CorrelationEntity] = {}

        def get_or_create_entity(
            entity_type: str, name: str, properties: Optional[Dict[str, Any]] = None
        ) -> CorrelationEntity:
            cache_key = (entity_type, name)
            if cache_key in entity_cache:
                return entity_cache[cache_key]
            existing = (
                self.db.query(CorrelationEntity)
                .filter(
                    CorrelationEntity.case_id == self.case_id,
                    CorrelationEntity.entity_type == entity_type,
                    CorrelationEntity.name == name,
                )
                .first()
            )
            if existing:
                entity_cache[cache_key] = existing
                return existing
            entity = self.create_entity(entity_type, name, properties)
            entity_cache[cache_key] = entity
            created_entities.append(entity)
            return entity

        def add_relationship(
            source: CorrelationEntity,
            target: CorrelationEntity,
            rel_type: str,
            evidence_source: Optional[str] = None,
            confidence: float = 1.0,
        ) -> None:
            existing = (
                self.db.query(CorrelationRelationship)
                .filter(
                    CorrelationRelationship.case_id == self.case_id,
                    CorrelationRelationship.source_entity_id == source.id,
                    CorrelationRelationship.target_entity_id == target.id,
                    CorrelationRelationship.relationship_type == rel_type,
                )
                .first()
            )
            if not existing:
                rel = self.create_relationship(
                    source.id, target.id, rel_type, evidence_source, confidence
                )
                created_relationships.append(rel)

        evidence_entity = get_or_create_entity(
            "evidence",
            evidence.original_filename,
            {"evidence_id": evidence.evidence_id, "type": evidence.evidence_type},
        )

        # Process records: user -> table -> record
        for rec in records:
            rec_data = json.loads(rec.record_data) if rec.record_data else {}
            table_name = rec.table_name
            user_name = rec_data.get("user", "unknown_user")

            table_entity = get_or_create_entity(
                "table", table_name, {"evidence_id": evidence_id}
            )

            record_entity = get_or_create_entity(
                "record",
                f"{table_name}:{rec.row_id}",
                {
                    "table": table_name,
                    "row_id": rec.row_id,
                    "data": rec_data,
                },
            )

            user_entity = get_or_create_entity(
                "user", user_name, {"evidence_id": evidence_id}
            )

            add_relationship(evidence_entity, table_entity, "contains", evidence.evidence_id)
            add_relationship(table_entity, record_entity, "contains", evidence.evidence_id)
            add_relationship(user_entity, table_entity, "accessed", evidence.evidence_id)
            add_relationship(user_entity, record_entity, "accessed", evidence.evidence_id)

        # Process WAL records: events
        for wal in wal_records:
            event_name = f"WAL_frame_{wal.frame_number}" if wal.frame_number else "WAL_event"
            event_entity = get_or_create_entity(
                "event",
                event_name,
                {
                    "frame_number": wal.frame_number,
                    "page_number": wal.page_number,
                    "record_type": wal.record_type,
                    "table": wal.table_name,
                },
            )

            if wal.table_name:
                table_entity = get_or_create_entity(
                    "table", wal.table_name, {"evidence_id": evidence_id}
                )
                add_relationship(event_entity, table_entity, "affects", evidence.evidence_id)

            add_relationship(evidence_entity, event_entity, "generates", evidence.evidence_id)

        self.db.commit()

        return {
            "evidence_id": evidence_id,
            "entities_created": len(created_entities),
            "relationships_created": len(created_relationships),
            "entities": [e.entity_id for e in created_entities],
        }

    def pivot_from_entity(
        self, entity_id: str, max_depth: int = 2
    ) -> InvestigationPivot:
        """Traverse the correlation graph from an entity to find related entities.

        Returns all entities reachable within max_depth hops, with the
        relationships connecting them.
        """
        root = self.get_entity(entity_id)
        if not root:
            raise ValueError(f"Entity {entity_id} not found")

        visited: Set[str] = {root.id}
        current_level: List[CorrelationEntity] = [root]
        all_entities: List[CorrelationEntity] = [root]
        all_relationships: List[CorrelationRelationship] = []

        for depth in range(1, max_depth + 1):
            next_level: List[CorrelationEntity] = []
            for entity in current_level:
                rels = self.get_relationships_for_entity(entity.id, direction="both")
                for rel in rels:
                    all_relationships.append(rel)
                    neighbor_id = (
                        rel.target_entity_id
                        if rel.source_entity_id == entity.id
                        else rel.source_entity_id
                    )
                    if neighbor_id not in visited:
                        neighbor = self.get_entity(neighbor_id)
                        if neighbor:
                            visited.add(neighbor_id)
                            next_level.append(neighbor)
                            all_entities.append(neighbor)
            current_level = next_level
            if not current_level:
                break

        return InvestigationPivot(
            root_entity=EntityResponse.model_validate(root),
            related_entities=[
                EntityResponse.model_validate(e) for e in all_entities if e.id != root.id
            ],
            relationships=[
                RelationshipResponse.model_validate(r) for r in all_relationships
            ],
            depth=max_depth,
        )

    def get_correlation_summary(self) -> CorrelationResponse:
        """Get overall correlation statistics for the case."""
        entities = self.list_entities()
        relationships = self.list_relationships()

        evidence_entities = [e for e in entities if e.entity_type == "evidence"]
        finding_entities = [e for e in entities if e.entity_type == "finding"]
        incident_entities = [e for e in entities if e.entity_type == "incident"]

        paths: List[CorrelationPath] = []
        for ev in evidence_entities:
            for inc in incident_entities:
                path_entities = [ev]
                path_rels = []

                ev_rels = self.get_relationships_for_entity(ev.id, direction="outgoing")
                for rel in ev_rels:
                    target = self.get_entity(rel.target_entity_id)
                    if target and target.entity_type in ("finding", "incident"):
                        path_entities.append(target)
                        path_rels.append(rel)
                        break

                if path_rels:
                    paths.append(
                        CorrelationPath(
                            path_id=str(uuid.uuid4()),
                            entities=[
                                EntityResponse.model_validate(e) for e in path_entities
                            ],
                            relationships=[
                                RelationshipResponse.model_validate(r) for r in path_rels
                            ],
                            total_confidence=min(
                                [r.confidence for r in path_rels] or [1.0]
                            ),
                            description=f"Evidence {ev.entity_id} supports {path_entities[-1].entity_type} {path_entities[-1].entity_id}",
                        )
                    )

    def generate_investigation_pivot(
        self,
        db: Session,
        start_entity_id: str,
        entity_type: str,
        max_depth: int = 3,
    ) -> Dict[str, Any]:
        """Generate an investigation pivot report starting from a given entity.

        Traverses the correlation graph up to max_depth levels to discover
        related entities and relationships, supporting forensic investigators
        to pivot from any known entity to discover the full scope of connections.

        Args:
            db: Database session
            start_entity_id: ID of the entity to start the pivot from
            entity_type: Type of the starting entity (e.g., 'user', 'evidence', 'finding')
            max_depth: Maximum traversal depth (default: 3)

        Returns:
            Dictionary containing the pivot analysis with connected entities,
            relationships, and path analysis.
        """
        from app.db.models import CorrelationEntity, CorrelationRelationship

        # Find the starting entity
        start_entity = (
            db.query(CorrelationEntity)
            .filter(CorrelationEntity.id == start_entity_id)
            .first()
        )

        if not start_entity:
            raise ValueError(f"Entity {start_entity_id} not found")

        # Build traversal graph BFS up to max_depth
        visited: Set[str] = {start_entity_id}
        queue: List[Tuple[str, int]] = [(start_entity_id, 0)]
        discovered_entities: Dict[str, Dict[str, Any]] = {
            start_entity_id: {
                "entity": start_entity.to_dict()
                if hasattr(start_entity, "to_dict")
                else {"id": start_entity.id, "type": start_entity.entity_type},
                "connections": [],
            }
        }

        while queue:
            current_id, depth = queue.pop(0)

            if depth >= max_depth:
                continue

            # Find outgoing relationships
            outgoing_relationships = (
                db.query(CorrelationRelationship)
                .filter(
                    or_(
                        CorrelationRelationship.source_entity_id == current_id,
                        CorrelationRelationship.target_entity_id == current_id,
                    )
                )
                .all()
            )

            for rel in outgoing_relationships:
                # Determine the connected entity ID
                if rel.source_entity_id == current_id:
                    connected_id = rel.target_entity_id
                else:
                    connected_id = rel.source_entity_id

                if connected_id in visited:
                    continue

                visited.add(connected_id)
                depth_next = depth + 1

                # Get or create the connected entity entry
                if connected_id not in discovered_entities:
                    connected_entity = (
                        db.query(CorrelationEntity)
                        .filter(CorrelationEntity.id == connected_id)
                        .first()
                    )
                    if connected_entity:
                        discovered_entities[connected_id] = {
                            "entity": (
                                connected_entity.to_dict()
                                if hasattr(connected_entity, "to_dict")
                                else {"id": connected_entity.id, "type": connected_entity.entity_type}
                            ),
                            "connections": [],
                        }
                        queue.append((connected_id, depth_next))

                # Add the relationship to the current entity's connections
                connection_entry = {
                    "relationship_id": rel.id,
                    "relationship_type": rel.relationship_type,
                    "connected_entity_id": connected_id,
                }

                # Add to current entity's connections
                if current_id in discovered_entities:
                    discovered_entities[current_id]["connections"].append(connection_entry)

                # Add reverse connection to the connected entity
                if connected_id in discovered_entities:
                    reverse_connection = {
                        "relationship_id": rel.id,
                        "relationship_type": rel.relationship_type,
                        "connected_entity_id": current_id,
                    }
                    discovered_entities[connected_id]["connections"].append(reverse_connection)

        # Build the report
        report: Dict[str, Any] = {
            "start_entity_id": start_entity_id,
            "start_entity_type": start_entity.entity_type if start_entity else "unknown",
            "max_depth": max_depth,
            "total_discovered_entities": len(discovered_entities),
            "entities": discovered_entities,
            "analysis_summary": f"Pivot from {start_entity_id} explored {max_depth} levels, discovering {len(discovered_entities)} entities",
        }

        return report