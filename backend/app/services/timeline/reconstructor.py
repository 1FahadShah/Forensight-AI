"""Forensic timeline and incident reconstruction service.

Reconstructs database activity chronologically using events from different
evidence sources. Provides timestamp normalization, event ordering, event
correlation, sequence analysis, and incident grouping capabilities.
"""

from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Set, Tuple
from sqlalchemy.orm import Session
from sqlalchemy import or_


class TimelineReconstructor:
    """Reconstructs database incident timelines from forensic evidence."""

    def normalize_timestamp(
        self, timestamp_input: Any
    ) -> Optional[datetime]:
        """Normalize a timestamp from various formats to UTC datetime.

        Handles:
        - ISO format strings
        - Python datetime objects
        - Database-native timestamps
        - String formats without timezone info (assumed UTC)

        Args:
            timestamp_input: Timestamp in various possible formats

        Returns:
            Normalized UTC datetime or None if parsing fails
        """
        if timestamp_input is None:
            return None

        if isinstance(timestamp_input, datetime):
            if timestamp_input.tzinfo is None:
                # Assume UTC if no timezone info
                return timestamp_input.replace(tzinfo=timezone.utc)
            return timestamp_input.astimezone(timezone.utc)

        # Try parsing as ISO string
        ts_str = str(timestamp_input)
        try:
            # Handle various ISO formats
            if "T" in ts_str:
                dt = datetime.fromisoformat(ts_str)
                if dt.tzinfo is None:
                    dt = dt.replace(tzinfo=timezone.utc)
                return dt.astimezone(timezone.utc)
            else:
                # Assume it's already in a parseable format
                dt = datetime.fromisoformat(ts_str)
                if dt.tzinfo is None:
                    dt = dt.replace(tzinfo=timezone.utc)
                return dt.astimezone(timezone.utc)
        except (ValueError, TypeError):
            return None