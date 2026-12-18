"""
Cerberus AI - Event Relationship Detector
Phase 6, Component 5

Read-only analysis of existing security events. This module does not create
tables, write events, connect agents, or perform enforcement.

A relationship is reported only when two distinct events:
1. fall within the configured time window, and
2. share at least two of these attributes:
   - source_agent
   - category
   - event_type

A reported relationship is a candidate for review, not proof of a common
cause, malicious activity, or an incident.
"""

from __future__ import annotations

from datetime import datetime
from itertools import combinations
from typing import Any, Optional

try:
    from engines.security_event_store import SecurityEventStore
except ModuleNotFoundError:
    from security_event_store import SecurityEventStore


class EventRelationshipDetectorError(Exception):
    """Base exception for event relationship detection errors."""


class EventRelationshipDetector:
    """Find explainable candidate relationships between stored events."""

    MAX_EVENTS_TO_ANALYSE = 200
    DEFAULT_WINDOW_MINUTES = 60
    MAX_WINDOW_MINUTES = 7 * 24 * 60
    MIN_SHARED_ATTRIBUTES = 2

    def __init__(
        self,
        store: Optional[SecurityEventStore] = None,
        database_path: Optional[str] = None,
    ) -> None:
        if store is not None and database_path is not None:
            raise EventRelationshipDetectorError(
                "Pass either store or database_path, not both."
            )
        self.store = (
            store
            if store is not None
            else SecurityEventStore(database_path=database_path)
        )

    @staticmethod
    def _parse_timestamp(value: Any, event_id: str) -> datetime:
        if not isinstance(value, str) or not value.strip():
            raise EventRelationshipDetectorError(
                f"Event {event_id} has no valid observed_at timestamp."
            )
        try:
            parsed = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
        except ValueError as exc:
            raise EventRelationshipDetectorError(
                f"Event {event_id} has an invalid observed_at timestamp."
            ) from exc
        if parsed.tzinfo is None or parsed.utcoffset() is None:
            raise EventRelationshipDetectorError(
                f"Event {event_id} timestamp must include a timezone."
            )
        return parsed

    @staticmethod
    def _validate_window(window_minutes: Any) -> int:
        if isinstance(window_minutes, bool) or not isinstance(window_minutes, int):
            raise EventRelationshipDetectorError(
                "window_minutes must be an integer."
            )
        if not 1 <= window_minutes <= EventRelationshipDetector.MAX_WINDOW_MINUTES:
            raise EventRelationshipDetectorError(
                "window_minutes must be between 1 and 10080."
            )
        return window_minutes

    @staticmethod
    def _shared_attributes(first: dict[str, Any], second: dict[str, Any]) -> list[str]:
        attributes = ("source_agent", "category", "event_type")
        return [
            key for key in attributes
            if first.get(key) is not None
            and second.get(key) is not None
            and str(first[key]).strip().upper() == str(second[key]).strip().upper()
        ]

    def detect_relationships(
        self,
        *,
        window_minutes: int = DEFAULT_WINDOW_MINUTES,
        limit: int = MAX_EVENTS_TO_ANALYSE,
        category: Optional[str] = None,
        source_agent: Optional[str] = None,
        severity: Optional[str] = None,
        start_at: Optional[str] = None,
        end_at: Optional[str] = None,
    ) -> dict[str, Any]:
        """
        Analyse up to 200 most recent matching events.

        Candidate pairs need at least two shared attributes and must be no
        farther apart than window_minutes. Results are sorted by time gap.
        """
        window_minutes = self._validate_window(window_minutes)
        if isinstance(limit, bool) or not isinstance(limit, int):
            raise EventRelationshipDetectorError("limit must be an integer.")
        if not 1 <= limit <= self.MAX_EVENTS_TO_ANALYSE:
            raise EventRelationshipDetectorError(
                f"limit must be between 1 and {self.MAX_EVENTS_TO_ANALYSE}."
            )

        try:
            events = self.store.search_events(
                limit=limit,
                category=category,
                source_agent=source_agent,
                severity=severity,
                start_at=start_at,
                end_at=end_at,
            )
        except Exception as exc:
            raise EventRelationshipDetectorError(
                f"Could not load events for relationship analysis: {exc}"
            ) from exc

        parsed_events = []
        seen_ids = set()
        for event in events:
            if not isinstance(event, dict):
                raise EventRelationshipDetectorError(
                    "The event store returned an invalid event record."
                )
            event_id = event.get("event_id")
            if not isinstance(event_id, str) or not event_id.strip():
                raise EventRelationshipDetectorError(
                    "An event record is missing its event_id."
                )
            if event_id in seen_ids:
                continue
            seen_ids.add(event_id)
            parsed_events.append(
                (event, self._parse_timestamp(event.get("observed_at"), event_id))
            )

        maximum_gap_seconds = window_minutes * 60
        relationships = []

        for (first, first_time), (second, second_time) in combinations(parsed_events, 2):
            gap_seconds = abs((first_time - second_time).total_seconds())
            if gap_seconds > maximum_gap_seconds:
                continue

            shared = self._shared_attributes(first, second)
            if len(shared) < self.MIN_SHARED_ATTRIBUTES:
                continue

            relationships.append({
                "relationship_type": "POTENTIAL_EVENT_CORRELATION",
                "review_status": "REQUIRES_REVIEW",
                "event_ids": [first["event_id"], second["event_id"]],
                "shared_attributes": shared,
                "shared_attribute_count": len(shared),
                "time_gap_seconds": int(gap_seconds),
                "time_window_minutes": window_minutes,
                "explanation": (
                    "These events share at least two recorded attributes "
                    "and occurred within the configured time window."
                ),
                "interpretation_limit": (
                    "This is a candidate relationship, not proof of common "
                    "cause, malicious activity, or an incident."
                ),
            })

        relationships.sort(
            key=lambda item: (
                item["time_gap_seconds"],
                item["event_ids"][0],
                item["event_ids"][1],
            )
        )

        return {
            "status": "SUCCESS",
            "events_analysed": len(parsed_events),
            "window_minutes": window_minutes,
            "minimum_shared_attributes": self.MIN_SHARED_ATTRIBUTES,
            "relationship_count": len(relationships),
            "relationships": relationships,
            "analysis_limit": self.MAX_EVENTS_TO_ANALYSE,
            "read_only": True,
        }


if __name__ == "__main__":
    detector = EventRelationshipDetector()
    result = detector.detect_relationships()
    print("Cerberus AI Event Relationship Detector")
    print("---------------------------------------")
    print(result)
