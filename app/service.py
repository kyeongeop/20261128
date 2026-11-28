from __future__ import annotations

import json
import sqlite3
from datetime import timedelta
from typing import Any

from app.analysis import (
    analyse_candidate,
    build_field_diffs,
    confidence_label,
    event_label,
)
from app.db import Database
from app.errors import ConflictError, NotFoundError
from app.timeutil import parse_timestamp, to_utc_iso, utc_iso, utc_now


RAW_SELECT = """
SELECT r.id, r.source_event_id, r.event_type, r.actor, r.occurred_at,
       r.occurred_at_utc, r.timezone, r.fields_json, r.ingested_at,
       s.id AS source_id,
       s.system_key AS source_key, s.display_name AS source_name,
       s.reliability AS source_reliability
FROM raw_events r
JOIN sources s ON s.id = r.source_id
"""


def _raw_record(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "id": row["id"],
        "source_event_id": row["source_event_id"],
        "source_id": row["source_id"],
        "source_key": row["source_key"],
        "source_name": row["source_name"],
        "source_reliability": row["source_reliability"],
        "event_type": row["event_type"],
        "actor": row["actor"],
        "occurred_at": row["occurred_at"],
        "occurred_at_utc": row["occurred_at_utc"],
        "timezone": row["timezone"],
        "fields": json.loads(row["fields_json"]),
        "ingested_at": row["ingested_at"],
    }


class TimelineService:
    def __init__(self, database: Database, window_seconds: int = 300):
        self.database = database
        self.window_seconds = window_seconds

    def ingest_event(self, payload: dict[str, Any]) -> dict[str, Any]:
        occurred_at_utc = to_utc_iso(payload["occurred_at"])
        ingested_at = utc_now()
        fields_json = json.dumps(
            payload.get("fields", {}), ensure_ascii=False, sort_keys=True
        )
        source_key = payload["source_key"].strip()
        source_name = payload["source_name"].strip()
        if not source_key or not source_name:
            raise ValueError("source_key and source_name must not be blank")

        with self.database.transaction() as connection:
            connection.execute(
                """
                INSERT INTO sources
                    (system_key, display_name, reliability, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(system_key) DO UPDATE SET
                    display_name = excluded.display_name,
                    reliability = excluded.reliability,
                    updated_at = excluded.updated_at
                """,
                (
                    source_key,
                    source_name,
                    payload["source_reliability"],
                    ingested_at,
                    ingested_at,
                ),
            )
            source_id = connection.execute(
                "SELECT id FROM sources WHERE system_key = ?", (source_key,)
            ).fetchone()["id"]
            try:
                cursor = connection.execute(
                    """
                    INSERT INTO raw_events
                        (source_id, source_event_id, event_type, actor,
                         occurred_at, occurred_at_utc, timezone, fields_json,
                         ingested_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        source_id,
                        payload["source_event_id"].strip(),
                        payload["event_type"].strip(),
                        payload["actor"].strip(),
                        payload["occurred_at"],
                        occurred_at_utc,
                        payload.get("timezone"),
                        fields_json,
                        ingested_at,
                    ),
                )
            except sqlite3.IntegrityError as exc:
                raise ConflictError(
                    "this source_event_id already exists for the source"
                ) from exc

            raw_event_id = cursor.lastrowid
            candidate_id = self._detect_candidate(
                connection, raw_event_id, occurred_at_utc
            )
            raw_row = connection.execute(
                RAW_SELECT + " WHERE r.id = ?", (raw_event_id,)
            ).fetchone()
            result = {
                "raw_event": _raw_record(raw_row),
                "candidate_id": candidate_id,
            }
            if candidate_id is not None:
                result["candidate"] = self._candidate_detail(
                    connection, candidate_id
                )
            return result

    def _detect_candidate(
        self,
        connection: sqlite3.Connection,
        raw_event_id: int,
        occurred_at_utc: str,
    ) -> int | None:
        current = connection.execute(
            RAW_SELECT + " WHERE r.id = ?", (raw_event_id,)
        ).fetchone()
        target = parse_timestamp(occurred_at_utc)
        lower = utc_iso(target - timedelta(seconds=self.window_seconds))
        upper = utc_iso(target + timedelta(seconds=self.window_seconds))
        nearby = connection.execute(
            RAW_SELECT
            + """
            WHERE r.actor = ? AND r.event_type = ? AND r.id <> ?
              AND s.id <> ?
              AND r.occurred_at_utc BETWEEN ? AND ?
              AND NOT EXISTS (
                  SELECT 1 FROM candidate_raw_events cre
                  WHERE cre.raw_event_id = r.id
              )
            ORDER BY r.occurred_at_utc, r.id
            """,
            (
                current["actor"],
                current["event_type"],
                raw_event_id,
                current["source_id"],
                lower,
                upper,
            ),
        ).fetchall()
        if not nearby:
            return None

        all_rows = sorted(
            [current, *nearby],
            key=lambda row: (row["occurred_at_utc"], row["id"]),
        )
        now = utc_now()
        cursor = connection.execute(
            """
            INSERT INTO event_candidates
                (event_type, actor, title, status, confidence,
                 confidence_label, time_delta_seconds, window_seconds,
                 field_diffs_json, confidence_json, created_at, updated_at)
            VALUES (?, ?, ?, 'pending', 0, 'low', 0, ?, '[]', '{}', ?, ?)
            """,
            (
                current["event_type"],
                current["actor"],
                f"{event_label(current['event_type'])} · {current['actor']}",
                self.window_seconds,
                now,
                now,
            ),
        )
        candidate_id = cursor.lastrowid
        for position, row in enumerate(all_rows):
            connection.execute(
                """
                INSERT INTO candidate_raw_events
                    (candidate_id, raw_event_id, position)
                VALUES (?, ?, ?)
                """,
                (candidate_id, row["id"], position),
            )
        self._refresh_candidate(connection, candidate_id)
        return candidate_id

    def _candidate_detail(
        self, connection: sqlite3.Connection, candidate_id: int
    ) -> dict[str, Any]:
        row = connection.execute(
            "SELECT * FROM event_candidates WHERE id = ?", (candidate_id,)
        ).fetchone()
        if row is None:
            raise NotFoundError(f"candidate {candidate_id} not found")
        sources = self._candidate_records(connection, candidate_id)
        detail = {
            "id": row["id"],
            "event_type": row["event_type"],
            "actor": row["actor"],
            "title": row["title"],
            "status": row["status"],
            "confidence": row["confidence"],
            "confidence_label": row["confidence_label"],
            "time_delta_seconds": row["time_delta_seconds"],
            "window_seconds": row["window_seconds"],
            "sources": sources,
            "field_diffs": json.loads(row["field_diffs_json"]),
            "confidence_factors": json.loads(row["confidence_json"]),
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
            "decided_at": row["decided_at"],
            "reviewer": row["reviewer"],
            "decision_note": row["decision_note"],
            "available_actions": (
                ["keep", "split", "unknown"] if row["status"] == "pending" else []
            ),
        }
        if not detail["field_diffs"]:
            detail["field_diffs"] = build_field_diffs(sources)
        return detail

    def get_candidate(self, candidate_id: int) -> dict[str, Any]:
        with self.database.connect() as connection:
            return self._candidate_detail(connection, candidate_id)

    def list_candidates(self, status: str | None = None) -> list[dict[str, Any]]:
        query = """
            SELECT id FROM event_candidates
            {where}
            ORDER BY CASE status WHEN 'pending' THEN 0 ELSE 1 END,
                     confidence DESC, id DESC
        """
        params: tuple[Any, ...] = ()
        where = ""
        if status:
            where = "WHERE status = ?"
            params = (status,)
        with self.database.connect() as connection:
            rows = connection.execute(
                query.format(where=where), params
            ).fetchall()
            return [
                self._candidate_detail(connection, row["id"]) for row in rows
            ]

    def _choose_canonical(
        self, records: list[dict[str, Any]]
    ) -> dict[str, Any]:
        return sorted(
            records,
            key=lambda item: (
                -float(item["source_reliability"]),
                item["occurred_at_utc"],
                item["id"],
            ),
        )[0]

    def _insert_timeline_event(
        self,
        connection: sqlite3.Connection,
        candidate: sqlite3.Row,
        records: list[dict[str, Any]],
        decision: str,
        status: str,
        confidence: float,
        now: str,
    ) -> int:
        canonical = self._choose_canonical(records)
        cursor = connection.execute(
            """
            INSERT INTO timeline_events
                (candidate_id, event_type, actor, title,
                 canonical_occurred_at_utc, canonical_raw_event_id,
                 confidence, confidence_label, status, decision, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                candidate["id"],
                candidate["event_type"],
                candidate["actor"],
                candidate["title"],
                canonical["occurred_at_utc"],
                canonical["id"],
                confidence,
                confidence_label(confidence),
                status,
                decision,
                now,
            ),
        )
        event_id = cursor.lastrowid
        for record in records:
            connection.execute(
                """
                INSERT INTO timeline_event_sources
                    (timeline_event_id, raw_event_id, is_canonical)
                VALUES (?, ?, ?)
                """,
                (
                    event_id,
                    record["id"],
                    1 if record["id"] == canonical["id"] else 0,
                ),
            )
        return event_id

    def decide(
        self,
        candidate_id: int,
        decision: str,
        reviewer: str,
        note: str = "",
    ) -> dict[str, Any]:
        if decision not in {"keep", "split", "unknown"}:
            raise ValueError("decision must be keep, split or unknown")
        reviewer = reviewer.strip()
        if not reviewer:
            raise ValueError("reviewer must not be blank")

        with self.database.transaction() as connection:
            candidate = connection.execute(
                "SELECT * FROM event_candidates WHERE id = ?", (candidate_id,)
            ).fetchone()
            if candidate is None:
                raise NotFoundError(f"candidate {candidate_id} not found")
            if candidate["status"] != "pending":
                raise ConflictError("candidate has already been reviewed")

            records = self._candidate_records(connection, candidate_id)
            now = utc_now()
            event_ids: list[int] = []
            if decision == "split":
                for record in records:
                    event_ids.append(
                        self._insert_timeline_event(
                            connection,
                            candidate,
                            [record],
                            decision="split",
                            status="single",
                            confidence=round(
                                float(record["source_reliability"]), 3
                            ),
                            now=now,
                        )
                    )
            else:
                event_ids.append(
                    self._insert_timeline_event(
                        connection,
                        candidate,
                        records,
                        decision=decision,
                        status="unknown" if decision == "unknown" else "merged",
                        confidence=candidate["confidence"],
                        now=now,
                    )
                )

            connection.execute(
                """
                UPDATE event_candidates
                SET status = ?, decided_at = ?, reviewer = ?, decision_note = ?,
                    updated_at = ?
                WHERE id = ?
                """,
                (decision, now, reviewer, note.strip(), now, candidate_id),
            )
            connection.execute(
                """
                INSERT INTO merge_decisions
                    (candidate_id, decision, reviewer, note, previous_status,
                     resulting_event_ids_json, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    candidate_id,
                    decision,
                    reviewer,
                    note.strip(),
                    "pending",
                    json.dumps(event_ids),
                    now,
                ),
            )
            return {
                "candidate": self._candidate_detail(connection, candidate_id),
                "timeline_events": [
                    self._timeline_event(connection, event_id)
                    for event_id in event_ids
                ],
            }

    def _candidate_records(
        self, connection: sqlite3.Connection, candidate_id: int
    ) -> list[dict[str, Any]]:
        rows = connection.execute(
            RAW_SELECT
            + """
            JOIN candidate_raw_events kre ON kre.raw_event_id = r.id
            WHERE kre.candidate_id = ?
            ORDER BY kre.position
            """,
            (candidate_id,),
        ).fetchall()
        return [_raw_record(row) for row in rows]

    def _refresh_candidate(
        self, connection: sqlite3.Connection, candidate_id: int
    ) -> None:
        records = self._candidate_records(connection, candidate_id)
        if len(records) < 2:
            return
        analysis = analyse_candidate(records, self.window_seconds)
        connection.execute(
            """
            UPDATE event_candidates
            SET confidence = ?, confidence_label = ?, time_delta_seconds = ?,
                field_diffs_json = ?, confidence_json = ?, updated_at = ?
            WHERE id = ?
            """,
            (
                analysis["confidence"],
                analysis["confidence_label"],
                analysis["time_delta_seconds"],
                json.dumps(analysis["field_diffs"], ensure_ascii=False),
                json.dumps(analysis["confidence_factors"], ensure_ascii=False),
                utc_now(),
                candidate_id,
            ),
        )

    def _timeline_event(
        self, connection: sqlite3.Connection, event_id: int
    ) -> dict[str, Any]:
        row = connection.execute(
            """
            SELECT te.*, ec.window_seconds, ec.reviewer, ec.decision_note,
                   ec.decided_at
            FROM timeline_events te
            JOIN event_candidates ec ON ec.id = te.candidate_id
            WHERE te.id = ?
            """,
            (event_id,),
        ).fetchone()
        if row is None:
            raise NotFoundError(f"timeline event {event_id} not found")
        source_rows = connection.execute(
            RAW_SELECT
            + """
            JOIN timeline_event_sources tes ON tes.raw_event_id = r.id
            WHERE tes.timeline_event_id = ?
            ORDER BY tes.is_canonical DESC, r.occurred_at_utc, r.id
            """,
            (event_id,),
        ).fetchall()
        return {
            "id": row["id"],
            "candidate_id": row["candidate_id"],
            "event_type": row["event_type"],
            "actor": row["actor"],
            "title": row["title"],
            "canonical_occurred_at_utc": row["canonical_occurred_at_utc"],
            "canonical_raw_event_id": row["canonical_raw_event_id"],
            "confidence": row["confidence"],
            "confidence_label": row["confidence_label"],
            "status": row["status"],
            "decision": row["decision"],
            "created_at": row["created_at"],
            "reviewer": row["reviewer"],
            "decision_note": row["decision_note"],
            "decided_at": row["decided_at"],
            "sources": [_raw_record(source) for source in source_rows],
        }

    def list_timeline(self) -> list[dict[str, Any]]:
        with self.database.connect() as connection:
            rows = connection.execute(
                """
                SELECT id FROM timeline_events
                ORDER BY canonical_occurred_at_utc ASC, id ASC
                """
            ).fetchall()
            return [self._timeline_event(connection, row["id"]) for row in rows]

    def list_raw_events(self) -> list[dict[str, Any]]:
        with self.database.connect() as connection:
            rows = connection.execute(
                RAW_SELECT + " ORDER BY r.occurred_at_utc DESC, r.id DESC"
            ).fetchall()
            return [_raw_record(row) for row in rows]

    def list_decisions(self) -> list[dict[str, Any]]:
        with self.database.connect() as connection:
            rows = connection.execute(
                "SELECT * FROM merge_decisions ORDER BY id ASC"
            ).fetchall()
            return [
                {
                    "id": row["id"],
                    "candidate_id": row["candidate_id"],
                    "decision": row["decision"],
                    "reviewer": row["reviewer"],
                    "note": row["note"],
                    "previous_status": row["previous_status"],
                    "resulting_event_ids": json.loads(
                        row["resulting_event_ids_json"]
                    ),
                    "created_at": row["created_at"],
                }
                for row in rows
            ]

    def stats(self) -> dict[str, int]:
        with self.database.connect() as connection:
            counts = connection.execute(
                """
                SELECT
                    (SELECT COUNT(*) FROM raw_events) AS raw_events,
                    (SELECT COUNT(*) FROM sources) AS sources,
                    (SELECT COUNT(*) FROM event_candidates
                     WHERE status = 'pending') AS pending_candidates,
                    (SELECT COUNT(*) FROM event_candidates) AS candidates,
                    (SELECT COUNT(*) FROM timeline_events) AS timeline_events,
                    (SELECT COUNT(*) FROM merge_decisions) AS decisions
                """
            ).fetchone()
            return {key: counts[key] for key in counts.keys()}
