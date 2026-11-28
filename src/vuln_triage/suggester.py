"""Deterministic owner-suggestion engine.

Signals combined for every active person:

* package maintenance (recency-weighted)
* repository maintenance (recency-weighted)
* owning-team membership
* familiarity with equivalent duplicate cases
* penalty for being part of repeated hand-offs ("bounces")
"""

from __future__ import annotations

import math
import sqlite3
from dataclasses import dataclass, field
from datetime import UTC, datetime

from . import config


def _parse_ts(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def recency_weight(touched_at: str, now: datetime) -> float:
    """Exponential decay; 1.0 today, 0.5 one half-life ago."""
    age_days = (now - _parse_ts(touched_at)).total_seconds() / 86400.0
    return math.pow(0.5, max(age_days, 0.0) / config.MAINTENANCE_HALF_LIFE_DAYS)


@dataclass
class CandidateScore:
    username: str
    display_name: str
    team_name: str
    package_maintenance: float = 0.0
    repo_maintenance: float = 0.0
    team_match: float = 0.0
    case_familiarity: float = 0.0
    bounce_penalty: float = 0.0
    signals: list[str] = field(default_factory=list)

    @property
    def total(self) -> float:
        return round(
            self.package_maintenance
            + self.repo_maintenance
            + self.team_match
            + self.case_familiarity
            - self.bounce_penalty,
            4,
        )


def suggest_owner(
    conn: sqlite3.Connection,
    external_key: str,
    now: datetime | None = None,
) -> dict:
    """Return a primary suggestion, alternatives and full reasoning."""
    now = now or datetime.now(UTC)
    vuln = conn.execute(
        "SELECT * FROM vulnerabilities WHERE external_key = ?", (external_key,)
    ).fetchone()
    if vuln is None:
        raise KeyError(external_key)

    override_row = _get_override(conn, vuln["id"])
    override = dict(override_row) if override_row is not None else None
    package = _get_package(conn, vuln["package_name"])
    repo_id = package["repository_id"] if package else _repo_id_by_name(
        conn, vuln["repository_name"]
    )
    owner_team_id = package["owner_team_id"] if package else None

    candidates = {
        row["username"]: CandidateScore(
            username=row["username"],
            display_name=row["display_name"],
            team_name=row["team_name"],
        )
        for row in conn.execute(
            "SELECT p.username, p.display_name, t.name AS team_name"
            " FROM people p JOIN teams t ON t.id = p.team_id"
            " WHERE p.active = 1"
        )
    }

    _score_maintenance(conn, candidates, package["id"] if package else None, repo_id, now)
    _score_team(candidates, conn, owner_team_id)
    _score_case_history(conn, candidates, vuln)

    ranked = sorted(
        candidates.values(), key=lambda item: (-item.total, item.username)
    )
    primary = ranked[0] if ranked and ranked[0].total > 0 else None
    alternatives = ranked[1 : 1 + config.MAX_ALTERNATIVES]

    return {
        "vulnerability_external_key": external_key,
        "dedup_key": vuln["dedup_key"],
        "manual_override": override,
        "suggested_owner": override["owner"] if override else (
            primary.username if primary else None
        ),
        "source": "manual_override" if override else "auto",
        "reason": _build_reason(override, primary, vuln, package),
        "candidates": [_candidate_payload(item) for item in ranked],
        "alternatives": [
            {
                "username": item.username,
                "display_name": item.display_name,
                "score": item.total,
                "reason": "; ".join(item.signals[:2]) or "Fallback candidate",
            }
            for item in alternatives
        ],
    }


def _get_override(conn: sqlite3.Connection, vuln_id: int) -> sqlite3.Row | None:
    return conn.execute(
        "SELECT owner, reason, set_by, set_at FROM owner_overrides"
        " WHERE vulnerability_id = ?",
        (vuln_id,),
    ).fetchone()


def _get_package(conn: sqlite3.Connection, package_name: str | None) -> sqlite3.Row | None:
    if not package_name:
        return None
    return conn.execute(
        "SELECT * FROM packages WHERE name = ?", (package_name,)
    ).fetchone()


def _repo_id_by_name(conn: sqlite3.Connection, repo_name: str | None) -> int | None:
    if not repo_name:
        return None
    row = conn.execute(
        "SELECT id FROM repositories WHERE name = ?", (repo_name,)
    ).fetchone()
    return row["id"] if row else None


def _score_maintenance(
    conn: sqlite3.Connection,
    candidates: dict[str, CandidateScore],
    package_id: int | None,
    repo_id: int | None,
    now: datetime,
) -> None:
    rows = conn.execute(
        "SELECT p.username AS username, m.package_id AS package_id,"
        " m.repository_id AS repository_id, m.touched_at AS touched_at"
        " FROM maintenance_events m JOIN people p ON p.id = m.person_id"
        " WHERE p.active = 1"
    ).fetchall()
    for row in rows:
        score = candidates.get(row["username"])
        if score is None:
            continue
        weight = recency_weight(row["touched_at"], now)
        if package_id is not None and row["package_id"] == package_id:
            score.package_maintenance += config.WEIGHT_PACKAGE_MAINTENANCE * weight
        elif repo_id is not None and row["repository_id"] == repo_id:
            score.repo_maintenance += config.WEIGHT_REPO_MAINTENANCE * weight
    for score in candidates.values():
        if score.package_maintenance > 0:
            score.signals.append(
                f"package maintenance {score.package_maintenance:.2f}"
            )
        if score.repo_maintenance > 0:
            score.signals.append(
                f"repository maintenance {score.repo_maintenance:.2f}"
            )


def _score_team(
    candidates: dict[str, CandidateScore],
    conn: sqlite3.Connection,
    owner_team_id: int | None,
) -> None:
    if owner_team_id is None:
        return
    team_name = conn.execute(
        "SELECT name FROM teams WHERE id = ?", (owner_team_id,)
    ).fetchone()["name"]
    rows = conn.execute(
        "SELECT p.username FROM people p WHERE p.team_id = ? AND p.active = 1",
        (owner_team_id,),
    ).fetchall()
    for row in rows:
        score = candidates[row["username"]]
        score.team_match = config.WEIGHT_TEAM_MATCH
        score.signals.append(f"member of owning team {team_name}")


def _score_case_history(
    conn: sqlite3.Connection,
    candidates: dict[str, CandidateScore],
    vuln: sqlite3.Row,
) -> None:
    rows = conn.execute(
        "SELECT a.assignee AS assignee, a.assigned_at AS assigned_at"
        " FROM assignments a JOIN vulnerabilities v ON v.id = a.vulnerability_id"
        " WHERE v.dedup_key = ?"
        " ORDER BY a.assigned_at",
        (vuln["dedup_key"],),
    ).fetchall()
    per_person: dict[str, list[str]] = {}
    ordered: list[str] = []
    for row in rows:
        per_person.setdefault(row["assignee"], []).append(row["assigned_at"])
        ordered.append(row["assignee"])
    # A bounce is a hand-off between two different people; repeated ping-pong
    # between the same pair is what makes duplicate tickets noisy.
    bounce_counts: dict[str, int] = {}
    for previous, current in zip(ordered, ordered[1:]):
        if previous != current:
            bounce_counts[previous] = bounce_counts.get(previous, 0) + 1
            bounce_counts[current] = bounce_counts.get(current, 0) + 1
    for username, events in per_person.items():
        score = candidates.get(username)
        if score is None:  # inactive people keep history but cannot be suggested
            continue
        score.case_familiarity = config.WEIGHT_CASE_FAMILIARITY * len(events)
        score.signals.append(
            f"handled {len(events)} equivalent case(s)"
        )
        bounces = bounce_counts.get(username, 0)
        if bounces:
            score.bounce_penalty = config.PENALTY_BOUNCE * bounces
            score.signals.append(
                f"{bounces} re-assignment bounce(s) on duplicate cases"
            )


def _candidate_payload(item: CandidateScore) -> dict:
    return {
        "username": item.username,
        "display_name": item.display_name,
        "team": item.team_name,
        "score": item.total,
        "score_breakdown": {
            "package_maintenance": round(item.package_maintenance, 4),
            "repo_maintenance": round(item.repo_maintenance, 4),
            "team_match": item.team_match,
            "case_familiarity": item.case_familiarity,
            "bounce_penalty": -item.bounce_penalty,
        },
        "signals": item.signals,
    }


def _build_reason(
    override: sqlite3.Row | None,
    primary: CandidateScore | None,
    vuln: sqlite3.Row,
    package: sqlite3.Row | None,
) -> str:
    if override is not None:
        return (
            f"Pinned by manual override from {override['set_by']}"
            f" ({override['reason'] or 'no reason given'}); re-imports keep this owner."
        )
    if primary is None:
        return (
            "No active maintainer matches this package or repository;"
            " route to the security on-call team for manual triage."
        )
    package_name = package["name"] if package else (vuln["package_name"] or "unknown package")
    return (
        f"Top-scored active engineer for {package_name}: "
        + ("; ".join(primary.signals) if primary.signals else "fallback ranking")
        + f" (total score {primary.total:.2f})."
    )
