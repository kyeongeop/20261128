"""测试辅助函数。"""

from __future__ import annotations


def auth(analyst_id: int) -> dict[str, str]:
    return {"X-Analyst-Id": str(analyst_id)}


def create_analyst(client, username: str, display_name: str | None = None) -> int:
    response = client.post(
        "/analysts",
        json={"username": username, "display_name": display_name or username},
    )
    assert response.status_code == 201, response.text
    return response.json()["id"]


def create_case(client, owner_id: int, title: str = "事故 A") -> int:
    response = client.post(
        "/cases",
        json={"title": title, "description": "测试案件"},
        headers=auth(owner_id),
    )
    assert response.status_code == 201, response.text
    return response.json()["id"]


def sections(handover: dict) -> dict[str, list[dict]]:
    grouped: dict[str, list[dict]] = {}
    for entry in handover["entries"]:
        grouped.setdefault(entry["section"], []).append(entry)
    return grouped
