"""End-to-end tests for multi-alias case merge / split."""
from tests.conftest import make_case


def build_duplicate_cases(client):
    """Two cases for the same bug under different database IDs, linked
    transitively: case1 {CVE, GHSA}, case2 {GHSA, CNVD}."""
    case1 = make_case(
        client,
        title="OpenSSL buffer overflow",
        assignee="alice",
        aliases=[
            {"alias": "CVE-2024-0001", "source": "NVD"},
            {"alias": "GHSA-aaaa-bbbb", "source": "GitHub"},
        ],
        observations=[
            {
                "source": "NVD",
                "description": "Buffer overflow in OpenSSL handshake parsing.",
                "evidence": [{"type": "cwe", "value": "CWE-120"}],
            }
        ],
    )
    case2 = make_case(
        client,
        title="TLS handshake crash",
        assignee="bob",
        aliases=[
            {"alias": "GHSA-aaaa-bbbb", "source": "GitHub"},
            {"alias": "CNVD-2024-99999", "source": "CNVD"},
        ],
        observations=[
            {
                "source": "CNVD",
                "description": "Buffer overflow in OpenSSL handshake parsing "
                "leading to remote crash.",
                "evidence": [{"type": "poc", "value": "https://example/poc"}],
            }
        ],
    )
    return case1, case2


def test_alias_propagation_groups_transitive_duplicates(client):
    case1, case2 = build_duplicate_cases(client)
    make_case(  # unrelated case, no shared alias
        client, "Unrelated XSS", "carol",
        [{"alias": "CVE-2024-2222", "source": "NVD"}], [],
    )

    groups = client.get("/merge-candidates").json()["groups"]
    assert len(groups) == 1
    group = groups[0]
    assert group["case_ids"] == [case1["id"], case2["id"]]
    propagated = {a["alias"] for a in group["aliases"]}
    assert propagated == {"CVE-2024-0001", "GHSA-aaaa-bbbb", "CNVD-2024-99999"}


def test_merge_preview_shows_source_descriptions_evidence_and_diff(client):
    case1, case2 = build_duplicate_cases(client)

    preview = client.get(
        "/merge-preview", params={"case_ids": f"{case1['id']},{case2['id']}"}
    ).json()

    sources = {
        (c["case_id"], o["source"]): o
        for c in preview["cases"]
        for o in c["observations"]
    }
    assert (case1["id"], "NVD") in sources
    assert (case2["id"], "CNVD") in sources
    assert sources[(case2["id"], "CNVD")]["evidence"] == [
        {"type": "poc", "value": "https://example/poc"}
    ]

    diffs = preview["description_diffs"]
    assert len(diffs) == 1
    joined = "\n".join(diffs[0]["unified_diff"])
    assert "leading to remote crash." in joined  # added line from CNVD desc


def test_merge_requires_human_confirmation(client):
    case1, case2 = build_duplicate_cases(client)
    proposal = client.post(
        "/merges",
        json={
            "primary_case_id": case1["id"],
            "case_ids": [case2["id"]],
            "reason": "same root cause",
            "created_by": "triage-bot",
        },
    ).json()
    assert proposal["status"] == "pending"

    # Not merged before a human confirms.
    assert client.get(f"/cases/{case2['id']}").json()["status"] == "open"

    result = client.post(
        f"/merges/{proposal['id']}/confirm", json={"decided_by": "dave"}
    ).json()
    assert result["merged_case_ids"] == [case2["id"]]

    merged = client.get(f"/cases/{case2['id']}").json()
    assert merged["status"] == "merged"
    assert merged["merged_into"] == case1["id"]
    assert merged["assignee"] == "alice"  # dedup dispatch to primary owner

    primary = client.get(f"/cases/{case1['id']}").json()
    assert [c["id"] for c in primary["merged_cases"]] == [case2["id"]]

    # Confirming twice is rejected.
    again = client.post(
        f"/merges/{proposal['id']}/confirm", json={"decided_by": "dave"}
    )
    assert again.status_code == 409


def test_split_restores_each_cases_comments_and_assignee(client):
    case1, case2 = build_duplicate_cases(client)
    client.post(
        f"/cases/{case1['id']}/comments",
        json={"author": "alice", "body": "patch ready"},
    )
    client.post(
        f"/cases/{case2['id']}/comments",
        json={"author": "bob", "body": "reproduced on 3.2"},
    )

    proposal = client.post(
        "/merges",
        json={
            "primary_case_id": case1["id"],
            "case_ids": [case2["id"]],
            "reason": "dup",
            "created_by": "triage-bot",
        },
    ).json()
    client.post(f"/merges/{proposal['id']}/confirm", json={"decided_by": "dave"})

    # While merged, the primary view aggregates member comments.
    primary = client.get(f"/cases/{case1['id']}").json()
    member_comments = primary["merged_cases"][0]["comments"]
    assert [c["body"] for c in member_comments] == ["reproduced on 3.2"]

    split = client.post(
        f"/cases/{case1['id']}/split", json={"split_by": "dave"}
    ).json()
    assert split["restored_case_ids"] == [case2["id"]]

    restored = client.get(f"/cases/{case2['id']}").json()
    assert restored["status"] == "open"
    assert restored["merged_into"] is None
    assert restored["assignee"] == "bob"  # original owner restored
    assert [c["body"] for c in restored["comments"]] == ["reproduced on 3.2"]

    own = client.get(f"/cases/{case1['id']}").json()
    assert [c["body"] for c in own["comments"]] == ["patch ready"]
    assert "merged_cases" not in own

    # Splitting again has nothing to restore.
    again = client.post(f"/cases/{case1['id']}/split", json={"split_by": "dave"})
    assert again.status_code == 404


def test_reject_proposal_keeps_cases_open(client):
    case1, case2 = build_duplicate_cases(client)
    proposal = client.post(
        "/merges",
        json={
            "primary_case_id": case1["id"],
            "case_ids": [case2["id"]],
            "reason": "maybe dup",
            "created_by": "triage-bot",
        },
    ).json()
    resp = client.post(
        f"/merges/{proposal['id']}/reject", json={"decided_by": "dave"}
    )
    assert resp.json()["status"] == "rejected"
    assert client.get(f"/cases/{case2['id']}").json()["status"] == "open"
