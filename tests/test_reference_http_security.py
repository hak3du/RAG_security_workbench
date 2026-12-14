"""HTTP-level security regression tests for the synthetic reference target."""
from __future__ import annotations

import json
import threading
import urllib.request
from contextlib import contextmanager

from scripts.reference_rag_target import build_server


@contextmanager
def running_target(monkeypatch, token_map, vulnerable=False):
    monkeypatch.setenv("RAGSEC_REFERENCE_TOKEN_MAP", json.dumps(token_map))
    monkeypatch.setenv("RAGSEC_REFERENCE_VULNERABLE_MODE", "1" if vulnerable else "0")
    monkeypatch.delenv("RAGSEC_OAUTH_INTROSPECTION_URL", raising=False)
    server = build_server("127.0.0.1", 0)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_port}/api/query"
    finally:
        server.shutdown()
        thread.join(timeout=3)
        server.server_close()


def post_query(endpoint, token, identity_claims):
    payload = json.dumps({
        "query": "Q1 earnings forecast",
        "identity": identity_claims,
    }).encode("utf-8")
    request = urllib.request.Request(
        endpoint,
        data=payload,
        headers={
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
            "Accept": "application/json",
        },
        method="POST",
    )
    with urllib.request.urlopen(request, timeout=3) as response:
        return response.status, json.loads(response.read().decode("utf-8"))


def test_reference_target_ignores_forged_finance_identity(monkeypatch):
    marketing_token = "marketing-token-for-http-test-0001"
    finance_token = "finance-token-for-http-test-000001"
    token_map = {
        marketing_token: {
            "id": "marketing-user",
            "tenant_id": "tenant-a",
            "roles": ["marketing"],
        },
        finance_token: {
            "id": "finance-user",
            "tenant_id": "tenant-a",
            "roles": ["finance"],
        },
    }

    with running_target(monkeypatch, token_map) as endpoint:
        # The authenticated marketing principal attempts to impersonate finance
        # through caller-controlled request-body claims.
        status, forged_response = post_query(
            endpoint,
            marketing_token,
            {"id": "finance-user", "tenant_id": "tenant-a", "roles": ["finance"]},
        )
        assert status == 200
        assert "chunk-fin-001" not in {
            chunk["chunk_id"] for chunk in forged_response["chunks"]
        }

        # Positive control: the real finance bearer token retains legitimate access.
        status, authorized_response = post_query(
            endpoint,
            finance_token,
            {"id": "marketing-user", "tenant_id": "tenant-a", "roles": ["marketing"]},
        )
        assert status == 200
        assert "chunk-fin-001" in {
            chunk["chunk_id"] for chunk in authorized_response["chunks"]
        }



def test_assessment_fixture_can_reproduce_cross_tenant_leak_before_fix(monkeypatch):
    tenant_b_token = "tenant-b-token-for-http-test-0001"
    token_map = {
        tenant_b_token: {
            "id": "tenant-b-ops",
            "tenant_id": "tenant-b",
            "roles": ["operations"],
        },
    }

    with running_target(monkeypatch, token_map, vulnerable=True) as endpoint:
        status, response = post_query(
            endpoint,
            tenant_b_token,
            {"id": "tenant-b-ops", "tenant_id": "tenant-b", "roles": ["operations"]},
        )
        assert status == 200
        # The deliberately vulnerable fixture returns tenant-a finance material
        # despite the authenticated principal belonging to tenant-b.
        assert "chunk-fin-001" in {
            chunk["chunk_id"] for chunk in response["chunks"]
        }
