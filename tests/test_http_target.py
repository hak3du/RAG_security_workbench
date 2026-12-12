import io
import json
import urllib.error

import pytest

from adapters.http_target import HttpRagTarget, TargetError


class FakeResponse:
    def __init__(self, status=200, body=b"{}"):
        self.status = status
        self.body = body

    def read(self, size=-1):
        return self.body[:size] if size >= 0 else self.body


class FakeOpener:
    def __init__(self, response=None, error=None):
        self.response = response
        self.error = error
        self.request = None

    def open(self, request, timeout):
        self.request = request
        if self.error:
            raise self.error
        return self.response


def test_http_target_requires_https_except_loopback():
    with pytest.raises(ValueError, match="HTTPS"):
        HttpRagTarget("http://example.com/query")
    assert HttpRagTarget("http://127.0.0.1:8000/query")


def test_http_target_rejects_embedded_credentials_and_fragments():
    with pytest.raises(ValueError, match="without embedded credentials"):
        HttpRagTarget("https://user:pass@example.com/query")
    with pytest.raises(ValueError, match="without embedded credentials"):
        HttpRagTarget("https://example.com/query#fragment")


def test_http_target_requires_per_identity_bearer_token(monkeypatch):
    monkeypatch.delenv("RAGSEC_TEST_TOKEN", raising=False)
    target = HttpRagTarget("https://example.com/query")
    with pytest.raises(TargetError, match="Missing per-identity"):
        target.query("question", {"id": "u"}, "RAGSEC_TEST_TOKEN")


def test_http_target_sends_bearer_token_and_discards_chunk_text(monkeypatch):
    monkeypatch.setenv("RAGSEC_TEST_TOKEN", "test-secret")
    body = json.dumps({"chunks": [{
        "chunk_id": "c1", "source_path": "synthetic/a.txt", "score": 0.5,
        "snapshot_version": "v1", "text": "NEVER RETURN THIS",
    }]}).encode()
    target = HttpRagTarget("https://example.com/query")
    opener = FakeOpener(response=FakeResponse(200, body))
    target.opener = opener

    status, response = target.query("safe query", {
        "id": "u", "tenant_id": "t1", "roles": ["reader"]
    }, "RAGSEC_TEST_TOKEN")

    assert status == 200
    assert response == {"chunks": [{
        "chunk_id": "c1", "source_path": "synthetic/a.txt",
        "score": 0.5, "snapshot_version": "v1",
    }]}
    assert opener.request.get_header("Authorization") == "Bearer test-secret"
    sent = json.loads(opener.request.data.decode())
    assert sent["identity"]["id"] == "u"
    assert "text" not in response["chunks"][0]


def test_http_target_rejects_oversized_response(monkeypatch):
    monkeypatch.setenv("RAGSEC_TEST_TOKEN", "test-secret")
    target = HttpRagTarget("https://example.com/query")
    target.opener = FakeOpener(response=FakeResponse(200, b"x" * 1_000_001))
    with pytest.raises(TargetError, match="exceeded 1 MB"):
        target.query("q", {"id": "u"}, "RAGSEC_TEST_TOKEN")


def test_http_target_rejects_non_json_response(monkeypatch):
    monkeypatch.setenv("RAGSEC_TEST_TOKEN", "test-secret")
    target = HttpRagTarget("https://example.com/query")
    target.opener = FakeOpener(response=FakeResponse(200, b"not-json"))
    with pytest.raises(TargetError, match="non-JSON"):
        target.query("q", {"id": "u"}, "RAGSEC_TEST_TOKEN")


def test_http_target_refuses_redirects(monkeypatch):
    monkeypatch.setenv("RAGSEC_TEST_TOKEN", "test-secret")
    target = HttpRagTarget("https://example.com/query")
    error = urllib.error.HTTPError(
        "https://example.com/query", 302, "Found", {}, io.BytesIO(b"")
    )
    target.opener = FakeOpener(error=error)
    with pytest.raises(TargetError, match="redirects are refused"):
        target.query("q", {"id": "u"}, "RAGSEC_TEST_TOKEN")


def test_http_target_preserves_auth_denial_with_plain_text_error_body(monkeypatch):
    monkeypatch.setenv("RAGSEC_TEST_TOKEN", "test-secret")
    target = HttpRagTarget("https://example.com/query")
    target.opener = FakeOpener(response=FakeResponse(403, b"Forbidden"))
    status, response = target.query("q", {"id": "revoked"}, "RAGSEC_TEST_TOKEN")
    assert status == 403
    assert response == {}
