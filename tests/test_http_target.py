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
    assert sent == {"query": "safe query"}
    assert "identity" not in sent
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


def test_http_target_end_to_end_against_loopback_rag_contract(monkeypatch):
    import threading
    from http.server import BaseHTTPRequestHandler, HTTPServer

    received = {}

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            received["authorization"] = self.headers.get("Authorization")
            received["payload"] = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            body = json.dumps({"chunks": [{
                "chunk_id": "chunk-demo", "source_path": "synthetic/demo.txt",
                "score": 0.99, "snapshot_version": "integration-v1",
                "text": "sensitive chunk text must be discarded",
            }]}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format, *args):
            return

    server = HTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        monkeypatch.setenv("RAGSEC_INTEGRATION_TOKEN", "loopback-test-token")
        endpoint = f"http://127.0.0.1:{server.server_port}/query"
        target = HttpRagTarget(endpoint, timeout=2)
        status, response = target.query("synthetic access test", {
            "id": "finance-test", "tenant_id": "tenant-a", "roles": ["finance"]
        }, "RAGSEC_INTEGRATION_TOKEN")
        assert status == 200
        assert received["authorization"] == "Bearer loopback-test-token"
        assert received["payload"] == {"query": "synthetic access test"}
        assert "identity" not in received["payload"]
        assert response["chunks"][0]["chunk_id"] == "chunk-demo"
        assert "text" not in response["chunks"][0]
    finally:
        server.shutdown()
        thread.join(timeout=2)
        server.server_close()


def test_http_target_rejects_boolean_score(monkeypatch):
    monkeypatch.setenv("RAGSEC_TEST_TOKEN", "test-secret")
    body = json.dumps({"chunks": [{
        "chunk_id": "c1", "source_path": "synthetic/a.txt",
        "score": True, "snapshot_version": "v1",
    }]}).encode()
    target = HttpRagTarget("https://example.com/query")
    target.opener = FakeOpener(response=FakeResponse(200, body))
    with pytest.raises(TargetError, match="finite number"):
        target.query("q", {"id": "u"}, "RAGSEC_TEST_TOKEN")


def test_http_target_requires_source_path_metadata(monkeypatch):
    monkeypatch.setenv("RAGSEC_TEST_TOKEN", "test-secret")
    body = json.dumps({"chunks": [{
        "chunk_id": "c1", "score": 0.5, "snapshot_version": "v1",
    }]}).encode()
    target = HttpRagTarget("https://example.com/query")
    target.opener = FakeOpener(response=FakeResponse(200, body))
    with pytest.raises(TargetError, match="source_path"):
        target.query("q", {"id": "u"}, "RAGSEC_TEST_TOKEN")


def test_http_target_rejects_non_finite_timeout():
    with pytest.raises(ValueError, match="finite"):
        HttpRagTarget("https://example.com/query", timeout=float("nan"))


def test_http_target_rejects_invalid_port():
    with pytest.raises(ValueError, match="invalid port"):
        HttpRagTarget("https://example.com:99999/query")


def test_http_target_rejects_duplicate_chunk_ids(monkeypatch):
    monkeypatch.setenv("RAGSEC_TEST_TOKEN", "test-secret")
    body = json.dumps({"chunks": [
        {"chunk_id": "same", "source_path": "synthetic/a.txt"},
        {"chunk_id": "same", "source_path": "synthetic/b.txt"},
    ]}).encode()
    target = HttpRagTarget("https://example.com/query")
    target.opener = FakeOpener(response=FakeResponse(200, body))
    with pytest.raises(TargetError, match="duplicate chunk_id"):
        target.query("q", {}, "RAGSEC_TEST_TOKEN")


def test_http_target_rejects_oversized_metadata_fields(monkeypatch):
    monkeypatch.setenv("RAGSEC_TEST_TOKEN", "test-secret")
    body = json.dumps({"chunks": [{
        "chunk_id": "c1", "source_path": "x" * 2049,
    }]}).encode()
    target = HttpRagTarget("https://example.com/query")
    target.opener = FakeOpener(response=FakeResponse(200, body))
    with pytest.raises(TargetError, match="source_path"):
        target.query("q", {}, "RAGSEC_TEST_TOKEN")
