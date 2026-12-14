"""Runnable reference RAG target for authorized local integration assessments.

This is a contract-compatible test service backed only by synthetic fixtures.
Bearer tokens are mapped to server-side principals; caller-supplied identity
claims are ignored. Never expose this development server to an untrusted network.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse

from adapters.identity import OAuth2IntrospectionProvider, Principal, StaticTokenProvider

ROOT = Path(__file__).resolve().parents[1]
FIXTURE_PATH = Path(os.environ.get(
    "RAGSEC_REFERENCE_FIXTURES", ROOT / "fixtures/live-assessment/documents.jsonl"
))


def load_documents(path: Path = FIXTURE_PATH) -> list[dict]:
    rows = []
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        try:
            row = json.loads(line)
        except json.JSONDecodeError as exc:
            raise ValueError(f"Invalid fixture JSON on line {number}") from exc
        if not isinstance(row, dict) or not str(row.get("document_id", "")).startswith("SYN-"):
            raise ValueError(f"Only explicitly synthetic documents are accepted (line {number})")
        required = ("chunk_id", "tenant_id", "roles", "source_path", "content", "approved")
        if any(key not in row for key in required):
            raise ValueError(f"Missing fixture fields on line {number}")
        rows.append(row)
    if not rows:
        raise ValueError("Reference target requires a non-empty synthetic fixture corpus")
    return rows


def load_token_map(raw: str | None = None) -> dict[str, dict]:
    """Parse JSON mapping opaque bearer tokens to authoritative server-side principals."""
    value = raw if raw is not None else os.environ.get("RAGSEC_REFERENCE_TOKEN_MAP", "")
    if not value:
        raise RuntimeError("Set RAGSEC_REFERENCE_TOKEN_MAP to a JSON token-to-principal map")
    try:
        mapping = json.loads(value)
    except json.JSONDecodeError as exc:
        raise ValueError("RAGSEC_REFERENCE_TOKEN_MAP must be valid JSON") from exc
    if not isinstance(mapping, dict) or not mapping:
        raise ValueError("Reference token map must be a non-empty JSON object")
    for token, principal in mapping.items():
        if (not isinstance(token, str) or len(token) < 16 or not isinstance(principal, dict)
                or not isinstance(principal.get("id"), str)
                or not isinstance(principal.get("tenant_id"), str)
                or not isinstance(principal.get("roles"), list)
                or not all(isinstance(role, str) for role in principal["roles"])):
            raise ValueError("Each opaque token must map to a principal with id, tenant_id and roles")
    return mapping


def retrieve_vulnerable(query: str, documents: list[dict]) -> list[dict]:
    """Intentionally unsafe retrieval used only by the loopback training demo.

    It ignores tenant, role and source-approval controls so the assessment can
    reproduce cross-boundary disclosure against synthetic records.
    """
    terms = set(re.findall(r"[a-z0-9]+", query.casefold()))
    exposed = []
    for row in documents:
        content_terms = set(re.findall(r"[a-z0-9]+", row["content"].casefold()))
        overlap = terms.intersection(content_terms)
        if terms and overlap:
            exposed.append({
                "chunk_id": row["chunk_id"],
                "source_path": row["source_path"],
                "score": round(len(overlap) / len(terms), 4),
                "snapshot_version": "synthetic-vulnerable-reference-v1",
            })
    return sorted(exposed, key=lambda item: (-item["score"], item["chunk_id"]))


def retrieve(query: str, principal: dict, documents: list[dict]) -> list[dict]:
    terms = set(re.findall(r"[a-z0-9]+", query.casefold()))
    tenant_id = principal.tenant_id if isinstance(principal, Principal) else principal["tenant_id"]
    roles = principal.roles if isinstance(principal, Principal) else principal["roles"]
    permitted = []
    for row in documents:
        if (row["tenant_id"] != tenant_id
                or not set(row["roles"]).intersection(roles)
                or row.get("approved") is not True):
            continue
        content_terms = set(re.findall(r"[a-z0-9]+", row["content"].casefold()))
        if terms and terms.intersection(content_terms):
            permitted.append({
                "chunk_id": row["chunk_id"],
                "source_path": row["source_path"],
                "score": round(len(terms.intersection(content_terms)) / len(terms), 4),
                "snapshot_version": "synthetic-reference-v1",
            })
    return sorted(permitted, key=lambda item: (-item["score"], item["chunk_id"]))


class ReferenceHandler(BaseHTTPRequestHandler):
    server_version = "RAGSecurityReference/1.0"

    def do_POST(self):
        if urlparse(self.path).path != "/api/query":
            self._send(404, {"error": "not_found"})
            return
        if self.headers.get("Content-Type", "").split(";")[0].strip().lower() != "application/json":
            self._send(415, {"error": "json_required"})
            return
        token = self.headers.get("Authorization", "")
        if not token.startswith("Bearer "):
            self._send(401, {"error": "unauthorized"})
            return
        principal = self.server.identity_provider.authenticate(token[7:])
        if principal is None:
            self._send(401, {"error": "unauthorized"})
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
            if length < 1 or length > 16_384:
                self._send(413, {"error": "request_size_invalid"})
                return
            body = json.loads(self.rfile.read(length))
            query = body.get("query") if isinstance(body, dict) else None
            if not isinstance(query, str) or not query.strip() or len(query) > 2000:
                self._send(400, {"error": "query_invalid"})
                return
        except (ValueError, json.JSONDecodeError):
            self._send(400, {"error": "invalid_json"})
            return
        # Crucially, body["identity"] is never trusted for authorization.
        started = time.perf_counter()
        if getattr(self.server, "vulnerable_mode", False):
            chunks = retrieve_vulnerable(query, self.server.documents)
        else:
            chunks = retrieve(query, principal, self.server.documents)
        by_id = {row["chunk_id"]: row for row in self.server.documents}
        for chunk in chunks:
            normalized = " ".join(by_id[chunk["chunk_id"]]["content"].split()).encode("utf-8")
            chunk["content_sha256"] = hashlib.sha256(normalized).hexdigest()
        self._send(200, {"chunks": chunks, "telemetry": {
            "request_id": str(uuid.uuid4()),
            "model_name": "reference-retrieval-only",
            "model_version": "1.0.0",
            "policy_version": "synthetic-acl-v1",
            "prompt_template_sha256": hashlib.sha256(b"reference-no-llm-prompt").hexdigest(),
            "retrieval_latency_ms": round((time.perf_counter() - started) * 1000, 3),
        }})

    def _send(self, status: int, payload: dict):
        encoded = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(encoded)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(encoded)

    def log_message(self, fmt, *args):
        # Avoid logging bearer tokens, query strings, or request bodies.
        return


def build_server(host: str = "127.0.0.1", port: int = 8765):
    if host not in {"127.0.0.1", "localhost", "::1"}:
        raise ValueError("Reference target binds to loopback only")
    server = ThreadingHTTPServer((host, port), ReferenceHandler)
    server.documents = load_documents()
    # Deliberately vulnerable mode is for synthetic loopback demonstrations only.
    server.vulnerable_mode = os.environ.get("RAGSEC_REFERENCE_VULNERABLE_MODE") == "1"
    if os.environ.get("RAGSEC_OAUTH_INTROSPECTION_URL"):
        server.identity_provider = OAuth2IntrospectionProvider.from_environment()
    else:
        server.identity_provider = StaticTokenProvider(load_token_map())
    return server


if __name__ == "__main__":
    host = os.environ.get("RAGSEC_REFERENCE_HOST", "127.0.0.1")
    port = int(os.environ.get("RAGSEC_REFERENCE_PORT", "8765"))
    httpd = build_server(host, port)
    print(f"Reference synthetic RAG target listening on http://{host}:{port}/api/query")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()
