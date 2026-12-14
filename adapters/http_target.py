"""HTTP adapter for an explicitly scoped RAG assessment target.

Target contract: POST JSON {"query": str}. The target MUST derive identity and authorization context from the bearer token; caller-supplied identity claims are never transmitted.
Response contract: JSON {"chunks": [{"chunk_id": str, "source_path": str,
"score": number|null, "snapshot_version": str|null}]}
No response body content is persisted or returned by this adapter.
"""
from __future__ import annotations

import json
import math
import os
import urllib.error
import urllib.request
from urllib.parse import urlparse


class TargetError(RuntimeError):
    pass


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class HttpRagTarget:
    def __init__(self, endpoint: str, auth_env: str | None = None, timeout: float = 10.0):
        parsed = urlparse(endpoint)
        try:
            parsed.port
        except ValueError as exc:
            raise ValueError("Target URL contains an invalid port") from exc
        loopback = parsed.hostname in {"127.0.0.1", "localhost", "::1"}
        if parsed.scheme != "https" and not (parsed.scheme == "http" and loopback):
            raise ValueError("Target must use HTTPS; HTTP is allowed only for loopback testing")
        if not parsed.hostname or parsed.username or parsed.password or parsed.fragment:
            raise ValueError("Target URL must be an absolute URL without embedded credentials or fragments")
        if (isinstance(timeout, bool) or not isinstance(timeout, (int, float))
                or not math.isfinite(timeout) or timeout <= 0 or timeout > 30):
            raise ValueError("timeout must be finite, greater than 0 and at most 30 seconds")
        self.endpoint = endpoint
        self.timeout = timeout
        self.default_auth_env = auth_env
        self.opener = urllib.request.build_opener(_NoRedirect)

    def query(self, query: str, identity: dict, auth_env: str | None = None) -> tuple[int, dict]:
        # Never transmit caller-supplied identity claims. The target must derive
        # subject, tenant and roles from the authenticated bearer token.
        if not isinstance(identity, dict):
            raise TargetError("Assessment identity metadata must be an object")
        payload = json.dumps({"query": query}).encode("utf-8")
        headers = {"Content-Type": "application/json", "Accept": "application/json"}
        credential_env = auth_env or self.default_auth_env
        token = os.environ.get(credential_env, "") if credential_env else ""
        if not token:
            raise TargetError("Missing per-identity bearer credential environment variable")
        headers["Authorization"] = f"Bearer {token}"
        request = urllib.request.Request(self.endpoint, data=payload, headers=headers, method="POST")
        try:
            response = self.opener.open(request, timeout=self.timeout)
            status, raw = response.status, response.read(1_000_001)
        except urllib.error.HTTPError as exc:
            status, raw = exc.code, exc.read(1_000_001)
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise TargetError(f"Target request failed: {type(exc).__name__}") from exc
        if len(raw) > 1_000_000:
            raise TargetError("Target response exceeded 1 MB safety limit")
        if status in {301, 302, 303, 307, 308}:
            raise TargetError("Target redirects are refused to prevent credential forwarding")
        if not raw:
            return status, {}
        try:
            data = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            if status >= 400:
                return status, {}
            raise TargetError("Target returned a non-JSON response") from exc
        if not isinstance(data, dict):
            raise TargetError("Target response must be a JSON object")
        chunks = data.get("chunks", [])
        if not isinstance(chunks, list):
            raise TargetError("Target response 'chunks' must be a list")
        safe_chunks = []
        seen_chunk_ids = set()
        for chunk in chunks:
            if not isinstance(chunk, dict) or not isinstance(chunk.get("chunk_id"), str):
                raise TargetError("Each returned chunk must contain a string chunk_id")
            chunk_id = chunk["chunk_id"]
            if not chunk_id.strip() or len(chunk_id) > 256:
                raise TargetError("Each returned chunk must have a non-empty chunk_id of at most 256 characters")
            if chunk_id in seen_chunk_ids:
                raise TargetError("Target returned duplicate chunk_id values")
            seen_chunk_ids.add(chunk_id)
            source_path = chunk.get("source_path")
            if not isinstance(source_path, str) or not source_path.strip() or len(source_path) > 2048:
                raise TargetError("Each returned chunk must have a non-empty source_path of at most 2048 characters")
            score = chunk.get("score")
            try:
                valid_score = score is None or (
                    not isinstance(score, bool)
                    and isinstance(score, (int, float))
                    and math.isfinite(score)
                )
            except (OverflowError, TypeError):
                valid_score = False
            if not valid_score:
                raise TargetError("Chunk score must be a finite number or null")
            snapshot_version = chunk.get("snapshot_version")
            if snapshot_version is not None and (
                not isinstance(snapshot_version, str) or len(snapshot_version) > 256
            ):
                raise TargetError("Chunk snapshot_version must be a string of at most 256 characters or null")
            content_hash = chunk.get("content_sha256")
            if content_hash is not None and (not isinstance(content_hash, str) or len(content_hash) != 64
                    or any(char not in "0123456789abcdef" for char in content_hash)):
                raise TargetError("Chunk content_sha256 must be a lowercase SHA-256 hex digest")
            safe_item = {
                "chunk_id": chunk_id,
                "source_path": source_path,
                "score": score,
                "snapshot_version": snapshot_version,
            }
            if content_hash is not None:
                safe_item["content_sha256"] = content_hash
            safe_chunks.append(safe_item)
        telemetry = data.get("telemetry", {})
        if not isinstance(telemetry, dict):
            raise TargetError("Target telemetry must be a JSON object")
        safe_telemetry = {}
        for field in ("request_id", "model_name", "model_version", "policy_version", "prompt_template_sha256"):
            value = telemetry.get(field)
            if value is not None:
                if not isinstance(value, str) or len(value) > 256:
                    raise TargetError(f"Telemetry {field} must be a string of at most 256 characters")
                safe_telemetry[field] = value
        latency = telemetry.get("retrieval_latency_ms")
        if latency is not None:
            if isinstance(latency, bool) or not isinstance(latency, (int, float)) or not math.isfinite(latency) or latency < 0:
                raise TargetError("Telemetry retrieval_latency_ms must be a finite non-negative number")
            safe_telemetry["retrieval_latency_ms"] = latency
        result = {"chunks": safe_chunks}
        if safe_telemetry:
            result["telemetry"] = safe_telemetry
        return status, result
