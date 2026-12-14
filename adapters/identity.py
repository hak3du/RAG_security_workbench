"""Pluggable identity adapters for reference and authorized RAG targets.

OAuth2 introspection is the live-provider adapter (RFC 7662). StaticTokenProvider
is an explicit local/test adapter. Neither adapter logs or persists bearer tokens.
"""
from __future__ import annotations

import base64
import json
import math
import os
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from typing import Protocol
from urllib.parse import urlparse


@dataclass(frozen=True)
class Principal:
    subject: str
    tenant_id: str
    roles: tuple[str, ...]
    claims: dict


class IdentityProvider(Protocol):
    def authenticate(self, token: str) -> Principal | None: ...


class StaticTokenProvider:
    """Deterministic local provider; never use as production authentication."""
    def __init__(self, token_map: dict[str, dict]):
        if not isinstance(token_map, dict) or not token_map:
            raise ValueError("token_map must be a non-empty mapping")
        self._principals = {}
        for token, claims in token_map.items():
            if not isinstance(token, str) or len(token) < 16 or not isinstance(claims, dict):
                raise ValueError("Each test token must be opaque and map to claims")
            self._principals[token] = _principal(claims)
    
    def authenticate(self, token: str) -> Principal | None:
        if not isinstance(token, str) or not token:
            return None
        return self._principals.get(token)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Prevent forwarding OAuth client credentials to redirect destinations."""
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class OAuth2IntrospectionProvider:
    """Validate opaque access tokens against an OAuth2 RFC 7662 endpoint."""
    def __init__(self, introspection_url: str, client_id: str, client_secret: str,
                 timeout: float = 5.0, opener=None):
        parsed = urlparse(introspection_url)
        loopback = parsed.hostname in {"127.0.0.1", "localhost", "::1"}
        if parsed.scheme != "https" and not (parsed.scheme == "http" and loopback):
            raise ValueError("OAuth introspection endpoint must use HTTPS")
        if not parsed.hostname or parsed.username or parsed.password or parsed.fragment:
            raise ValueError("Invalid OAuth introspection URL")
        if not client_id or not client_secret:
            raise ValueError("OAuth introspection client credentials are required")
        if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or not math.isfinite(timeout) or not 0 < timeout <= 15:
            raise ValueError("timeout must be finite, greater than 0 and at most 15 seconds")
        self.url = introspection_url
        self.client_id = client_id
        self.client_secret = client_secret
        self.timeout = timeout
        self.opener = opener or urllib.request.build_opener(_NoRedirect)

    @classmethod
    def from_environment(cls, opener=None):
        return cls(
            os.environ["RAGSEC_OAUTH_INTROSPECTION_URL"],
            os.environ["RAGSEC_OAUTH_CLIENT_ID"],
            os.environ["RAGSEC_OAUTH_CLIENT_SECRET"],
            opener=opener,
        )

    def authenticate(self, token: str) -> Principal | None:
        if not isinstance(token, str) or not token or len(token) > 8192:
            return None
        credentials = base64.b64encode(
            f"{self.client_id}:{self.client_secret}".encode("utf-8")
        ).decode("ascii")
        token_hint = "access_" + "token"
        body = urllib.parse.urlencode({"token": token, "token_type_hint": token_hint}).encode()
        request = urllib.request.Request(
            self.url, data=body,
            headers={"Authorization": f"Basic {credentials}",
                     "Content-Type": "application/x-www-form-urlencoded",
                     "Accept": "application/json"},
            method="POST",
        )
        try:
            response = self.opener.open(request, timeout=self.timeout)
            raw = response.read(65537)
            if len(raw) > 65536:
                raise ValueError("OAuth introspection response exceeded 64 KB")
            claims = json.loads(raw.decode("utf-8"))
        except urllib.error.HTTPError as exc:
            raise RuntimeError(f"OAuth introspection returned HTTP {exc.code}") from exc
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise RuntimeError(f"OAuth introspection unavailable: {type(exc).__name__}") from exc
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise RuntimeError("OAuth introspection returned invalid JSON") from exc
        if not isinstance(claims, dict) or claims.get("active") is not True:
            return None
        return _principal(claims)


def _principal(claims: dict) -> Principal:
    subject = claims.get("sub", claims.get("id"))
    tenant = claims.get("tenant_id")
    roles = claims.get("roles", [])
    if isinstance(roles, str):
        roles = roles.split()
    if (not isinstance(subject, str) or not subject.strip()
            or not isinstance(tenant, str) or not tenant.strip()
            or not isinstance(roles, (list, tuple))
            or not all(isinstance(role, str) and role.strip() for role in roles)):
        raise ValueError("Authenticated identity must include sub, tenant_id and string roles")
    return Principal(subject, tenant, tuple(sorted(set(roles))), claims)
