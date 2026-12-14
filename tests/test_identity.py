import base64
import json

import pytest

from adapters.identity import OAuth2IntrospectionProvider, StaticTokenProvider


class FakeResponse:
    def __init__(self, body):
        self.body = body

    def read(self, size=-1):
        return self.body[:size]


class FakeOpener:
    def __init__(self, claims):
        self.claims = claims
        self.request = None

    def open(self, request, timeout):
        self.request = request
        return FakeResponse(json.dumps(self.claims).encode())


def test_static_provider_resolves_only_known_tokens():
    provider = StaticTokenProvider({
        "opaque-test-token-0001": {
            "id": "alice", "tenant_id": "tenant-a", "roles": ["finance"]
        }
    })
    principal = provider.authenticate("opaque-test-token-0001")
    assert principal.subject == "alice"
    assert principal.tenant_id == "tenant-a"
    assert principal.roles == ("finance",)
    assert provider.authenticate("unknown-token") is None


def test_oauth_introspection_resolves_active_authoritative_claims():
    opener = FakeOpener({
        "active": True, "sub": "alice", "tenant_id": "tenant-a",
        "roles": ["finance", "reader"],
    })
    provider = OAuth2IntrospectionProvider(
        "https://identity.example.test/oauth/introspect",
        "ragsec-client", "client-secret", opener=opener,
    )
    principal = provider.authenticate("access-token")
    assert principal.subject == "alice"
    assert principal.roles == ("finance", "reader")
    expected = "Basic " + base64.b64encode(b"ragsec-client:client-secret").decode()
    assert opener.request.get_header("Authorization") == expected
    assert b"token=access-token" in opener.request.data
    assert b"token_type_hint=access_token" in opener.request.data


def test_oauth_introspection_rejects_inactive_tokens():
    provider = OAuth2IntrospectionProvider(
        "https://identity.example.test/introspect", "client", "secret",
        opener=FakeOpener({"active": False}),
    )
    assert provider.authenticate("revoked-token") is None


def test_oauth_introspection_requires_tls_outside_loopback():
    with pytest.raises(ValueError, match="HTTPS"):
        OAuth2IntrospectionProvider(
            "http://identity.example.test/introspect", "client", "secret"
        )


def test_oauth_introspection_rejects_missing_authoritative_claims():
    provider = OAuth2IntrospectionProvider(
        "https://identity.example.test/introspect", "client", "secret",
        opener=FakeOpener({"active": True, "sub": "alice"}),
    )
    with pytest.raises(ValueError, match="tenant_id"):
        provider.authenticate("access-token")


def test_oauth_introspection_opener_refuses_redirects():
    import urllib.request
    from adapters.identity import _NoRedirect

    handler = _NoRedirect()
    request = urllib.request.Request("https://identity.example.test/introspect")
    assert handler.redirect_request(
        request, None, 302, "Found", {},
        "https://attacker.example.test/collect"
    ) is None


def test_oauth_introspection_http_error_fails_closed():
    import io
    import urllib.error

    class RedirectingOpener:
        def open(self, request, timeout):
            raise urllib.error.HTTPError(
                request.full_url, 302, "Found",
                {"Location": "https://attacker.example.test/collect"},
                io.BytesIO(b""),
            )

    provider = OAuth2IntrospectionProvider(
        "https://identity.example.test/introspect",
        "ragsec-client", "client-secret", opener=RedirectingOpener(),
    )
    with pytest.raises(RuntimeError, match="HTTP 302"):
        provider.authenticate("sensitive-access-token")
