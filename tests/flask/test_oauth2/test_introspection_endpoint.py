import time

import pytest
from flask import json

from authlib.deprecate import AuthlibDeprecationWarning
from authlib.integrations.sqla_oauth2 import create_query_token_func
from authlib.oauth2.rfc6749 import TokenFormat
from authlib.oauth2.rfc6749 import TokenMixin
from authlib.oauth2.rfc7662 import IntrospectionEndpoint
from authlib.oauth2.rfc7662 import IntrospectionTokenFormat
from authlib.oauth2.rfc7662 import introspection

from .models import Client
from .models import Token
from .models import User
from .models import db
from .oauth2_server import create_basic_header

query_token = create_query_token_func(db.session, Token)


class MyIntrospectionEndpoint(IntrospectionEndpoint):
    def check_permission(self, token, client, request):
        return True

    def query_token(self, token, token_type_hint):
        return query_token(token, token_type_hint)

    def introspect_token(self, token):
        user = db.session.get(User, token.user_id)
        return {
            "active": True,
            "client_id": token.client_id,
            "username": user.username,
            "scope": token.scope,
            "sub": user.get_user_id(),
            "aud": token.client_id,
            "iss": "https://provider.test/",
            "exp": token.issued_at + token.expires_in,
            "iat": token.issued_at,
        }


@pytest.fixture(autouse=True)
def server(server, app):
    server.register_endpoint(MyIntrospectionEndpoint)

    @app.route("/oauth/introspect", methods=["POST"])
    def introspect_token():
        return server.create_endpoint_response("introspection")

    return server


@pytest.fixture(autouse=True)
def client(client, db):
    client.set_client_metadata(
        {
            "scope": "profile",
            "redirect_uris": ["https://client.test/callback"],
        }
    )
    db.session.add(client)
    db.session.commit()
    return client


def test_invalid_client(test_client):
    rv = test_client.post("/oauth/introspect")
    resp = json.loads(rv.data)
    assert resp["error"] == "invalid_client"

    headers = {"Authorization": "invalid token_string"}
    rv = test_client.post("/oauth/introspect", headers=headers)
    resp = json.loads(rv.data)
    assert resp["error"] == "invalid_client"

    headers = create_basic_header("invalid-client", "client-secret")
    rv = test_client.post("/oauth/introspect", headers=headers)
    resp = json.loads(rv.data)
    assert resp["error"] == "invalid_client"

    headers = create_basic_header("client-id", "invalid-secret")
    rv = test_client.post("/oauth/introspect", headers=headers)
    resp = json.loads(rv.data)
    assert resp["error"] == "invalid_client"


def test_invalid_token(test_client):
    headers = create_basic_header("client-id", "client-secret")
    rv = test_client.post("/oauth/introspect", headers=headers)
    resp = json.loads(rv.data)
    assert resp["error"] == "invalid_request"

    rv = test_client.post(
        "/oauth/introspect",
        data={
            "token_type_hint": "refresh_token",
        },
        headers=headers,
    )
    resp = json.loads(rv.data)
    assert resp["error"] == "invalid_request"

    rv = test_client.post(
        "/oauth/introspect",
        data={
            "token": "a1",
            "token_type_hint": "unsupported_token_type",
        },
        headers=headers,
    )
    assert rv.status_code == 200
    resp = json.loads(rv.data)
    assert "error" not in resp

    rv = test_client.post(
        "/oauth/introspect",
        data={
            "token": "invalid-token",
        },
        headers=headers,
    )
    resp = json.loads(rv.data)
    assert resp["active"] is False

    rv = test_client.post(
        "/oauth/introspect",
        data={
            "token": "a1",
            "token_type_hint": "refresh_token",
        },
        headers=headers,
    )
    resp = json.loads(rv.data)
    assert resp["active"] is False


def test_introspect_token_with_hint(test_client, token):
    headers = create_basic_header("client-id", "client-secret")
    rv = test_client.post(
        "/oauth/introspect",
        data={
            "token": "a1",
            "token_type_hint": "access_token",
        },
        headers=headers,
    )
    assert rv.status_code == 200
    resp = json.loads(rv.data)
    assert resp["client_id"] == "client-id"


def test_introspect_token_without_hint(test_client, token):
    headers = create_basic_header("client-id", "client-secret")
    rv = test_client.post(
        "/oauth/introspect",
        data={
            "token": "a1",
        },
        headers=headers,
    )
    assert rv.status_code == 200
    resp = json.loads(rv.data)
    assert resp["client_id"] == "client-id"


def test_introspect_token_with_wrong_hint(test_client, token):
    """Per RFC 7662 §2.1, the search is extended when the hint does not match."""
    headers = create_basic_header("client-id", "client-secret")
    rv = test_client.post(
        "/oauth/introspect",
        data={"token": token.refresh_token, "token_type_hint": "access_token"},
        headers=headers,
    )
    assert rv.status_code == 200
    resp = json.loads(rv.data)
    assert resp["active"]


def test_introspect_token_with_unknown_hint(test_client, token):
    """Per RFC 7662 §2.1, an unknown token type hint is ignored."""
    headers = create_basic_header("client-id", "client-secret")
    rv = test_client.post(
        "/oauth/introspect",
        data={"token": "a1", "token_type_hint": "unknown"},
        headers=headers,
    )
    assert rv.status_code == 200
    resp = json.loads(rv.data)
    assert resp["active"]


def test_confidential_client_without_secret(test_client, token, client, monkeypatch):
    """A confidential client cannot authenticate with its client_id only."""
    monkeypatch.setattr(
        MyIntrospectionEndpoint,
        "CLIENT_AUTH_METHODS",
        ["client_secret_basic", "none"],
    )
    rv = test_client.post(
        "/oauth/introspect", data={"token": "a1", "client_id": "client-id"}
    )
    assert rv.status_code == 401
    assert json.loads(rv.data)["error"] == "invalid_client"

    client.set_client_metadata(
        {"scope": "profile", "token_endpoint_auth_method": "none"}
    )
    db.session.add(client)
    db.session.commit()
    rv = test_client.post(
        "/oauth/introspect", data={"token": "a1", "client_id": "client-id"}
    )
    assert rv.status_code == 200
    assert json.loads(rv.data)["active"] is True


def introspect(test_client, token_string, hint=None, client_id="client-id"):
    data = {"token": token_string}
    if hint:
        data["token_type_hint"] = hint

    headers = create_basic_header(client_id, "client-secret")
    rv = test_client.post("/oauth/introspect", data=data, headers=headers)
    assert rv.status_code == 200
    return json.loads(rv.data)


@pytest.fixture
def resource_server(user, db):
    resource_server = Client(
        user_id=user.id, client_id="resource-server", client_secret="client-secret"
    )
    db.session.add(resource_server)
    db.session.commit()
    yield resource_server
    db.session.delete(resource_server)
    db.session.commit()


def expire_access_token(token, db):
    token.issued_at = int(time.time()) - token.expires_in - 60
    db.session.commit()


@pytest.mark.parametrize("hint", [None, "access_token", "refresh_token", "unknown"])
def test_introspect_refresh_token_of_another_client(
    test_client, token, resource_server, hint
):
    """Per RFC 6749 §1.5, refresh tokens are never sent to resource servers."""
    assert introspect(test_client, "r1", hint, "resource-server") == {"active": False}
    assert introspect(test_client, "r1", hint, "client-id")["active"] is True
    assert introspect(test_client, "a1", hint, "resource-server")["active"] is True


def test_introspect_refresh_token_custom_permission(
    test_client, token, resource_server, monkeypatch
):
    """The server can let another client introspect a refresh token."""
    monkeypatch.setattr(
        MyIntrospectionEndpoint,
        "check_refresh_token_permission",
        lambda self, token, client, request: client.client_id == "resource-server",
    )
    assert introspect(test_client, "r1", None, "resource-server")["active"] is True
    assert introspect(test_client, "r1", None, "client-id") == {"active": False}


def test_introspect_refresh_token_refused_by_check_permission(
    test_client, token, resource_server, monkeypatch
):
    """By default, the owner of a refresh token also needs check_permission."""
    monkeypatch.setattr(
        MyIntrospectionEndpoint,
        "check_permission",
        lambda self, token, client, request: client.client_id == "resource-server",
    )
    assert introspect(test_client, "a1", None, "resource-server")["active"] is True
    assert introspect(test_client, "r1", None, "resource-server") == {"active": False}
    assert introspect(test_client, "r1", None, "client-id") == {"active": False}


def test_introspect_refresh_token_with_expired_access_token(test_client, token, db):
    """A refresh token stays active after its access token expired."""
    expire_access_token(token, db)
    assert introspect(test_client, "a1") == {"active": False}

    payload = introspect(test_client, "r1")
    assert payload["active"] is True
    assert payload["client_id"] == "client-id"
    assert "exp" not in payload
    assert "token_type" not in payload


def test_introspect_refresh_token_revocation(test_client, token, db):
    """The refresh token stays active when only the access token is revoked."""
    token.access_token_revoked_at = int(time.time())
    db.session.commit()
    assert introspect(test_client, "a1") == {"active": False}
    assert introspect(test_client, "r1")["active"] is True

    token.refresh_token_revoked_at = int(time.time())
    db.session.commit()
    assert introspect(test_client, "r1") == {"active": False}


def test_introspect_refresh_token_expiration(test_client, token, db, monkeypatch):
    """The refresh token can have its own lifetime and exp."""
    now = int(time.time())
    expires_at = {"r1": now + 3600}
    monkeypatch.setattr(
        Token,
        "is_refresh_token_active",
        lambda self: expires_at[self.refresh_token] > time.time(),
    )
    monkeypatch.setattr(
        MyIntrospectionEndpoint,
        "introspect_refresh_token",
        lambda self, token: {"exp": expires_at[token.refresh_token]},
    )
    expire_access_token(token, db)
    assert introspect(test_client, "r1") == {"active": True, "exp": now + 3600}

    expires_at["r1"] = now - 60
    assert introspect(test_client, "r1") == {"active": False}


@pytest.mark.parametrize("method", [TokenMixin.is_refresh_token_active, None])
def test_introspect_refresh_token_without_model_method(
    test_client, token, db, monkeypatch, method
):
    """Without is_refresh_token_active, the refresh token follows the access
    token, as in 1.9, and a deprecation warning is emitted."""
    monkeypatch.setattr(Token, "is_refresh_token_active", method)
    introspection._deprecate_missing_refresh_token_active.cache_clear()
    with pytest.warns(AuthlibDeprecationWarning, match="is_refresh_token_active"):
        assert introspect(test_client, "r1")["active"] is True

    expire_access_token(token, db)
    assert introspect(test_client, "r1") == {"active": False}


def test_introspect_query_token_ignoring_type(
    test_client, token, resource_server, monkeypatch
):
    """When query_token ignores the type, the endpoint takes the token for an
    access token, as in 1.9."""
    monkeypatch.setattr(
        MyIntrospectionEndpoint,
        "query_token",
        lambda self, token_string, token_type_hint: query_token(token_string, None),
    )
    assert introspect(test_client, "r1", None, "resource-server")["active"] is True


@pytest.mark.parametrize(
    "hint,order",
    [
        (None, ["access_token", "refresh_token"]),
        ("access_token", ["access_token", "refresh_token"]),
        ("refresh_token", ["refresh_token"]),
        ("unknown", ["access_token", "refresh_token"]),
    ],
)
def test_introspect_search_order(test_client, token, monkeypatch, hint, order):
    """Per RFC 7662 §2.1, the hint only changes the order of the search."""
    calls = []

    def spy(self, token_string, token_type_hint):
        calls.append(token_type_hint)
        return query_token(token_string, token_type_hint)

    monkeypatch.setattr(MyIntrospectionEndpoint, "query_token", spy)
    assert introspect(test_client, "r1", hint)["active"] is True
    assert calls == order


def test_introspect_supported_token_types(test_client, token, monkeypatch):
    """The endpoint only searches the types of SUPPORTED_TOKEN_TYPES."""
    monkeypatch.setattr(
        MyIntrospectionEndpoint, "SUPPORTED_TOKEN_TYPES", ("access_token",)
    )
    assert introspect(test_client, "a1")["active"] is True
    assert introspect(test_client, "r1", "refresh_token") == {"active": False}


class PrefixTokens(IntrospectionTokenFormat):
    """Tokens of the form "prefix:client_id", for the tests."""

    def __init__(self, token_type="access_token"):
        self.TOKEN_TYPE = token_type

    def query_token(self, token_string):
        if token_string.startswith("prefix:"):
            return Token(client_id=token_string.split(":")[1], scope="profile")

    def introspect_token(self, token, request):
        return {"active": True, "client_id": token.client_id}


def test_introspect_token_format(app, test_client, server, token, resource_server):
    """The registered formats are searched before query_token."""
    endpoint = server._endpoints["introspection"][0]
    endpoint.register_token_format(PrefixTokens())
    try:
        payload = introspect(test_client, "prefix:client-id", None, "resource-server")
        assert payload == {"active": True, "client_id": "client-id"}
        assert introspect(test_client, "a1")["active"] is True
        assert introspect(test_client, "prefix") == {"active": False}
    finally:
        endpoint.token_formats.clear()


def test_introspect_refresh_token_format(test_client, server, resource_server):
    """The tokens of a refresh token format follow the refresh token rules."""
    endpoint = server._endpoints["introspection"][0]
    endpoint.register_token_format(PrefixTokens("refresh_token"))
    try:
        token_string = "prefix:client-id"
        assert introspect(test_client, token_string, None, "client-id") == {
            "active": True,
            "client_id": "client-id",
        }
        assert introspect(test_client, token_string, None, "resource-server") == {
            "active": False
        }
    finally:
        endpoint.token_formats.clear()


class NotIntrospectableTokens(TokenFormat):
    def query_token(self, token_string):
        return Token(client_id="client-id")


def test_introspect_ignores_other_formats(test_client, server, token):
    """A format that cannot introspect its tokens is not searched."""
    endpoint = server._endpoints["introspection"][0]
    endpoint.register_token_format(NotIntrospectableTokens())
    try:
        assert introspect(test_client, "a1")["active"] is True
        assert introspect(test_client, "unknown") == {"active": False}
    finally:
        endpoint.token_formats.clear()
