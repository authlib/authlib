import pytest
from flask import json

from authlib.integrations.sqla_oauth2 import create_revocation_endpoint
from authlib.oauth2.rfc6749 import TokenFormat
from authlib.oauth2.rfc7009 import RevocationEndpoint as BaseRevocationEndpoint
from authlib.oauth2.rfc7009 import RevocationTokenFormat

from .models import Client
from .models import Token
from .models import db
from .oauth2_server import create_basic_header


@pytest.fixture(autouse=True)
def server(server, app):
    RevocationEndpoint = create_revocation_endpoint(db.session, Token)
    server.register_endpoint(RevocationEndpoint)

    @app.route("/oauth/revoke", methods=["POST"])
    def revoke_token():
        return server.create_endpoint_response("revocation")

    return server


@pytest.fixture(autouse=True)
def client(client, db):
    client.set_client_metadata(
        {
            "scope": "profile",
            "redirect_uris": ["https://client.test/authorized"],
        }
    )
    db.session.add(client)
    db.session.commit()
    return client


def test_invalid_client(test_client):
    rv = test_client.post("/oauth/revoke")
    resp = json.loads(rv.data)
    assert resp["error"] == "invalid_client"

    headers = {"Authorization": "invalid token_string"}
    rv = test_client.post("/oauth/revoke", headers=headers)
    resp = json.loads(rv.data)
    assert resp["error"] == "invalid_client"

    headers = create_basic_header("invalid-client", "client-secret")
    rv = test_client.post("/oauth/revoke", headers=headers)
    resp = json.loads(rv.data)
    assert resp["error"] == "invalid_client"

    headers = create_basic_header("client-id", "invalid-secret")
    rv = test_client.post("/oauth/revoke", headers=headers)
    resp = json.loads(rv.data)
    assert resp["error"] == "invalid_client"


def test_invalid_token(test_client):
    headers = create_basic_header("client-id", "client-secret")
    rv = test_client.post("/oauth/revoke", headers=headers)
    resp = json.loads(rv.data)
    assert resp["error"] == "invalid_request"

    rv = test_client.post(
        "/oauth/revoke",
        data={
            "token": "invalid-token",
        },
        headers=headers,
    )
    assert rv.status_code == 200

    rv = test_client.post(
        "/oauth/revoke",
        data={
            "token": "a1",
            "token_type_hint": "unsupported_token_type",
        },
        headers=headers,
    )
    assert rv.status_code == 200

    rv = test_client.post(
        "/oauth/revoke",
        data={
            "token": "a1",
            "token_type_hint": "refresh_token",
        },
        headers=headers,
    )
    assert rv.status_code == 200


def test_revoke_token_with_hint(test_client, token):
    headers = create_basic_header("client-id", "client-secret")
    rv = test_client.post(
        "/oauth/revoke",
        data={
            "token": "a1",
            "token_type_hint": "access_token",
        },
        headers=headers,
    )
    assert rv.status_code == 200


def test_revoke_token_without_hint(test_client, token):
    headers = create_basic_header("client-id", "client-secret")
    rv = test_client.post(
        "/oauth/revoke",
        data={
            "token": "a1",
        },
        headers=headers,
    )
    assert rv.status_code == 200
    assert token.is_revoked()
    assert token.is_refresh_token_active()


def test_revoke_refresh_token_without_hint(test_client, token):
    """Per RFC 7009 §2.1, revoking a refresh token also revokes the access
    token."""
    headers = create_basic_header("client-id", "client-secret")
    rv = test_client.post(
        "/oauth/revoke",
        data={"token": token.refresh_token},
        headers=headers,
    )
    assert rv.status_code == 200
    assert token.is_revoked()
    assert not token.is_refresh_token_active()


def test_revoke_token_bound_to_client(test_client, token):
    client2 = Client(
        user_id=1,
        client_id="client-id-2",
        client_secret="client-secret-2",
    )
    client2.set_client_metadata(
        {
            "scope": "profile",
            "redirect_uris": ["https://client.test/authorized"],
        }
    )
    db.session.add(client2)
    db.session.commit()

    headers = create_basic_header("client-id-2", "client-secret-2")
    rv = test_client.post(
        "/oauth/revoke",
        data={
            "token": "a1",
        },
        headers=headers,
    )
    assert rv.status_code == 400
    resp = json.loads(rv.data)
    assert resp["error"] == "invalid_grant"


def test_insecure_transport(test_client, monkeypatch):
    with monkeypatch.context() as m:
        m.delenv("AUTHLIB_INSECURE_TRANSPORT")
        rv = test_client.post("/oauth/revoke", base_url="http://client.test")
    assert rv.status_code == 400
    assert json.loads(rv.data)["error"] == "insecure_transport"


def test_revoke_with_unknown_hint(test_client, client, token):
    """Per RFC 7009 §2.2, an unknown token type hint is ignored."""
    assert token.is_revoked() is False
    headers = create_basic_header("client-id", "client-secret")
    rv = test_client.post(
        "/oauth/revoke",
        data={"token": token.access_token, "token_type_hint": "unknown"},
        headers=headers,
    )
    assert rv.status_code == 200
    assert token.is_revoked() is True


def test_revoke_with_wrong_hint(test_client, token):
    """Per RFC 7009 §2.1, the search is extended when the hint does not match."""
    headers = create_basic_header("client-id", "client-secret")
    rv = test_client.post(
        "/oauth/revoke",
        data={"token": token.refresh_token, "token_type_hint": "access_token"},
        headers=headers,
    )
    assert rv.status_code == 200
    assert not token.is_refresh_token_active()


def test_revoke_with_client_secret_post(test_client, token):
    rv = test_client.post(
        "/oauth/revoke",
        data={
            "token": "a1",
            "client_id": "client-id",
            "client_secret": "client-secret",
        },
    )
    assert rv.status_code == 200
    assert token.is_revoked()


def test_revoke_with_invalid_client_secret_post(test_client, token):
    rv = test_client.post(
        "/oauth/revoke",
        data={
            "token": "a1",
            "client_id": "client-id",
            "client_secret": "invalid-secret",
        },
    )
    assert json.loads(rv.data)["error"] == "invalid_client"
    assert not token.is_revoked()


def test_revoke_with_public_client(test_client, db):
    """Per RFC 7009 §5, public clients can revoke their tokens."""
    public_client = Client(user_id=1, client_id="public-client")
    public_client.set_client_metadata(
        {
            "scope": "profile",
            "redirect_uris": ["https://client.test/authorized"],
            "token_endpoint_auth_method": "none",
        }
    )
    public_token = Token(
        user_id=1,
        client_id="public-client",
        token_type="bearer",
        access_token="public-a1",
        refresh_token="public-r1",
        scope="profile",
        expires_in=3600,
    )
    db.session.add_all([public_client, public_token])
    db.session.commit()

    rv = test_client.post(
        "/oauth/revoke",
        data={"token": "public-a1", "client_id": "public-client"},
    )
    assert rv.status_code == 200
    assert public_token.is_revoked()


def test_restricted_client_auth_methods(server, app, test_client, token):
    class BasicOnlyRevocationEndpoint(create_revocation_endpoint(db.session, Token)):
        ENDPOINT_NAME = "basic_only_revocation"
        CLIENT_AUTH_METHODS = ["client_secret_basic"]

    server.register_endpoint(BasicOnlyRevocationEndpoint)

    @app.route("/oauth/revoke-basic-only", methods=["POST"])
    def revoke_basic_only():
        return server.create_endpoint_response("basic_only_revocation")

    rv = test_client.post(
        "/oauth/revoke-basic-only",
        data={
            "token": "a1",
            "client_id": "client-id",
            "client_secret": "client-secret",
        },
    )
    assert json.loads(rv.data)["error"] == "invalid_client"
    assert not token.is_revoked()


def test_confidential_client_without_secret(test_client, token, client, monkeypatch):
    """A confidential client cannot authenticate with its client_id only."""
    monkeypatch.setattr(
        BaseRevocationEndpoint, "CLIENT_AUTH_METHODS", ["client_secret_basic", "none"]
    )
    rv = test_client.post(
        "/oauth/revoke", data={"token": "a1", "client_id": "client-id"}
    )
    assert rv.status_code == 401
    assert json.loads(rv.data)["error"] == "invalid_client"

    client.set_client_metadata(
        {"scope": "profile", "token_endpoint_auth_method": "none"}
    )
    db.session.add(client)
    db.session.commit()
    rv = test_client.post(
        "/oauth/revoke", data={"token": "a1", "client_id": "client-id"}
    )
    assert rv.status_code == 200


def test_client_secret_post_client_with_basic_auth(test_client, token, client):
    """A client registered with client_secret_post can revoke with HTTP Basic."""
    client.set_client_metadata(
        {"scope": "profile", "token_endpoint_auth_method": "client_secret_post"}
    )
    db.session.add(client)
    db.session.commit()

    headers = create_basic_header("client-id", "client-secret")
    rv = test_client.post("/oauth/revoke", data={"token": "a1"}, headers=headers)
    assert rv.status_code == 200


def revoke(test_client, token_string, hint=None):
    data = {"token": token_string}
    if hint:
        data["token_type_hint"] = hint

    headers = create_basic_header("client-id", "client-secret")
    return test_client.post("/oauth/revoke", data=data, headers=headers)


class PrefixTokens(RevocationTokenFormat):
    """Tokens of the form "prefix:client_id", for the tests."""

    def __init__(self):
        self.revoked = []

    def query_token(self, token_string):
        if token_string.startswith("prefix:"):
            return Token(client_id=token_string.split(":")[1])

    def revoke_token(self, token, request):
        self.revoked.append(token.client_id)


class UnrevocableTokens(TokenFormat):
    def query_token(self, token_string):
        if token_string.startswith("jwt:"):
            return Token(client_id="client-id")


@pytest.fixture
def revocation_endpoint(server):
    endpoint = server._endpoints["revocation"][0]
    yield endpoint
    endpoint.token_formats.clear()


def test_revoke_token_format(test_client, token, revocation_endpoint):
    """The registered formats revoke their own tokens."""
    token_format = PrefixTokens()
    revocation_endpoint.register_token_format(token_format)
    assert revoke(test_client, "prefix:client-id").status_code == 200
    assert token_format.revoked == ["client-id"]

    rv = revoke(test_client, "prefix:other-client")
    assert rv.json["error"] == "invalid_grant"
    assert token_format.revoked == ["client-id"]

    assert revoke(test_client, "a1").status_code == 200
    assert token.is_revoked()


def test_revoke_unsupported_token_format(test_client, revocation_endpoint):
    """Per RFC 7009 §2.2.1, a format without revoke_token is not supported."""
    revocation_endpoint.register_token_format(UnrevocableTokens())
    rv = revoke(test_client, "jwt:token")
    assert rv.status_code == 400
    assert rv.json["error"] == "unsupported_token_type"


def test_revoke_access_token_keeps_refresh_token(test_client, token):
    """Per RFC 7009 §2.1, revoking a refresh token also revokes the access
    token. Revoking an access token keeps the refresh token."""
    assert revoke(test_client, "a1", "refresh_token").status_code == 200
    assert token.access_token_revoked_at
    assert token.is_refresh_token_active()

    assert revoke(test_client, "r1", "access_token").status_code == 200
    assert not token.is_refresh_token_active()


def test_revoke_rejects_dual_client_credentials(test_client, token):
    """RFC 6749 §2.3 & §5.2: sending both HTTP Basic and client_secret in body
    returns 400 invalid_request."""
    headers = create_basic_header("client-id", "client-secret")
    rv = test_client.post(
        "/oauth/revoke",
        data={
            "token": "a1",
            "client_id": "client-id",
            "client_secret": "client-secret",
        },
        headers=headers,
    )
    assert rv.status_code == 400
    assert json.loads(rv.data)["error"] == "invalid_request"
    assert not token.is_revoked()


def test_revoke_failed_authorization_header_returns_401(test_client, token, db):
    """RFC 6749 §5.2: a failed Authorization header returns 401 with
    WWW-Authenticate instead of falling through to none."""
    public_client = Client(user_id=1, client_id="public-client")
    public_client.set_client_metadata(
        {"scope": "profile", "token_endpoint_auth_method": "none"}
    )
    db.session.add(public_client)
    db.session.commit()

    headers = create_basic_header("client-id", "wrong-secret")
    for body_client_id in ("unknown-client", "public-client"):
        rv = test_client.post(
            "/oauth/revoke",
            data={"token": "a1", "client_id": body_client_id},
            headers=headers,
        )
        assert rv.status_code == 401
        assert rv.headers["WWW-Authenticate"].startswith('Basic error="invalid_client"')
        assert json.loads(rv.data)["error"] == "invalid_client"
    assert not token.is_revoked()
