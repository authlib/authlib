import pytest
from flask import json
from joserfc import jwt
from joserfc.jwk import OctKey

from authlib.common.urls import url_decode
from authlib.common.urls import urlparse
from authlib.deprecate import AuthlibDeprecationWarning
from authlib.oauth2.rfc6749.grants import (
    AuthorizationCodeGrant as _AuthorizationCodeGrant,
)
from authlib.oidc.backchannel import SessionIDClaimMixin
from authlib.oidc.core.grants import OpenIDCode as _OpenIDCode
from authlib.oidc.core.grants import OpenIDHybridGrant as _OpenIDHybridGrant
from authlib.oidc.core.grants import OpenIDImplicitGrant as _OpenIDImplicitGrant
from tests.util import HMAC_SECRET

from .models import AuthorizationCode
from .models import AuthorizationSession
from .models import CodeGrantMixin
from .models import exists_nonce
from .models import save_authorization_code
from .oauth2_server import create_basic_header

AUTHORIZE_PARAMS = {
    "client_id": "client-id",
    "scope": "openid profile",
    "state": "bar",
    "nonce": "abc",
    "redirect_uri": "https://client.test",
    "user_id": "1",
}


class IDTokenConfigMixin:
    def resolve_client_private_key(self, client):
        return OctKey.import_key(HMAC_SECRET)

    def get_client_claims(self, client):
        return {"iss": "Authlib", "aud": [client.get_client_id()]}

    def exists_nonce(self, nonce, request):
        return exists_nonce(nonce, request)

    def generate_user_info(self, user, scope, claims):
        return user.generate_user_info(scope)


class AuthorizationCodeGrant(CodeGrantMixin, _AuthorizationCodeGrant):
    def save_authorization_code(self, code, request):
        return save_authorization_code(code, request)


class OpenIDCode(SessionIDClaimMixin, IDTokenConfigMixin, _OpenIDCode):
    pass


class OpenIDImplicitGrant(
    SessionIDClaimMixin, IDTokenConfigMixin, _OpenIDImplicitGrant
):
    pass


class OpenIDHybridGrant(SessionIDClaimMixin, IDTokenConfigMixin, _OpenIDHybridGrant):
    def save_authorization_code(self, code, request):
        return save_authorization_code(code, request)


@pytest.fixture(autouse=True)
def server(server):
    server.register_grant(AuthorizationCodeGrant, [OpenIDCode()])
    server.register_grant(OpenIDImplicitGrant)
    server.register_grant(OpenIDHybridGrant)
    return server


@pytest.fixture(autouse=True)
def client(client, db):
    client.set_client_metadata(
        {
            "redirect_uris": ["https://client.test"],
            "scope": "openid profile",
            "response_types": ["code", "id_token", "code id_token"],
            "grant_types": ["authorization_code", "implicit"],
            "id_token_signed_response_alg": "HS256",
        }
    )
    db.session.add(client)
    db.session.commit()
    return client


@pytest.fixture
def session_sid(monkeypatch):
    """Give the authorization sessions a session ID."""
    monkeypatch.setattr(
        AuthorizationSession, "get_sid", lambda self: "session-sid", raising=False
    )


@pytest.fixture
def code_sid(monkeypatch):
    """Give the authorization codes a session ID."""
    monkeypatch.setattr(
        AuthorizationCode, "get_sid", lambda self: "code-sid", raising=False
    )


def decode_id_token(id_token):
    key = OctKey.import_key(HMAC_SECRET)
    return jwt.decode(id_token, key, algorithms=["HS256"]).claims


def authorize(test_client, response_type):
    data = {**AUTHORIZE_PARAMS, "response_type": response_type}
    rv = test_client.post("/oauth/authorize", data=data)
    parsed = urlparse.urlparse(rv.location)
    return dict(url_decode(parsed.fragment or parsed.query))


def exchange_code(test_client, code):
    rv = test_client.post(
        "/oauth/token",
        data={
            "grant_type": "authorization_code",
            "redirect_uri": "https://client.test",
            "code": code,
        },
        headers=create_basic_header("client-id", "client-secret"),
    )
    return decode_id_token(json.loads(rv.data)["id_token"])


@pytest.mark.usefixtures("session_sid", "code_sid")
def test_code_flow(test_client):
    """At the token endpoint, the sid of the ID token comes from the
    authorization code."""
    params = authorize(test_client, "code")
    claims = exchange_code(test_client, params["code"])
    assert claims["sid"] == "code-sid"


@pytest.mark.usefixtures("session_sid")
def test_implicit_flow(test_client):
    """At the authorization endpoint, the sid of the ID token comes from the
    authorization session."""
    params = authorize(test_client, "id_token")
    claims = decode_id_token(params["id_token"])
    assert claims["sid"] == "session-sid"
    assert claims["nonce"] == "abc"


@pytest.mark.usefixtures("session_sid", "code_sid")
def test_hybrid_flow(test_client):
    """In the hybrid flow, the ID token of the authorization endpoint has the
    sid of the session, and the ID token of the token endpoint has the sid of
    the code."""
    params = authorize(test_client, "code id_token")
    assert decode_id_token(params["id_token"])["sid"] == "session-sid"
    claims = exchange_code(test_client, params["code"])
    assert claims["sid"] == "code-sid"


def test_unknown_session_id(test_client, monkeypatch):
    """When get_sid returns None, the ID tokens have no sid."""
    monkeypatch.setattr(
        AuthorizationSession, "get_sid", lambda self: None, raising=False
    )
    monkeypatch.setattr(AuthorizationCode, "get_sid", lambda self: None, raising=False)
    params = authorize(test_client, "code id_token")
    assert "sid" not in decode_id_token(params["id_token"])
    assert "sid" not in exchange_code(test_client, params["code"])


@pytest.mark.parametrize("authorization_session", [None], indirect=True)
def test_without_authorization_session(test_client, authorization_session):
    """Without an authorization session, the ID token of the authorization
    endpoint has no sid."""
    with pytest.warns(AuthlibDeprecationWarning, match="authorization session"):
        params = authorize(test_client, "id_token")

    assert "sid" not in decode_id_token(params["id_token"])
