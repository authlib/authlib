import pytest
from flask import json
from joserfc.jwk import OctKey

from authlib.common.urls import add_params_to_uri
from authlib.oauth2.rfc6749.grants import (
    ResourceOwnerPasswordCredentialsGrant as _PasswordGrant,
)
from authlib.oidc.core import OpenIDToken
from tests.util import HMAC_SECRET

from .models import User
from .oauth2_server import create_basic_header


@pytest.fixture(autouse=True)
def client(client, db):
    client.set_client_metadata(
        {
            "scope": "openid profile",
            "grant_types": ["password"],
            "redirect_uris": ["https://client.test/authorized"],
            "id_token_signed_response_alg": "HS256",
        }
    )
    db.session.add(client)
    db.session.commit()
    return client


class IDToken(OpenIDToken):
    def resolve_client_private_key(self, client):
        return OctKey.import_key(HMAC_SECRET)

    def get_client_claims(self, client):
        return {"iss": "Authlib"}

    def generate_user_info(self, user, scopes, claims):
        return user.generate_user_info(scopes)


class PasswordGrant(_PasswordGrant):
    def authenticate_user(self, username, password):
        user = User.query.filter_by(username=username).first()
        if user.check_password(password):
            return user


def register_password_grant(server, extensions=None):
    server.register_grant(PasswordGrant, extensions)


def test_invalid_client(test_client, server):
    register_password_grant(
        server,
    )
    rv = test_client.post(
        "/oauth/token",
        data={
            "grant_type": "password",
            "username": "foo",
            "password": "ok",
        },
    )
    resp = json.loads(rv.data)
    assert resp["error"] == "invalid_client"

    headers = create_basic_header("client-id", "invalid-secret")
    rv = test_client.post(
        "/oauth/token",
        data={
            "grant_type": "password",
            "username": "foo",
            "password": "ok",
        },
        headers=headers,
    )
    resp = json.loads(rv.data)
    assert resp["error"] == "invalid_client"


def test_invalid_scope(test_client, server):
    register_password_grant(
        server,
    )
    server.scopes_supported = ["profile"]
    headers = create_basic_header("client-id", "client-secret")
    rv = test_client.post(
        "/oauth/token",
        data={
            "grant_type": "password",
            "username": "foo",
            "password": "ok",
            "scope": "invalid",
        },
        headers=headers,
    )
    resp = json.loads(rv.data)
    assert resp["error"] == "invalid_scope"


def test_invalid_request(test_client, server):
    register_password_grant(
        server,
    )
    headers = create_basic_header("client-id", "client-secret")

    rv = test_client.get(
        add_params_to_uri(
            "/oauth/token",
            {
                "grant_type": "password",
            },
        ),
        headers=headers,
    )
    resp = json.loads(rv.data)
    assert resp["error"] == "unsupported_grant_type"

    rv = test_client.post(
        "/oauth/token",
        data={
            "grant_type": "password",
        },
        headers=headers,
    )
    resp = json.loads(rv.data)
    assert resp["error"] == "invalid_request"

    rv = test_client.post(
        "/oauth/token",
        data={
            "grant_type": "password",
            "username": "foo",
        },
        headers=headers,
    )
    resp = json.loads(rv.data)
    assert resp["error"] == "invalid_request"

    rv = test_client.post(
        "/oauth/token",
        data={
            "grant_type": "password",
            "username": "foo",
            "password": "wrong",
        },
        headers=headers,
    )
    resp = json.loads(rv.data)
    assert resp["error"] == "invalid_grant"


def test_invalid_grant_type(test_client, server, db, client):
    register_password_grant(server)
    client.set_client_metadata(
        {
            "scope": "openid profile",
            "grant_types": ["invalid"],
            "redirect_uris": ["https://client.test/authorized"],
        }
    )
    db.session.add(client)
    db.session.commit()

    headers = create_basic_header("client-id", "client-secret")
    rv = test_client.post(
        "/oauth/token",
        data={
            "grant_type": "password",
            "username": "foo",
            "password": "ok",
        },
        headers=headers,
    )
    resp = json.loads(rv.data)
    assert resp["error"] == "unauthorized_client"


def test_authorize_token(test_client, server):
    register_password_grant(
        server,
    )
    headers = create_basic_header("client-id", "client-secret")
    rv = test_client.post(
        "/oauth/token",
        data={
            "grant_type": "password",
            "username": "foo",
            "password": "ok",
        },
        headers=headers,
    )
    resp = json.loads(rv.data)
    assert "access_token" in resp


@pytest.mark.parametrize(
    ("grant_types", "has_refresh_token"),
    [(["password"], False), (["password", "refresh_token"], True)],
)
def test_refresh_token_needs_refresh_token_grant(
    app, test_client, server, db, client, grant_types, has_refresh_token
):
    """A refresh token is only issued to a client with the refresh_token grant."""
    app.config.update({"OAUTH2_REFRESH_TOKEN_GENERATOR": True})
    server.load_config(app.config)
    client.set_client_metadata({**client.client_metadata, "grant_types": grant_types})
    db.session.add(client)
    db.session.commit()
    register_password_grant(server)
    headers = create_basic_header("client-id", "client-secret")
    rv = test_client.post(
        "/oauth/token",
        data={"grant_type": "password", "username": "foo", "password": "ok"},
        headers=headers,
    )
    resp = json.loads(rv.data)
    assert ("refresh_token" in resp) is has_refresh_token


def test_token_generator(test_client, server, app):
    m = "tests.flask.test_oauth2.oauth2_server:token_generator"
    app.config.update({"OAUTH2_ACCESS_TOKEN_GENERATOR": m})
    server.load_config(app.config)
    register_password_grant(server)
    headers = create_basic_header("client-id", "client-secret")
    rv = test_client.post(
        "/oauth/token",
        data={
            "grant_type": "password",
            "username": "foo",
            "password": "ok",
        },
        headers=headers,
    )
    resp = json.loads(rv.data)
    assert "access_token" in resp
    assert "c-password.1." in resp["access_token"]


def test_custom_expires_in(test_client, server, app):
    app.config.update({"OAUTH2_TOKEN_EXPIRES_IN": {"password": 1800}})
    server.load_config(app.config)
    register_password_grant(server)
    headers = create_basic_header("client-id", "client-secret")
    rv = test_client.post(
        "/oauth/token",
        data={
            "grant_type": "password",
            "username": "foo",
            "password": "ok",
        },
        headers=headers,
    )
    resp = json.loads(rv.data)
    assert "access_token" in resp
    assert resp["expires_in"] == 1800


def test_id_token_extension(test_client, server):
    register_password_grant(server, extensions=[IDToken()])
    headers = create_basic_header("client-id", "client-secret")
    rv = test_client.post(
        "/oauth/token",
        data={
            "grant_type": "password",
            "username": "foo",
            "password": "ok",
            "scope": "openid profile",
        },
        headers=headers,
    )
    resp = json.loads(rv.data)
    assert "access_token" in resp
    assert "id_token" in resp


def test_default_scope_given_once(test_client, server, client, monkeypatch):
    """The password grant gives the default scope. An empty scope is not
    given the default scope again by the token generator."""
    register_password_grant(server)
    calls = []

    def get_allowed_scope(scope):
        calls.append(scope)
        if not scope:
            return "openid profile"
        return "" if scope == "disallowed" else scope

    monkeypatch.setattr(client, "get_allowed_scope", get_allowed_scope)
    headers = create_basic_header("client-id", "client-secret")

    # Omitted scope gets the default scope
    rv = test_client.post(
        "/oauth/token",
        data={"grant_type": "password", "username": "foo", "password": "ok"},
        headers=headers,
    )
    resp = json.loads(rv.data)
    assert resp["scope"] == "openid profile"
    assert calls == [None, "openid profile"]

    # Disallowed scope resolves once to "" and is not expanded back to default
    calls.clear()
    rv = test_client.post(
        "/oauth/token",
        data={
            "grant_type": "password",
            "username": "foo",
            "password": "ok",
            "scope": "disallowed",
        },
        headers=headers,
    )
    resp = json.loads(rv.data)
    assert "access_token" in resp
    assert "scope" not in resp
    assert calls == ["disallowed"]

    # Returning None rejects with invalid_scope
    monkeypatch.setattr(client, "get_allowed_scope", lambda scope: None)
    rv = test_client.post(
        "/oauth/token",
        data={"grant_type": "password", "username": "foo", "password": "ok"},
        headers=headers,
    )
    assert json.loads(rv.data)["error"] == "invalid_scope"
