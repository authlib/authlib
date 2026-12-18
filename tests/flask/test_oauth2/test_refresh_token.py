import time

import pytest
from flask import json

from authlib.oauth2.rfc6749 import InvalidGrantError
from authlib.oauth2.rfc6749.grants import RefreshTokenGrant as _RefreshTokenGrant

from .models import Token
from .models import User
from .models import db
from .oauth2_server import create_basic_header


@pytest.fixture(autouse=True)
def server(server):
    class RefreshTokenGrant(_RefreshTokenGrant):
        def authenticate_refresh_token(self, refresh_token):
            item = Token.query.filter_by(refresh_token=refresh_token).first()
            if item and item.is_refresh_token_active():
                return item

        def authenticate_user(self, credential):
            return db.session.get(User, credential.user_id)

        def revoke_old_credential(self, credential):
            now = int(time.time())
            revoked = Token.query.filter_by(
                id=credential.id, refresh_token_revoked_at=0
            ).update({"access_token_revoked_at": now, "refresh_token_revoked_at": now})
            db.session.commit()
            if not revoked:
                raise InvalidGrantError()

    server.register_grant(RefreshTokenGrant)
    return server


@pytest.fixture(autouse=True)
def client(client, db):
    client.set_client_metadata(
        {
            "scope": "profile",
            "grant_types": ["refresh_token"],
            "redirect_uris": ["https://client.test/authorized"],
        }
    )
    db.session.add(client)
    db.session.commit()
    return client


def test_invalid_client(test_client):
    rv = test_client.post(
        "/oauth/token",
        data={
            "grant_type": "refresh_token",
            "refresh_token": "foo",
        },
    )
    resp = json.loads(rv.data)
    assert resp["error"] == "invalid_client"

    headers = create_basic_header("invalid-client", "client-secret")
    rv = test_client.post(
        "/oauth/token",
        data={
            "grant_type": "refresh_token",
            "refresh_token": "foo",
        },
        headers=headers,
    )
    resp = json.loads(rv.data)
    assert resp["error"] == "invalid_client"

    headers = create_basic_header("client-id", "invalid-secret")
    rv = test_client.post(
        "/oauth/token",
        data={
            "grant_type": "refresh_token",
            "refresh_token": "foo",
        },
        headers=headers,
    )
    resp = json.loads(rv.data)
    assert resp["error"] == "invalid_client"


def test_invalid_refresh_token(test_client):
    headers = create_basic_header("client-id", "client-secret")
    rv = test_client.post(
        "/oauth/token",
        data={
            "grant_type": "refresh_token",
        },
        headers=headers,
    )
    resp = json.loads(rv.data)
    assert resp["error"] == "invalid_request"
    assert "Missing" in resp["error_description"]

    rv = test_client.post(
        "/oauth/token",
        data={
            "grant_type": "refresh_token",
            "refresh_token": "foo",
        },
        headers=headers,
    )
    resp = json.loads(rv.data)
    assert resp["error"] == "invalid_grant"


def test_invalid_scope(test_client, token):
    headers = create_basic_header("client-id", "client-secret")
    rv = test_client.post(
        "/oauth/token",
        data={
            "grant_type": "refresh_token",
            "refresh_token": "r1",
            "scope": "invalid",
        },
        headers=headers,
    )
    resp = json.loads(rv.data)
    assert resp["error"] == "invalid_scope"


def test_invalid_scope_none(test_client, token):
    token.scope = None
    db.session.add(token)
    db.session.commit()

    headers = create_basic_header("client-id", "client-secret")
    rv = test_client.post(
        "/oauth/token",
        data={
            "grant_type": "refresh_token",
            "refresh_token": "r1",
            "scope": "invalid",
        },
        headers=headers,
    )
    resp = json.loads(rv.data)
    assert resp["error"] == "invalid_scope"


def test_invalid_user(test_client, token):
    token.user_id = 5
    db.session.add(token)
    db.session.commit()

    headers = create_basic_header("client-id", "client-secret")
    rv = test_client.post(
        "/oauth/token",
        data={
            "grant_type": "refresh_token",
            "refresh_token": "r1",
            "scope": "profile",
        },
        headers=headers,
    )
    resp = json.loads(rv.data)
    assert resp["error"] == "invalid_request"


def test_invalid_grant_type(test_client, client, db, token):
    client.set_client_metadata(
        {
            "scope": "profile",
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
            "grant_type": "refresh_token",
            "refresh_token": "r1",
            "scope": "profile",
        },
        headers=headers,
    )
    resp = json.loads(rv.data)
    assert resp["error"] == "unauthorized_client"


def test_authorize_token_no_scope(test_client, token):
    headers = create_basic_header("client-id", "client-secret")
    rv = test_client.post(
        "/oauth/token",
        data={
            "grant_type": "refresh_token",
            "refresh_token": "r1",
        },
        headers=headers,
    )
    resp = json.loads(rv.data)
    assert "access_token" in resp


def test_authorize_token_scope(test_client, token):
    headers = create_basic_header("client-id", "client-secret")
    rv = test_client.post(
        "/oauth/token",
        data={
            "grant_type": "refresh_token",
            "refresh_token": "r1",
            "scope": "profile",
        },
        headers=headers,
    )
    resp = json.loads(rv.data)
    assert "access_token" in resp


def test_revoke_old_credential(test_client, token):
    headers = create_basic_header("client-id", "client-secret")
    rv = test_client.post(
        "/oauth/token",
        data={
            "grant_type": "refresh_token",
            "refresh_token": "r1",
            "scope": "profile",
        },
        headers=headers,
    )
    resp = json.loads(rv.data)
    assert "access_token" in resp

    rv = test_client.post(
        "/oauth/token",
        data={
            "grant_type": "refresh_token",
            "refresh_token": "r1",
            "scope": "profile",
        },
        headers=headers,
    )
    assert rv.status_code == 400
    resp = json.loads(rv.data)
    assert resp["error"] == "invalid_grant"


def test_refresh_token_revoked_by_concurrent_request(test_client, token, monkeypatch):
    """A refresh token that another request revokes in the meantime is refused."""

    def issue_token(self, user, refresh_token):
        Token.query.filter_by(id=refresh_token.id).update(
            {"refresh_token_revoked_at": int(time.time())}, synchronize_session=False
        )
        return self.generate_token(user=user, scope="profile")

    monkeypatch.setattr(_RefreshTokenGrant, "issue_token", issue_token)
    revoked = record_revoked_tokens(monkeypatch)
    rv = test_client.post(
        "/oauth/token",
        data={"grant_type": "refresh_token", "refresh_token": "r1"},
        headers=create_basic_header("client-id", "client-secret"),
    )
    assert rv.status_code == 400
    resp = json.loads(rv.data)
    assert resp["error"] == "invalid_grant"
    assert "access_token" not in resp
    assert revoked == [("r1", "client-id")]


def record_revoked_tokens(monkeypatch):
    revoked = []

    def revoke_refresh_token_tokens(self, refresh_token, client):
        revoked.append((refresh_token, client.client_id))

    monkeypatch.setattr(
        _RefreshTokenGrant, "revoke_refresh_token_tokens", revoke_refresh_token_tokens
    )
    return revoked


def enable_rotation(app, server, monkeypatch):
    app.config.update({"OAUTH2_REFRESH_TOKEN_GENERATOR": True})
    server.load_config(app.config)
    monkeypatch.setattr(_RefreshTokenGrant, "INCLUDE_NEW_REFRESH_TOKEN", True)


def refresh(test_client, refresh_token):
    rv = test_client.post(
        "/oauth/token",
        data={"grant_type": "refresh_token", "refresh_token": refresh_token},
        headers=create_basic_header("client-id", "client-secret"),
    )
    return json.loads(rv.data)


def test_reused_refresh_token(test_client, token, app, server, monkeypatch):
    """A reused refresh token is denied, and the tokens of its grant can be revoked."""
    enable_rotation(app, server, monkeypatch)
    revoked = record_revoked_tokens(monkeypatch)

    resp = refresh(test_client, "r1")
    assert "refresh_token" in resp
    assert revoked == []

    assert refresh(test_client, "r1")["error"] == "invalid_grant"
    assert revoked == [("r1", "client-id")]

    assert refresh(test_client, "unknown")["error"] == "invalid_grant"
    assert revoked == [("r1", "client-id"), ("unknown", "client-id")]


def test_reused_refresh_token_revokes_active_token(
    test_client, token, app, server, monkeypatch
):
    """When a stolen refresh token is used first, the legitimate client's
    reuse of it revokes the refresh token the attacker got."""
    enable_rotation(app, server, monkeypatch)

    def revoke_refresh_token_tokens(self, refresh_token, client):
        item = Token.query.filter_by(refresh_token=refresh_token).first()
        if not item:
            return
        now = int(time.time())
        Token.query.filter_by(user_id=item.user_id, client_id=item.client_id).update(
            {"access_token_revoked_at": now, "refresh_token_revoked_at": now}
        )
        db.session.commit()

    monkeypatch.setattr(
        _RefreshTokenGrant, "revoke_refresh_token_tokens", revoke_refresh_token_tokens
    )

    attacker_refresh_token = refresh(test_client, "r1")["refresh_token"]
    assert refresh(test_client, "r1")["error"] == "invalid_grant"
    assert refresh(test_client, attacker_refresh_token)["error"] == "invalid_grant"


def test_reused_refresh_token_not_revoked_by_default(
    test_client, token, app, server, monkeypatch
):
    """By default, a reused refresh token does not revoke the active one."""
    enable_rotation(app, server, monkeypatch)

    new_refresh_token = refresh(test_client, "r1")["refresh_token"]
    assert refresh(test_client, "r1")["error"] == "invalid_grant"
    assert "access_token" in refresh(test_client, new_refresh_token)


def test_refresh_token_of_another_client(test_client, token, monkeypatch):
    """A refresh token of another client is denied, and nothing is revoked."""
    token.client_id = "other-client"
    db.session.commit()
    revoked = record_revoked_tokens(monkeypatch)

    assert refresh(test_client, "r1")["error"] == "invalid_grant"
    assert revoked == []


def test_token_generator(test_client, token, app, server):
    m = "tests.flask.test_oauth2.oauth2_server:token_generator"
    app.config.update({"OAUTH2_ACCESS_TOKEN_GENERATOR": m})
    server.load_config(app.config)

    headers = create_basic_header("client-id", "client-secret")
    rv = test_client.post(
        "/oauth/token",
        data={
            "grant_type": "refresh_token",
            "refresh_token": "r1",
        },
        headers=headers,
    )
    resp = json.loads(rv.data)
    assert "access_token" in resp
    assert "c-refresh_token.1." in resp["access_token"]


def test_refresh_empty_scope_not_given_default(test_client, client, token, monkeypatch):
    """A refresh token with an empty scope does not get the default scope."""
    token.scope = ""
    db.session.add(token)
    db.session.commit()

    def get_allowed_scope(scope):
        if not scope:
            return "openid profile"
        return scope

    monkeypatch.setattr(client, "get_allowed_scope", get_allowed_scope)

    headers = create_basic_header("client-id", "client-secret")
    rv = test_client.post(
        "/oauth/token",
        data={
            "grant_type": "refresh_token",
            "refresh_token": "r1",
        },
        headers=headers,
    )
    resp = json.loads(rv.data)
    assert "access_token" in resp
    assert "scope" not in resp


def test_refresh_drops_scope_removed_from_client(test_client, client, token, db):
    """A scope that the client may no longer use is removed from the new token."""
    token.scope = "profile email"
    db.session.add(token)
    db.session.commit()

    headers = create_basic_header("client-id", "client-secret")
    rv = test_client.post(
        "/oauth/token",
        data={"grant_type": "refresh_token", "refresh_token": "r1"},
        headers=headers,
    )
    resp = json.loads(rv.data)
    assert resp["scope"] == "profile"
