import json
import time

import pytest

from authlib.oauth2.rfc6749 import InvalidGrantError
from authlib.oauth2.rfc6749.grants import RefreshTokenGrant as _RefreshTokenGrant

from .models import Client
from .models import OAuth2Token
from .oauth2_server import create_basic_auth


@pytest.fixture(autouse=True)
def server(server):
    class RefreshTokenGrant(_RefreshTokenGrant):
        def authenticate_refresh_token(self, refresh_token):
            try:
                item = OAuth2Token.objects.get(refresh_token=refresh_token)
                if item.is_refresh_token_active():
                    return item
            except OAuth2Token.DoesNotExist:
                return None

        def authenticate_user(self, credential):
            return credential.user

        def revoke_old_credential(self, credential):
            now = int(time.time())
            revoked = OAuth2Token.objects.filter(
                pk=credential.pk, refresh_token_revoked_at=0
            ).update(access_token_revoked_at=now, refresh_token_revoked_at=now)
            if not revoked:
                raise InvalidGrantError()

    server.register_grant(RefreshTokenGrant)
    return server


@pytest.fixture(autouse=True)
def client(user):
    client = Client(
        user_id=user.pk,
        client_id="client-id",
        client_secret="client-secret",
        scope="",
        grant_type="refresh_token",
        token_endpoint_auth_method="client_secret_basic",
        default_redirect_uri="https://client.test",
    )
    client.save()
    yield client
    client.delete()


def test_invalid_client(factory, server):
    request = factory.post(
        "/oauth/token",
        data={"grant_type": "refresh_token", "refresh_token": "foo"},
    )
    resp = server.create_token_response(request)
    assert resp.status_code == 401
    data = json.loads(resp.content)
    assert data["error"] == "invalid_client"

    request = factory.post(
        "/oauth/token",
        data={"grant_type": "refresh_token", "refresh_token": "foo"},
        HTTP_AUTHORIZATION=create_basic_auth("invalid", "client-secret"),
    )
    resp = server.create_token_response(request)
    assert resp.status_code == 401
    data = json.loads(resp.content)
    assert data["error"] == "invalid_client"


def test_invalid_refresh_token(factory, server):
    auth_header = create_basic_auth("client-id", "client-secret")
    request = factory.post(
        "/oauth/token",
        data={"grant_type": "refresh_token"},
        HTTP_AUTHORIZATION=auth_header,
    )
    resp = server.create_token_response(request)
    assert resp.status_code == 400
    data = json.loads(resp.content)
    assert data["error"] == "invalid_request"
    assert "Missing" in data["error_description"]

    request = factory.post(
        "/oauth/token",
        data={"grant_type": "refresh_token", "refresh_token": "invalid"},
        HTTP_AUTHORIZATION=auth_header,
    )
    resp = server.create_token_response(request)
    assert resp.status_code == 400
    data = json.loads(resp.content)
    assert data["error"] == "invalid_grant"


def test_refresh_token_revoked_by_concurrent_request(
    factory, server, token, monkeypatch
):
    """A refresh token that another request revokes in the meantime is refused."""

    def issue_token(self, user, refresh_token):
        OAuth2Token.objects.filter(pk=refresh_token.pk).update(
            refresh_token_revoked_at=int(time.time())
        )
        return self.generate_token(user=user, scope="profile")

    monkeypatch.setattr(_RefreshTokenGrant, "issue_token", issue_token)
    revoked = record_revoked_tokens(monkeypatch)
    request = factory.post(
        "/oauth/token",
        data={"grant_type": "refresh_token", "refresh_token": "r1"},
        HTTP_AUTHORIZATION=create_basic_auth("client-id", "client-secret"),
    )
    resp = server.create_token_response(request)
    assert resp.status_code == 400
    data = json.loads(resp.content)
    assert data["error"] == "invalid_grant"
    assert "access_token" not in data
    assert revoked == [("r1", "client-id")]


def record_revoked_tokens(monkeypatch):
    revoked = []

    def revoke_refresh_token_tokens(self, refresh_token, client):
        revoked.append((refresh_token, client.client_id))

    monkeypatch.setattr(
        _RefreshTokenGrant, "revoke_refresh_token_tokens", revoke_refresh_token_tokens
    )
    return revoked


def enable_rotation(server, settings, monkeypatch):
    settings.AUTHLIB_OAUTH2_PROVIDER["refresh_token_generator"] = True
    server.load_config(settings.AUTHLIB_OAUTH2_PROVIDER)
    monkeypatch.setattr(_RefreshTokenGrant, "INCLUDE_NEW_REFRESH_TOKEN", True)


def refresh(factory, server, refresh_token):
    request = factory.post(
        "/oauth/token",
        data={"grant_type": "refresh_token", "refresh_token": refresh_token},
        HTTP_AUTHORIZATION=create_basic_auth("client-id", "client-secret"),
    )
    resp = server.create_token_response(request)
    return json.loads(resp.content)


def test_reused_refresh_token(factory, server, token, settings, monkeypatch):
    """A reused refresh token is denied, and the tokens of its grant can be revoked."""
    enable_rotation(server, settings, monkeypatch)
    revoked = record_revoked_tokens(monkeypatch)

    data = refresh(factory, server, "r1")
    assert "refresh_token" in data
    assert revoked == []

    assert refresh(factory, server, "r1")["error"] == "invalid_grant"
    assert revoked == [("r1", "client-id")]

    assert refresh(factory, server, "unknown")["error"] == "invalid_grant"
    assert revoked == [("r1", "client-id"), ("unknown", "client-id")]


def test_reused_refresh_token_revokes_active_token(
    factory, server, token, settings, monkeypatch
):
    """When a stolen refresh token is used first, the legitimate client's
    reuse of it revokes the refresh token the attacker got."""
    enable_rotation(server, settings, monkeypatch)

    def revoke_refresh_token_tokens(self, refresh_token, client):
        item = OAuth2Token.objects.filter(refresh_token=refresh_token).first()
        if not item:
            return
        now = int(time.time())
        OAuth2Token.objects.filter(
            user_id=item.user_id, client_id=item.client_id
        ).update(access_token_revoked_at=now, refresh_token_revoked_at=now)

    monkeypatch.setattr(
        _RefreshTokenGrant, "revoke_refresh_token_tokens", revoke_refresh_token_tokens
    )

    attacker_refresh_token = refresh(factory, server, "r1")["refresh_token"]
    assert refresh(factory, server, "r1")["error"] == "invalid_grant"
    assert refresh(factory, server, attacker_refresh_token)["error"] == "invalid_grant"


def test_reused_refresh_token_not_revoked_by_default(
    factory, server, token, settings, monkeypatch
):
    """By default, a reused refresh token does not revoke the active one."""
    enable_rotation(server, settings, monkeypatch)

    new_refresh_token = refresh(factory, server, "r1")["refresh_token"]
    assert refresh(factory, server, "r1")["error"] == "invalid_grant"
    assert "access_token" in refresh(factory, server, new_refresh_token)


def test_refresh_token_of_another_client(factory, server, token, monkeypatch):
    """A refresh token of another client is denied, and nothing is revoked."""
    token.client_id = "other-client"
    token.save()
    revoked = record_revoked_tokens(monkeypatch)

    assert refresh(factory, server, "r1")["error"] == "invalid_grant"
    assert revoked == []


def test_invalid_scope(factory, server, token):
    server.scopes_supported = ["profile"]
    request = factory.post(
        "/oauth/token",
        data={
            "grant_type": "refresh_token",
            "refresh_token": "r1",
            "scope": "invalid",
        },
        HTTP_AUTHORIZATION=create_basic_auth("client-id", "client-secret"),
    )
    resp = server.create_token_response(request)
    assert resp.status_code == 400
    data = json.loads(resp.content)
    assert data["error"] == "invalid_scope"


def test_authorize_tno_scope(factory, server, token):
    request = factory.post(
        "/oauth/token",
        data={
            "grant_type": "refresh_token",
            "refresh_token": "r1",
        },
        HTTP_AUTHORIZATION=create_basic_auth("client-id", "client-secret"),
    )
    resp = server.create_token_response(request)
    assert resp.status_code == 200
    data = json.loads(resp.content)
    assert "access_token" in data


def test_authorize_token_scope(factory, server, token):
    request = factory.post(
        "/oauth/token",
        data={
            "grant_type": "refresh_token",
            "refresh_token": "r1",
            "scope": "profile",
        },
        HTTP_AUTHORIZATION=create_basic_auth("client-id", "client-secret"),
    )
    resp = server.create_token_response(request)
    assert resp.status_code == 200
    data = json.loads(resp.content)
    assert "access_token" in data


def test_revoke_old_token(factory, server, token):
    request = factory.post(
        "/oauth/token",
        data={
            "grant_type": "refresh_token",
            "refresh_token": "r1",
            "scope": "profile",
        },
        HTTP_AUTHORIZATION=create_basic_auth("client-id", "client-secret"),
    )
    resp = server.create_token_response(request)
    assert resp.status_code == 200
    data = json.loads(resp.content)
    assert "access_token" in data

    resp = server.create_token_response(request)
    assert resp.status_code == 400
