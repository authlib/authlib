import time

import pytest
from flask import json

from authlib.oauth2.rfc6749 import InvalidGrantError
from authlib.oauth2.rfc8628 import (
    DeviceAuthorizationEndpoint as _DeviceAuthorizationEndpoint,
)
from authlib.oauth2.rfc8628 import DeviceCodeGrant as _DeviceCodeGrant
from authlib.oauth2.rfc8628 import DeviceCredentialDict

from .models import Client
from .models import Token
from .models import User
from .models import db
from .oauth2_server import create_basic_header

device_credentials = {
    "valid-device": {
        "client_id": "client-id",
        "expires_in": 1800,
        "user_code": "code",
    },
    "expired-token": {
        "client_id": "client-id",
        "expires_in": -100,
        "user_code": "none",
    },
    "invalid-client": {
        "client_id": "invalid",
        "expires_in": 1800,
        "user_code": "none",
    },
    "denied-code": {
        "client_id": "client-id",
        "expires_in": 1800,
        "user_code": "denied",
    },
    "grant-code": {
        "client_id": "client-id",
        "expires_in": 1800,
        "user_code": "code",
    },
    "pending-code": {
        "client_id": "client-id",
        "expires_in": 1800,
        "user_code": "none",
    },
}


class DeviceCodeGrant(_DeviceCodeGrant):
    def query_device_credential(self, device_code):
        data = device_credentials.get(device_code)
        if not data:
            return None

        now = int(time.time())
        data["expires_at"] = now + data["expires_in"]
        data["device_code"] = device_code
        data["scope"] = "profile"
        data["interval"] = 5
        data["verification_uri"] = "https://resource.test/activate"
        return DeviceCredentialDict(data)

    def query_user_grant(self, user_code):
        if user_code == "code":
            return db.session.get(User, 1), True
        if user_code == "denied":
            return db.session.get(User, 1), False
        return None

    def should_slow_down(self, credential):
        return False


saved_credentials = []


class DeviceAuthorizationEndpoint(_DeviceAuthorizationEndpoint):
    def get_verification_uri(self):
        return "https://resource.test/activate"

    def save_device_credential(self, client_id, scope, data):
        saved_credentials.append({"client_id": client_id, "scope": scope})


@pytest.fixture(autouse=True)
def server(server, app):
    server.register_grant(DeviceCodeGrant)

    @app.route("/device_authorize", methods=["POST"])
    def device_authorize():
        name = DeviceAuthorizationEndpoint.ENDPOINT_NAME
        return server.create_endpoint_response(name)

    server.register_endpoint(DeviceAuthorizationEndpoint)

    return server


@pytest.fixture(autouse=True)
def client(client, db):
    client.set_client_metadata(
        {
            "redirect_uris": ["https://client.test/authorized"],
            "scope": "profile",
            "grant_types": [DeviceCodeGrant.GRANT_TYPE],
            "token_endpoint_auth_method": "none",
        }
    )
    db.session.add(client)
    db.session.commit()
    return client


def test_invalid_request(test_client):
    rv = test_client.post(
        "/oauth/token",
        data={
            "grant_type": DeviceCodeGrant.GRANT_TYPE,
            "client_id": "test",
        },
    )
    resp = json.loads(rv.data)
    assert resp["error"] == "invalid_request"


@pytest.mark.parametrize("device_code", ["missing", "invalid-client"])
def test_invalid_grant(test_client, device_code):
    """An unknown device code, or one issued to another client, is invalid_grant."""
    rv = test_client.post(
        "/oauth/token",
        data={
            "grant_type": DeviceCodeGrant.GRANT_TYPE,
            "device_code": device_code,
            "client_id": "client-id",
        },
    )
    resp = json.loads(rv.data)
    assert resp["error"] == "invalid_grant"


def test_unauthorized_client(test_client, db, client):
    rv = test_client.post(
        "/oauth/token",
        data={
            "grant_type": DeviceCodeGrant.GRANT_TYPE,
            "device_code": "valid-device",
            "client_id": "invalid",
        },
    )
    resp = json.loads(rv.data)
    assert resp["error"] == "invalid_client"

    client.set_client_metadata(
        {
            "redirect_uris": ["https://client.test/authorized"],
            "scope": "profile",
            "grant_types": ["password"],
            "token_endpoint_auth_method": "none",
        }
    )
    db.session.add(client)
    db.session.commit()

    rv = test_client.post(
        "/oauth/token",
        data={
            "grant_type": DeviceCodeGrant.GRANT_TYPE,
            "device_code": "valid-device",
            "client_id": "client-id",
        },
    )
    resp = json.loads(rv.data)
    assert resp["error"] == "unauthorized_client"


def test_invalid_client(test_client):
    rv = test_client.post(
        "/oauth/token",
        data={
            "grant_type": DeviceCodeGrant.GRANT_TYPE,
            "device_code": "invalid-client",
            "client_id": "invalid",
        },
    )
    resp = json.loads(rv.data)
    assert resp["error"] == "invalid_client"


def test_expired_token(test_client):
    rv = test_client.post(
        "/oauth/token",
        data={
            "grant_type": DeviceCodeGrant.GRANT_TYPE,
            "device_code": "expired-token",
            "client_id": "client-id",
        },
    )
    resp = json.loads(rv.data)
    assert resp["error"] == "expired_token"


def test_denied_by_user(test_client):
    rv = test_client.post(
        "/oauth/token",
        data={
            "grant_type": DeviceCodeGrant.GRANT_TYPE,
            "device_code": "denied-code",
            "client_id": "client-id",
        },
    )
    resp = json.loads(rv.data)
    assert resp["error"] == "access_denied"


def test_authorization_pending(test_client):
    rv = test_client.post(
        "/oauth/token",
        data={
            "grant_type": DeviceCodeGrant.GRANT_TYPE,
            "device_code": "pending-code",
            "client_id": "client-id",
        },
    )
    resp = json.loads(rv.data)
    assert resp["error"] == "authorization_pending"


def test_get_access_token(test_client):
    rv = test_client.post(
        "/oauth/token",
        data={
            "grant_type": DeviceCodeGrant.GRANT_TYPE,
            "device_code": "grant-code",
            "client_id": "client-id",
        },
    )
    resp = json.loads(rv.data)
    assert "access_token" in resp


def request_token(test_client, device_code="grant-code"):
    return test_client.post(
        "/oauth/token",
        data={
            "grant_type": DeviceCodeGrant.GRANT_TYPE,
            "device_code": device_code,
            "client_id": "client-id",
        },
    )


def test_device_code_reusable_by_default(test_client):
    """By default, an approved device code gets new tokens on each request."""
    first = request_token(test_client).json
    second = request_token(test_client).json
    assert first["access_token"] != second["access_token"]


def test_delete_device_credential(test_client, monkeypatch):
    """A deleted device code is denied with invalid_grant, and no token is saved."""
    deleted = set()

    def delete_device_credential(self, credential):
        if credential["device_code"] in deleted:
            raise InvalidGrantError()

        deleted.add(credential["device_code"])

    monkeypatch.setattr(
        DeviceCodeGrant, "delete_device_credential", delete_device_credential
    )

    rv = request_token(test_client)
    assert "access_token" in rv.json
    assert db.session.query(Token).count() == 1

    rv = request_token(test_client)
    assert rv.status_code == 400
    assert rv.json["error"] == "invalid_grant"
    assert db.session.query(Token).count() == 1


def test_missing_client_id(test_client):
    rv = test_client.post("/device_authorize", data={"scope": "profile"})
    assert rv.status_code == 401
    resp = json.loads(rv.data)
    assert resp["error"] == "invalid_client"


def test_client_secret_basic_saves_authenticated_client_id(test_client, db, client):
    # When the client authenticates with HTTP Basic, its id is in the
    # Authorization header rather than the form body, so the saved credential
    # must come from the authenticated client, not request.payload.client_id.
    client.set_client_metadata(
        {
            "scope": "profile",
            "grant_types": [DeviceCodeGrant.GRANT_TYPE],
            "token_endpoint_auth_method": "client_secret_basic",
        }
    )
    db.session.add(client)
    db.session.commit()

    saved_credentials.clear()
    rv = test_client.post(
        "/device_authorize",
        data={"scope": "profile"},
        headers=create_basic_header("client-id", "client-secret"),
    )
    assert rv.status_code == 200
    assert saved_credentials[-1]["client_id"] == "client-id"


def test_authenticate_client_override_without_return(test_client, monkeypatch):
    """An authenticate_client override can set request.client and return
    nothing."""

    def authenticate_client(self, request):
        _DeviceAuthorizationEndpoint.authenticate_client(self, request)

    monkeypatch.setattr(
        DeviceAuthorizationEndpoint, "authenticate_client", authenticate_client
    )
    saved_credentials.clear()
    rv = test_client.post(
        "/device_authorize", data={"scope": "profile", "client_id": "client-id"}
    )
    assert rv.status_code == 200
    assert saved_credentials[-1]["client_id"] == "client-id"


def test_confidential_client_without_secret(test_client, db, client):
    """A confidential client cannot authenticate with its client_id only."""
    client.set_client_metadata(
        {
            "scope": "profile",
            "grant_types": [DeviceCodeGrant.GRANT_TYPE],
            "token_endpoint_auth_method": "client_secret_basic",
        }
    )
    db.session.add(client)
    db.session.commit()

    rv = test_client.post(
        "/device_authorize", data={"scope": "profile", "client_id": "client-id"}
    )
    assert rv.status_code == 401
    assert json.loads(rv.data)["error"] == "invalid_client"


def test_create_authorization_response(test_client):
    client = Client(
        user_id=1,
        client_id="client",
        client_secret="secret",
    )
    db.session.add(client)
    db.session.commit()
    rv = test_client.post(
        "/device_authorize",
        data={
            "client_id": "client-id",
        },
    )
    assert rv.status_code == 200
    resp = json.loads(rv.data)
    assert "device_code" in resp
    assert "user_code" in resp
    assert resp["verification_uri"] == "https://resource.test/activate"
    assert (
        resp["verification_uri_complete"]
        == "https://resource.test/activate?user_code=" + resp["user_code"]
    )


def test_digital_user_code(test_client, monkeypatch):
    """The user code has three groups of three digits."""
    monkeypatch.setattr(DeviceAuthorizationEndpoint, "USER_CODE_TYPE", "digital")
    rv = test_client.post(
        "/device_authorize",
        data={
            "client_id": "client-id",
        },
    )
    assert rv.status_code == 200
    resp = json.loads(rv.data)
    groups = resp["user_code"].split("-")
    assert len(groups) == 3
    assert all(len(group) == 3 and group.isdigit() for group in groups)


def test_device_authorize_resolves_scope(test_client, client, monkeypatch):
    """DeviceAuthorizationEndpoint resolves the scope via get_allowed_scope()."""
    saved_credentials.clear()

    def get_allowed_scope(scope):
        if not scope:
            return "openid profile"
        return "profile" if "profile" in scope.split() else ""

    monkeypatch.setattr(client, "get_allowed_scope", get_allowed_scope)

    rv = test_client.post("/device_authorize", data={"client_id": "client-id"})
    assert rv.status_code == 200
    assert saved_credentials[-1]["scope"] == "openid profile"

    rv = test_client.post(
        "/device_authorize",
        data={"client_id": "client-id", "scope": "profile admin"},
    )
    assert rv.status_code == 200
    assert saved_credentials[-1]["scope"] == "profile"

    monkeypatch.setattr(client, "get_allowed_scope", lambda scope: None)
    rv = test_client.post("/device_authorize", data={"client_id": "client-id"})
    assert rv.status_code == 400
    assert json.loads(rv.data)["error"] == "invalid_scope"


def test_public_client_with_published_methods(test_client, server, monkeypatch):
    """The grant accepts public clients only if the server publishes 'none'."""
    published = ["client_secret_basic"]
    metadata = {"token_endpoint_auth_methods_supported": published}
    monkeypatch.setattr(server, "get_server_metadata", lambda: metadata)
    data = {
        "grant_type": DeviceCodeGrant.GRANT_TYPE,
        "device_code": "valid-device",
        "client_id": "client-id",
    }

    rv = test_client.post("/oauth/token", data=data)
    assert json.loads(rv.data)["error"] == "invalid_client"

    published.append("none")
    rv = test_client.post("/oauth/token", data=data)
    assert "access_token" in json.loads(rv.data)
