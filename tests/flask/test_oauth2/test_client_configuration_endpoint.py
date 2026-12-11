import pytest
from flask import json

from authlib.oauth2.rfc7592 import (
    ClientConfigurationEndpoint as _ClientConfigurationEndpoint,
)
from tests.util import INVALID_JSON_BODIES

from .models import Client
from .models import Token
from .models import db


class ClientConfigurationEndpoint(_ClientConfigurationEndpoint):
    software_statement_alg_values_supported = ["RS256"]

    def authenticate_token(self, request):
        auth_header = request.headers.get("Authorization")
        if auth_header:
            access_token = auth_header.split()[1]
            return Token.query.filter_by(access_token=access_token).first()

    def update_client(self, client, client_metadata, request):
        client.set_client_metadata(client_metadata)
        db.session.add(client)
        db.session.commit()
        return client

    def authenticate_client(self, request):
        client_id = request.uri.split("/")[-1]
        return Client.query.filter_by(client_id=client_id).first()

    def revoke_access_token(self, token, request):
        token.revoked = True
        db.session.add(token)
        db.session.commit()

    def check_permission(self, client, request):
        client_id = request.uri.split("/")[-1]
        return client_id != "unauthorized_client_id"

    def delete_client(self, client, request):
        db.session.delete(client)
        db.session.commit()

    def generate_client_registration_info(self, client, request):
        return {
            "registration_client_uri": request.uri,
            "registration_access_token": request.headers["Authorization"].split(" ")[1],
        }


@pytest.fixture
def metadata():
    return {}


@pytest.fixture(autouse=True)
def server(server, app, metadata):
    @app.route("/configure_client/<client_id>", methods=["PUT", "GET", "DELETE"])
    def configure_client(client_id):
        return server.create_endpoint_response(
            ClientConfigurationEndpoint.ENDPOINT_NAME
        )

    class MyClientConfiguration(ClientConfigurationEndpoint):
        def get_server_metadata(test_client):
            return metadata

    server.register_endpoint(MyClientConfiguration)
    return server


@pytest.fixture(autouse=True)
def client(client, db):
    client.set_client_metadata(
        {
            "client_name": "Authlib",
            "scope": "openid profile",
        }
    )
    db.session.add(client)
    db.session.commit()
    return client


def test_read_client(test_client, client, token):
    assert client.client_name == "Authlib"
    headers = {"Authorization": f"bearer {token.access_token}"}
    rv = test_client.get("/configure_client/client-id", headers=headers)
    resp = json.loads(rv.data)
    assert rv.status_code == 200
    assert resp["client_id"] == client.client_id
    assert resp["client_name"] == "Authlib"
    assert (
        resp["registration_client_uri"] == "http://localhost/configure_client/client-id"
    )
    assert resp["registration_access_token"] == token.access_token

    assert resp["client_secret"] == client.client_secret
    assert resp["client_secret_expires_at"] == 0


def test_read_client_without_secret(test_client, client, token):
    """Per RFC 7591 §3.2.1, a client without secret has neither client_secret
    nor client_secret_expires_at."""
    client.client_secret = None
    db.session.add(client)
    db.session.commit()
    headers = {"Authorization": f"bearer {token.access_token}"}
    rv = test_client.get("/configure_client/client-id", headers=headers)
    resp = json.loads(rv.data)
    assert rv.status_code == 200
    assert "client_secret" not in resp
    assert "client_secret_expires_at" not in resp


def test_read_without_valid_token(test_client):
    rv = test_client.get("/configure_client/client-id")
    resp = json.loads(rv.data)
    assert rv.status_code == 401
    assert "error" not in resp
    assert rv.headers["WWW-Authenticate"] == "Bearer"

    headers = {"Authorization": "bearer invalid_token"}
    rv = test_client.get("/configure_client/client-id", headers=headers)
    resp = json.loads(rv.data)
    assert rv.status_code == 401
    assert resp["error"] == "invalid_token"
    assert rv.headers["WWW-Authenticate"].startswith('Bearer error="invalid_token"')

    headers = {"Authorization": "bearer unauthorized_token"}
    rv = test_client.get(
        "/configure_client/client-id",
        json={"client_id": "client-id", "client_name": "new client_name"},
        headers=headers,
    )
    resp = json.loads(rv.data)
    assert rv.status_code == 401
    assert resp["error"] == "invalid_token"


def test_read_invalid_client(test_client, token):
    # If the client does not exist on this server, the server MUST respond
    # with HTTP 401 Unauthorized, and the registration access token used to
    # make this request SHOULD be immediately revoked.

    headers = {"Authorization": f"bearer {token.access_token}"}
    rv = test_client.get("/configure_client/invalid_client_id", headers=headers)
    resp = json.loads(rv.data)
    assert rv.status_code == 401
    assert resp["error"] == "invalid_token"
    assert token.revoked


def test_read_unauthorized_client(test_client, token):
    # If the client does not have permission to read its record, the server
    # MUST return an HTTP 403 Forbidden.

    client = Client(
        client_id="unauthorized_client_id",
        client_secret="unauthorized_client_secret",
    )
    db.session.add(client)
    token.client_id = "unauthorized_client_id"
    db.session.add(token)

    headers = {"Authorization": f"bearer {token.access_token}"}
    rv = test_client.get("/configure_client/unauthorized_client_id", headers=headers)
    resp = json.loads(rv.data)
    assert rv.status_code == 403
    assert resp["error"] == "unauthorized_client"


def test_update_client(test_client, client, token):
    # Valid values of client metadata fields in this request MUST replace,
    # not augment, the values previously associated with this client.
    # Omitted fields MUST be treated as null or empty values by the server,
    # indicating the client's request to delete them from the client's
    # registration.  The authorization server MAY ignore any null or empty
    # value in the request just as any other value.

    assert client.client_name == "Authlib"
    headers = {"Authorization": f"bearer {token.access_token}"}
    body = {
        "client_id": client.client_id,
        "client_name": "NewAuthlib",
    }
    rv = test_client.put("/configure_client/client-id", json=body, headers=headers)
    resp = json.loads(rv.data)
    assert rv.status_code == 200
    assert resp["client_id"] == client.client_id
    assert resp["client_name"] == "NewAuthlib"
    assert client.client_name == "NewAuthlib"
    assert client.scope == ""


@pytest.mark.parametrize("body", INVALID_JSON_BODIES)
def test_update_body_not_json_object(test_client, token, body):
    """A body that is not a JSON object gets an invalid_request error."""
    headers = {"Authorization": f"bearer {token.access_token}"}
    rv = test_client.put(
        "/configure_client/client-id",
        data=body,
        content_type="application/json",
        headers=headers,
    )
    assert rv.status_code == 400
    assert json.loads(rv.data)["error"] == "invalid_request"


def test_update_without_valid_token(test_client):
    rv = test_client.put("/configure_client/client-id", json={})
    resp = json.loads(rv.data)
    assert rv.status_code == 401
    assert "error" not in resp
    assert rv.headers["WWW-Authenticate"] == "Bearer"

    headers = {"Authorization": "bearer invalid_token"}
    rv = test_client.put("/configure_client/client-id", json={}, headers=headers)
    resp = json.loads(rv.data)
    assert rv.status_code == 401
    assert resp["error"] == "invalid_token"

    headers = {"Authorization": "bearer unauthorized_token"}
    rv = test_client.put(
        "/configure_client/client-id",
        json={"client_id": "client-id", "client_name": "new client_name"},
        headers=headers,
    )
    resp = json.loads(rv.data)
    assert rv.status_code == 401
    assert resp["error"] == "invalid_token"


def test_update_invalid_request(test_client, token):
    headers = {"Authorization": f"bearer {token.access_token}"}

    # The client MUST include its 'client_id' field in the request...
    rv = test_client.put("/configure_client/client-id", json={}, headers=headers)
    resp = json.loads(rv.data)
    assert rv.status_code == 400
    assert resp["error"] == "invalid_request"

    # ... and it MUST be the same as its currently issued client identifier.
    rv = test_client.put(
        "/configure_client/client-id",
        json={"client_id": "invalid_client_id"},
        headers=headers,
    )
    resp = json.loads(rv.data)
    assert rv.status_code == 400
    assert resp["error"] == "invalid_request"

    # The updated client metadata fields request MUST NOT include the
    # 'registration_access_token', 'registration_client_uri',
    # 'client_secret_expires_at', or 'client_id_issued_at' fields
    rv = test_client.put(
        "/configure_client/client-id",
        json={
            "client_id": "client-id",
            "registration_client_uri": "https://client.test",
        },
        headers=headers,
    )
    resp = json.loads(rv.data)
    assert rv.status_code == 400
    assert resp["error"] == "invalid_request"

    # If the client includes the 'client_secret' field in the request,
    # the value of this field MUST match the currently issued client
    # secret for that client.
    rv = test_client.put(
        "/configure_client/client-id",
        json={"client_id": "client-id", "client_secret": "invalid_secret"},
        headers=headers,
    )
    resp = json.loads(rv.data)
    assert rv.status_code == 400
    assert resp["error"] == "invalid_request"


def test_update_invalid_client(test_client, token):
    # If the client does not exist on this server, the server MUST respond
    # with HTTP 401 Unauthorized, and the registration access token used to
    # make this request SHOULD be immediately revoked.

    headers = {"Authorization": f"bearer {token.access_token}"}
    rv = test_client.put(
        "/configure_client/invalid_client_id",
        json={"client_id": "invalid_client_id", "client_name": "new client_name"},
        headers=headers,
    )
    resp = json.loads(rv.data)
    assert rv.status_code == 401
    assert resp["error"] == "invalid_token"


def test_update_unauthorized_client(test_client, token):
    # If the client does not have permission to read its record, the server
    # MUST return an HTTP 403 Forbidden.

    client = Client(
        client_id="unauthorized_client_id",
        client_secret="unauthorized_client_secret",
    )
    db.session.add(client)
    token.client_id = "unauthorized_client_id"
    db.session.add(token)

    headers = {"Authorization": f"bearer {token.access_token}"}
    rv = test_client.put(
        "/configure_client/unauthorized_client_id",
        json={
            "client_id": "unauthorized_client_id",
            "client_name": "new client_name",
        },
        headers=headers,
    )
    resp = json.loads(rv.data)
    assert rv.status_code == 403
    assert resp["error"] == "unauthorized_client"


def test_update_invalid_metadata(test_client, metadata, client, token):
    metadata["token_endpoint_auth_methods_supported"] = ["client_secret_basic"]
    headers = {"Authorization": f"bearer {token.access_token}"}

    # For all metadata fields, the authorization server MAY replace any
    # invalid values with suitable default values, and it MUST return any
    # such fields to the client in the response.
    # If the client attempts to set an invalid metadata field and the
    # authorization server does not set a default value, the authorization
    # server responds with an error as described in [RFC7591].

    body = {
        "client_id": client.client_id,
        "client_name": "NewAuthlib",
        "token_endpoint_auth_method": "invalid_auth_method",
    }
    rv = test_client.put("/configure_client/client-id", json=body, headers=headers)
    resp = json.loads(rv.data)
    assert rv.status_code == 400
    assert resp["error"] == "invalid_client_metadata"


def test_update_unsupported_default_value(test_client, metadata, client, token):
    """Per RFC 7591 §2, an omitted metadata has a default value, which the
    server must support."""
    metadata["grant_types_supported"] = ["client_credentials"]
    headers = {"Authorization": f"bearer {token.access_token}"}
    body = {"client_id": client.client_id, "client_name": "NewAuthlib"}
    rv = test_client.put("/configure_client/client-id", json=body, headers=headers)
    resp = json.loads(rv.data)
    assert rv.status_code == 400
    assert resp["error"] == "invalid_client_metadata"
    assert resp["error_description"] == (
        "The server does not support 'authorization_code', the default value of "
        "the omitted 'grant_types'."
    )


def test_update_scopes_supported(test_client, metadata, token):
    metadata["scopes_supported"] = ["profile", "email"]

    headers = {"Authorization": f"bearer {token.access_token}"}
    body = {
        "client_id": "client-id",
        "scope": "profile email",
        "client_name": "Authlib",
    }
    rv = test_client.put("/configure_client/client-id", json=body, headers=headers)
    resp = json.loads(rv.data)
    assert resp["client_id"] == "client-id"
    assert resp["client_name"] == "Authlib"
    assert resp["scope"] == "profile email"

    headers = {"Authorization": f"bearer {token.access_token}"}
    body = {
        "client_id": "client-id",
        "scope": "",
        "client_name": "Authlib",
    }
    rv = test_client.put("/configure_client/client-id", json=body, headers=headers)
    resp = json.loads(rv.data)
    assert resp["client_id"] == "client-id"
    assert resp["client_name"] == "Authlib"

    body = {
        "client_id": "client-id",
        "scope": "profile email address",
        "client_name": "Authlib",
    }
    rv = test_client.put("/configure_client/client-id", json=body, headers=headers)
    resp = json.loads(rv.data)
    assert resp["error"] in "invalid_client_metadata"


def test_update_response_types_supported(test_client, metadata, token):
    metadata["response_types_supported"] = ["code"]

    headers = {"Authorization": f"bearer {token.access_token}"}
    body = {
        "client_id": "client-id",
        "response_types": ["code"],
        "client_name": "Authlib",
    }
    rv = test_client.put("/configure_client/client-id", json=body, headers=headers)
    resp = json.loads(rv.data)
    assert resp["client_id"] == "client-id"
    assert resp["client_name"] == "Authlib"
    assert resp["response_types"] == ["code"]

    # https://datatracker.ietf.org/doc/html/rfc7592#section-2.2
    # If omitted, the default is that the client will use only the "code"
    # response type.
    body = {"client_id": "client-id", "client_name": "Authlib"}
    rv = test_client.put("/configure_client/client-id", json=body, headers=headers)
    resp = json.loads(rv.data)
    assert "client_id" in resp
    assert resp["client_name"] == "Authlib"
    assert "response_types" not in resp

    body = {
        "client_id": "client-id",
        "response_types": ["code", "token"],
        "client_name": "Authlib",
    }
    rv = test_client.put("/configure_client/client-id", json=body, headers=headers)
    resp = json.loads(rv.data)
    assert resp["error"] in "invalid_client_metadata"


def test_update_grant_types_supported(test_client, metadata, token):
    metadata["grant_types_supported"] = ["authorization_code", "password"]

    headers = {"Authorization": f"bearer {token.access_token}"}
    body = {
        "client_id": "client-id",
        "grant_types": ["password"],
        "client_name": "Authlib",
    }
    rv = test_client.put("/configure_client/client-id", json=body, headers=headers)
    resp = json.loads(rv.data)
    assert resp["client_id"] == "client-id"
    assert resp["client_name"] == "Authlib"
    assert resp["grant_types"] == ["password"]

    # https://datatracker.ietf.org/doc/html/rfc7592#section-2.2
    # If omitted, the default behavior is that the client will use only
    # the "authorization_code" Grant Type.
    body = {"client_id": "client-id", "client_name": "Authlib"}
    rv = test_client.put("/configure_client/client-id", json=body, headers=headers)
    resp = json.loads(rv.data)
    assert "client_id" in resp
    assert resp["client_name"] == "Authlib"
    assert "grant_types" not in resp

    body = {
        "client_id": "client-id",
        "grant_types": ["client_credentials"],
        "client_name": "Authlib",
    }
    rv = test_client.put("/configure_client/client-id", json=body, headers=headers)
    resp = json.loads(rv.data)
    assert resp["error"] in "invalid_client_metadata"


def test_update_token_endpoint_auth_methods_supported(test_client, metadata, token):
    metadata["token_endpoint_auth_methods_supported"] = ["client_secret_basic"]

    headers = {"Authorization": f"bearer {token.access_token}"}
    body = {
        "client_id": "client-id",
        "token_endpoint_auth_method": "client_secret_basic",
        "client_name": "Authlib",
    }
    rv = test_client.put("/configure_client/client-id", json=body, headers=headers)
    resp = json.loads(rv.data)
    assert resp["client_id"] == "client-id"
    assert resp["client_name"] == "Authlib"
    assert resp["token_endpoint_auth_method"] == "client_secret_basic"

    body = {
        "client_id": "client-id",
        "token_endpoint_auth_method": "none",
        "client_name": "Authlib",
    }
    rv = test_client.put("/configure_client/client-id", json=body, headers=headers)
    resp = json.loads(rv.data)
    assert resp["error"] in "invalid_client_metadata"


def test_update_client_without_secret(test_client, client, token):
    """Per RFC 7592 §2.2, a client without secret cannot switch to a method
    that needs one."""
    client.client_secret = None
    client.set_client_metadata(
        {"client_name": "Authlib", "token_endpoint_auth_method": "none"}
    )
    db.session.add(client)
    db.session.commit()
    headers = {"Authorization": f"bearer {token.access_token}"}

    body = {
        "client_id": "client-id",
        "client_name": "Authlib",
        "token_endpoint_auth_method": "client_secret_basic",
    }
    rv = test_client.put("/configure_client/client-id", json=body, headers=headers)
    assert rv.status_code == 400
    assert json.loads(rv.data)["error"] == "invalid_client_metadata"
    assert client.client_metadata["token_endpoint_auth_method"] == "none"

    body = {
        "client_id": "client-id",
        "client_name": "Updated",
        "token_endpoint_auth_method": "none",
    }
    rv = test_client.put("/configure_client/client-id", json=body, headers=headers)
    assert rv.status_code == 200
    assert json.loads(rv.data)["client_name"] == "Updated"


def test_update_confidential_client_without_secret_in_client_info(
    test_client, client, token
):
    """A confidential client whose client_info hides the secret, for instance
    a hashed secret, can still be updated."""
    client.client_secret = None
    client.set_client_metadata(
        {"client_name": "Authlib", "token_endpoint_auth_method": "client_secret_basic"}
    )
    db.session.add(client)
    db.session.commit()
    headers = {"Authorization": f"bearer {token.access_token}"}
    body = {"client_id": "client-id", "client_name": "Updated"}
    rv = test_client.put("/configure_client/client-id", json=body, headers=headers)
    assert rv.status_code == 200
    assert json.loads(rv.data)["client_name"] == "Updated"


def test_update_client_with_secret_to_public(test_client, client, token):
    """A client with a secret can switch to a method without secret."""
    headers = {"Authorization": f"bearer {token.access_token}"}
    body = {
        "client_id": "client-id",
        "client_name": "Authlib",
        "token_endpoint_auth_method": "none",
    }
    rv = test_client.put("/configure_client/client-id", json=body, headers=headers)
    assert rv.status_code == 200
    assert json.loads(rv.data)["token_endpoint_auth_method"] == "none"


def test_delete_client(test_client, client, token):
    assert client.client_name == "Authlib"
    headers = {"Authorization": f"bearer {token.access_token}"}
    rv = test_client.delete("/configure_client/client-id", headers=headers)
    assert rv.status_code == 204
    assert not rv.data
    assert "Content-Type" not in rv.headers


def test_delete_without_valid_token(test_client):
    rv = test_client.delete("/configure_client/client-id")
    resp = json.loads(rv.data)
    assert rv.status_code == 401
    assert "error" not in resp
    assert rv.headers["WWW-Authenticate"] == "Bearer"

    headers = {"Authorization": "bearer invalid_token"}
    rv = test_client.delete("/configure_client/client-id", headers=headers)
    resp = json.loads(rv.data)
    assert rv.status_code == 401
    assert resp["error"] == "invalid_token"

    headers = {"Authorization": "bearer unauthorized_token"}
    rv = test_client.delete(
        "/configure_client/client-id",
        json={"client_id": "client-id", "client_name": "new client_name"},
        headers=headers,
    )
    resp = json.loads(rv.data)
    assert rv.status_code == 401
    assert resp["error"] == "invalid_token"


def test_delete_invalid_client(test_client, token):
    # If the client does not exist on this server, the server MUST respond
    # with HTTP 401 Unauthorized, and the registration access token used to
    # make this request SHOULD be immediately revoked.

    headers = {"Authorization": f"bearer {token.access_token}"}
    rv = test_client.delete("/configure_client/invalid_client_id", headers=headers)
    resp = json.loads(rv.data)
    assert rv.status_code == 401
    assert resp["error"] == "invalid_token"


def test_delete_unauthorized_client(test_client, token):
    # If the client does not have permission to read its record, the server
    # MUST return an HTTP 403 Forbidden.

    client = Client(
        client_id="unauthorized_client_id",
        client_secret="unauthorized_client_secret",
    )
    db.session.add(client)
    token.client_id = "unauthorized_client_id"
    db.session.add(token)

    headers = {"Authorization": f"bearer {token.access_token}"}
    rv = test_client.delete("/configure_client/unauthorized_client_id", headers=headers)
    resp = json.loads(rv.data)
    assert rv.status_code == 403
    assert resp["error"] == "unauthorized_client"


@pytest.fixture
def other_client(db):
    client = Client(client_id="other-client-id", client_secret="other-client-secret")
    client.set_client_metadata({"client_name": "Other"})
    db.session.add(client)
    db.session.commit()
    yield client
    db.session.delete(client)


def test_read_token_of_another_client(test_client, other_client, token):
    """A registration access token cannot read another client."""
    headers = {"Authorization": f"bearer {token.access_token}"}
    rv = test_client.get("/configure_client/other-client-id", headers=headers)
    resp = json.loads(rv.data)
    assert rv.status_code == 401
    assert resp["error"] == "invalid_token"
    assert "client_secret" not in resp


def test_update_token_of_another_client(test_client, other_client, token):
    """A registration access token cannot update another client."""
    headers = {"Authorization": f"bearer {token.access_token}"}
    body = {"client_id": "other-client-id", "client_name": "Hijacked"}
    rv = test_client.put(
        "/configure_client/other-client-id", json=body, headers=headers
    )
    resp = json.loads(rv.data)
    assert rv.status_code == 401
    assert resp["error"] == "invalid_token"
    assert other_client.client_name == "Other"


def test_delete_token_of_another_client(test_client, other_client, token):
    """A registration access token cannot delete another client."""
    headers = {"Authorization": f"bearer {token.access_token}"}
    rv = test_client.delete("/configure_client/other-client-id", headers=headers)
    resp = json.loads(rv.data)
    assert rv.status_code == 401
    assert resp["error"] == "invalid_token"
    assert Client.query.filter_by(client_id="other-client-id").first()


def test_revoke_access_token_legacy_signature(test_client, app, server, token):
    """Subclasses using the (request, token) argument order still work."""

    class LegacyClientConfigurationEndpoint(ClientConfigurationEndpoint):
        ENDPOINT_NAME = "legacy_client_configuration"

        def revoke_access_token(self, request, token):
            token.revoked = True

        def get_server_metadata(self):
            return {}

    server.register_endpoint(LegacyClientConfigurationEndpoint)

    @app.route("/legacy_configure_client/<client_id>", methods=["GET"])
    def legacy_configure_client(client_id):
        return server.create_endpoint_response("legacy_client_configuration")

    headers = {"Authorization": f"bearer {token.access_token}"}
    rv = test_client.get("/legacy_configure_client/invalid_client_id", headers=headers)
    assert rv.status_code == 401
    assert token.revoked


def test_oidc_userinfo_signed_response_alg_default(test_client, server, client, token):
    """RFC 7592 validates OIDC userinfo_signed_response_alg against the default
    algorithms even when get_server_metadata returns an empty dict."""
    from authlib.oauth2.rfc7591 import (
        ClientMetadataClaims as OAuth2ClientMetadataClaims,
    )
    from authlib.oidc.registration import (
        ClientMetadataClaims as OIDCClientMetadataClaims,
    )

    endpoint = server._endpoints[ClientConfigurationEndpoint.ENDPOINT_NAME][0]
    endpoint.claims_classes = [OAuth2ClientMetadataClaims, OIDCClientMetadataClaims]

    headers = {"Authorization": f"bearer {token.access_token}"}
    rv = test_client.put(
        "/configure_client/client-id",
        json={
            "client_id": "client-id",
            "client_name": "Authlib",
            "userinfo_signed_response_alg": "PS256",
        },
        headers=headers,
    )
    assert rv.status_code == 400
    assert json.loads(rv.data)["error"] == "invalid_client_metadata"

    rv = test_client.put(
        "/configure_client/client-id",
        json={
            "client_id": "client-id",
            "client_name": "Authlib",
            "userinfo_signed_response_alg": "RS256",
        },
        headers=headers,
    )
    assert rv.status_code == 200
    assert json.loads(rv.data)["userinfo_signed_response_alg"] == "RS256"
