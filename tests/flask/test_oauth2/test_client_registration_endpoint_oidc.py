import pytest
from flask import json

from authlib.oauth2.rfc7591 import ClientMetadataClaims as OAuth2ClientMetadataClaims
from authlib.oauth2.rfc7591 import (
    ClientRegistrationEndpoint as _ClientRegistrationEndpoint,
)
from authlib.oidc.backchannel import (
    ClientMetadataClaims as BackchannelClientMetadataClaims,
)
from authlib.oidc.registration import ClientMetadataClaims as OIDCClientMetadataClaims
from tests.util import read_file_path

from .models import Client
from .models import db


class ClientRegistrationEndpoint(_ClientRegistrationEndpoint):
    software_statement_alg_values_supported = ["RS256"]

    def authenticate_token(self, request):
        auth_header = request.headers.get("Authorization")
        if auth_header:
            request.user_id = 1
            return auth_header

    def resolve_public_key(self, request):
        return read_file_path("rsa_public.pem")

    def save_client(self, client_info, client_metadata, request):
        client = Client(user_id=request.user_id, **client_info)
        client.set_client_metadata(client_metadata)
        db.session.add(client)
        db.session.commit()
        return client


@pytest.fixture
def metadata():
    return {}


@pytest.fixture(autouse=True)
def server(server, app, metadata):
    class MyClientRegistration(ClientRegistrationEndpoint):
        def get_server_metadata(self):
            return metadata

    server.register_endpoint(
        MyClientRegistration(
            claims_classes=[
                OAuth2ClientMetadataClaims,
                OIDCClientMetadataClaims,
                BackchannelClientMetadataClaims,
            ]
        )
    )

    @app.route("/create_client", methods=["POST"])
    def create_client():
        return server.create_endpoint_response("client_registration")

    return server


def test_application_type(test_client):
    # Nominal case
    body = {
        "application_type": "web",
        "client_name": "Authlib",
    }
    rv = test_client.post(
        "/create_client", json=body, headers={"Authorization": "bearer abc"}
    )
    resp = json.loads(rv.data)
    assert "client_id" in resp
    assert resp["client_name"] == "Authlib"
    assert resp["application_type"] == "web"

    # Default case
    # The default, if omitted, is that any algorithm supported by the OP and the RP MAY be used.
    body = {
        "client_name": "Authlib",
    }
    rv = test_client.post(
        "/create_client", json=body, headers={"Authorization": "bearer abc"}
    )
    resp = json.loads(rv.data)
    assert "client_id" in resp
    assert resp["client_name"] == "Authlib"
    assert resp["application_type"] == "web"

    # Error case
    body = {
        "application_type": "invalid",
        "client_name": "Authlib",
    }
    rv = test_client.post(
        "/create_client", json=body, headers={"Authorization": "bearer abc"}
    )
    resp = json.loads(rv.data)
    assert resp["error"] in "invalid_client_metadata"


def test_token_endpoint_auth_signing_alg_supported(test_client, metadata):
    metadata["token_endpoint_auth_signing_alg_values_supported"] = ["RS256", "ES256"]

    # Nominal case
    body = {
        "token_endpoint_auth_signing_alg": "ES256",
        "client_name": "Authlib",
    }
    rv = test_client.post(
        "/create_client", json=body, headers={"Authorization": "bearer abc"}
    )
    resp = json.loads(rv.data)
    assert "client_id" in resp
    assert resp["client_name"] == "Authlib"
    assert resp["token_endpoint_auth_signing_alg"] == "ES256"

    # Default case
    # The default, if omitted, is that any algorithm supported by the OP and the RP MAY be used.
    body = {
        "client_name": "Authlib",
    }
    rv = test_client.post(
        "/create_client", json=body, headers={"Authorization": "bearer abc"}
    )
    resp = json.loads(rv.data)
    assert "client_id" in resp
    assert resp["client_name"] == "Authlib"

    # Error case
    body = {
        "token_endpoint_auth_signing_alg": "RS512",
        "client_name": "Authlib",
    }
    rv = test_client.post(
        "/create_client", json=body, headers={"Authorization": "bearer abc"}
    )
    resp = json.loads(rv.data)
    assert resp["error"] in "invalid_client_metadata"


def test_subject_types_supported(test_client, metadata):
    metadata["subject_types_supported"] = ["public", "pairwise"]

    # Nominal case
    body = {"subject_type": "public", "client_name": "Authlib"}
    rv = test_client.post(
        "/create_client", json=body, headers={"Authorization": "bearer abc"}
    )
    resp = json.loads(rv.data)
    assert "client_id" in resp
    assert resp["client_name"] == "Authlib"
    assert resp["subject_type"] == "public"

    # Error case
    body = {"subject_type": "invalid", "client_name": "Authlib"}
    rv = test_client.post(
        "/create_client", json=body, headers={"Authorization": "bearer abc"}
    )
    resp = json.loads(rv.data)
    assert resp["error"] in "invalid_client_metadata"


def test_id_token_signing_alg_values_supported(test_client, metadata):
    metadata["id_token_signing_alg_values_supported"] = ["RS256", "ES256"]

    # Default
    # The default, if omitted, is RS256.
    body = {"client_name": "Authlib"}
    rv = test_client.post(
        "/create_client", json=body, headers={"Authorization": "bearer abc"}
    )
    resp = json.loads(rv.data)
    assert "client_id" in resp
    assert resp["client_name"] == "Authlib"
    assert resp["id_token_signed_response_alg"] == "RS256"

    # Nominal case
    body = {"id_token_signed_response_alg": "ES256", "client_name": "Authlib"}
    rv = test_client.post(
        "/create_client", json=body, headers={"Authorization": "bearer abc"}
    )
    resp = json.loads(rv.data)
    assert "client_id" in resp
    assert resp["client_name"] == "Authlib"
    assert resp["id_token_signed_response_alg"] == "ES256"

    # Error case
    body = {"id_token_signed_response_alg": "RS512", "client_name": "Authlib"}
    rv = test_client.post(
        "/create_client", json=body, headers={"Authorization": "bearer abc"}
    )
    resp = json.loads(rv.data)
    assert resp["error"] == "invalid_client_metadata"


@pytest.mark.parametrize(
    "response_types",
    [None, ["code"], ["code", "token"], ["code token"]],
)
def test_id_token_signing_alg_values_none(test_client, metadata, response_types):
    """The none alg is accepted for clients that get no ID Token from the
    authorization endpoint."""
    metadata["id_token_signing_alg_values_supported"] = ["none", "RS256", "ES256"]
    body = {"id_token_signed_response_alg": "none", "client_name": "Authlib"}
    if response_types:
        body["response_types"] = response_types
    rv = test_client.post(
        "/create_client", json=body, headers={"Authorization": "bearer abc"}
    )
    resp = json.loads(rv.data)
    assert "client_id" in resp
    assert resp["id_token_signed_response_alg"] == "none"


@pytest.mark.parametrize(
    "response_types",
    [["id_token"], ["code", "id_token token"], ["code id_token"], ["token id_token"]],
)
def test_id_token_signing_alg_values_none_with_id_token(
    test_client, metadata, response_types
):
    """Per OpenID Connect Dynamic Client Registration §2, the none alg MUST NOT be
    used when the client gets an ID Token from the authorization endpoint."""
    metadata["id_token_signing_alg_values_supported"] = ["none", "RS256", "ES256"]
    body = {
        "id_token_signed_response_alg": "none",
        "client_name": "Authlib",
        "response_types": response_types,
    }
    rv = test_client.post(
        "/create_client", json=body, headers={"Authorization": "bearer abc"}
    )
    resp = json.loads(rv.data)
    assert resp["error"] == "invalid_client_metadata"


def test_id_token_encryption_alg_values_supported(test_client, metadata):
    metadata["id_token_encryption_alg_values_supported"] = ["RS256", "ES256"]

    # Default case
    body = {"client_name": "Authlib"}
    rv = test_client.post(
        "/create_client", json=body, headers={"Authorization": "bearer abc"}
    )
    resp = json.loads(rv.data)
    assert "client_id" in resp
    assert resp["client_name"] == "Authlib"
    assert "id_token_encrypted_response_enc" not in resp

    # If id_token_encrypted_response_alg is specified, the default
    # id_token_encrypted_response_enc value is A128CBC-HS256.
    body = {"id_token_encrypted_response_alg": "RS256", "client_name": "Authlib"}
    rv = test_client.post(
        "/create_client", json=body, headers={"Authorization": "bearer abc"}
    )
    resp = json.loads(rv.data)
    assert "client_id" in resp
    assert resp["client_name"] == "Authlib"
    assert resp["id_token_encrypted_response_enc"] == "A128CBC-HS256"

    # Nominal case
    body = {"id_token_encrypted_response_alg": "ES256", "client_name": "Authlib"}
    rv = test_client.post(
        "/create_client", json=body, headers={"Authorization": "bearer abc"}
    )
    resp = json.loads(rv.data)
    assert "client_id" in resp
    assert resp["client_name"] == "Authlib"
    assert resp["id_token_encrypted_response_alg"] == "ES256"

    # Error case
    body = {"id_token_encrypted_response_alg": "RS512", "client_name": "Authlib"}
    rv = test_client.post(
        "/create_client", json=body, headers={"Authorization": "bearer abc"}
    )
    resp = json.loads(rv.data)
    assert resp["error"] in "invalid_client_metadata"


def test_id_token_encryption_enc_values_supported(test_client, metadata):
    metadata["id_token_encryption_enc_values_supported"] = ["A128CBC-HS256", "A256GCM"]

    # Nominal case
    body = {
        "id_token_encrypted_response_alg": "RS256",
        "id_token_encrypted_response_enc": "A256GCM",
        "client_name": "Authlib",
    }
    rv = test_client.post(
        "/create_client", json=body, headers={"Authorization": "bearer abc"}
    )
    resp = json.loads(rv.data)
    assert "client_id" in resp
    assert resp["client_name"] == "Authlib"
    assert resp["id_token_encrypted_response_alg"] == "RS256"
    assert resp["id_token_encrypted_response_enc"] == "A256GCM"

    # Error case: missing id_token_encrypted_response_alg
    body = {"id_token_encrypted_response_enc": "A256GCM", "client_name": "Authlib"}
    rv = test_client.post(
        "/create_client", json=body, headers={"Authorization": "bearer abc"}
    )
    resp = json.loads(rv.data)
    assert resp["error"] in "invalid_client_metadata"

    # Error case: alg not in server metadata
    body = {"id_token_encrypted_response_enc": "A128GCM", "client_name": "Authlib"}
    rv = test_client.post(
        "/create_client", json=body, headers={"Authorization": "bearer abc"}
    )
    resp = json.loads(rv.data)
    assert resp["error"] in "invalid_client_metadata"


def test_userinfo_signing_alg_values_supported(test_client, metadata):
    metadata["userinfo_signing_alg_values_supported"] = ["RS256", "ES256"]

    # Nominal case
    body = {"userinfo_signed_response_alg": "ES256", "client_name": "Authlib"}
    rv = test_client.post(
        "/create_client", json=body, headers={"Authorization": "bearer abc"}
    )
    resp = json.loads(rv.data)
    assert "client_id" in resp
    assert resp["client_name"] == "Authlib"
    assert resp["userinfo_signed_response_alg"] == "ES256"

    # Error case
    body = {"userinfo_signed_response_alg": "RS512", "client_name": "Authlib"}
    rv = test_client.post(
        "/create_client", json=body, headers={"Authorization": "bearer abc"}
    )
    resp = json.loads(rv.data)
    assert resp["error"] in "invalid_client_metadata"


@pytest.mark.parametrize("server_meta", [{}, {"issuer": "https://provider.test"}])
def test_userinfo_signing_alg_values_supported_omitted(
    test_client, metadata, server_meta
):
    """When userinfo_signing_alg_values_supported is omitted, registration
    defaults to the recommended algorithms that UserInfoEndpoint supports."""
    metadata.update(server_meta)
    headers = {"Authorization": "bearer abc"}

    rv = test_client.post(
        "/create_client",
        json={"userinfo_signed_response_alg": "RS256", "client_name": "Authlib"},
        headers=headers,
    )
    assert rv.status_code == 201
    assert json.loads(rv.data)["userinfo_signed_response_alg"] == "RS256"

    rv = test_client.post(
        "/create_client",
        json={"userinfo_signed_response_alg": "PS256", "client_name": "Authlib"},
        headers=headers,
    )
    assert rv.status_code == 400
    assert json.loads(rv.data)["error"] == "invalid_client_metadata"


def test_userinfo_signing_alg_values_supported_empty(test_client, metadata):
    """An empty userinfo_signing_alg_values_supported rejects signed UserInfo
    responses while allowing unsigned JSON responses."""
    metadata["userinfo_signing_alg_values_supported"] = []
    headers = {"Authorization": "bearer abc"}

    rv = test_client.post(
        "/create_client", json={"client_name": "Authlib"}, headers=headers
    )
    assert rv.status_code == 201

    rv = test_client.post(
        "/create_client",
        json={"userinfo_signed_response_alg": "RS256", "client_name": "Authlib"},
        headers=headers,
    )
    assert rv.status_code == 400
    assert json.loads(rv.data)["error"] == "invalid_client_metadata"


def test_userinfo_encryption_alg_values_supported(test_client, metadata):
    metadata["userinfo_encryption_alg_values_supported"] = ["RS256", "ES256"]

    # Nominal case
    body = {"userinfo_encrypted_response_alg": "ES256", "client_name": "Authlib"}
    rv = test_client.post(
        "/create_client", json=body, headers={"Authorization": "bearer abc"}
    )
    resp = json.loads(rv.data)
    assert "client_id" in resp
    assert resp["client_name"] == "Authlib"
    assert resp["userinfo_encrypted_response_alg"] == "ES256"

    # Error case
    body = {"userinfo_encrypted_response_alg": "RS512", "client_name": "Authlib"}
    rv = test_client.post(
        "/create_client", json=body, headers={"Authorization": "bearer abc"}
    )
    resp = json.loads(rv.data)
    assert resp["error"] in "invalid_client_metadata"


def test_userinfo_encryption_enc_values_supported(test_client, metadata):
    metadata["userinfo_encryption_enc_values_supported"] = ["A128CBC-HS256", "A256GCM"]

    # Default case
    body = {"client_name": "Authlib"}
    rv = test_client.post(
        "/create_client", json=body, headers={"Authorization": "bearer abc"}
    )
    resp = json.loads(rv.data)
    assert "client_id" in resp
    assert resp["client_name"] == "Authlib"
    assert "userinfo_encrypted_response_enc" not in resp

    # If userinfo_encrypted_response_alg is specified, the default
    # userinfo_encrypted_response_enc value is A128CBC-HS256.
    body = {"userinfo_encrypted_response_alg": "RS256", "client_name": "Authlib"}
    rv = test_client.post(
        "/create_client", json=body, headers={"Authorization": "bearer abc"}
    )
    resp = json.loads(rv.data)
    assert "client_id" in resp
    assert resp["client_name"] == "Authlib"
    assert resp["userinfo_encrypted_response_enc"] == "A128CBC-HS256"

    # Nominal case
    body = {
        "userinfo_encrypted_response_alg": "RS256",
        "userinfo_encrypted_response_enc": "A256GCM",
        "client_name": "Authlib",
    }
    rv = test_client.post(
        "/create_client", json=body, headers={"Authorization": "bearer abc"}
    )
    resp = json.loads(rv.data)
    assert "client_id" in resp
    assert resp["client_name"] == "Authlib"
    assert resp["userinfo_encrypted_response_alg"] == "RS256"
    assert resp["userinfo_encrypted_response_enc"] == "A256GCM"

    # Error case: no userinfo_encrypted_response_alg
    body = {"userinfo_encrypted_response_enc": "A256GCM", "client_name": "Authlib"}
    rv = test_client.post(
        "/create_client", json=body, headers={"Authorization": "bearer abc"}
    )
    resp = json.loads(rv.data)
    assert resp["error"] in "invalid_client_metadata"

    # Error case: alg not in server metadata
    body = {"userinfo_encrypted_response_enc": "A128GCM", "client_name": "Authlib"}
    rv = test_client.post(
        "/create_client", json=body, headers={"Authorization": "bearer abc"}
    )
    resp = json.loads(rv.data)
    assert resp["error"] in "invalid_client_metadata"


def test_acr_values_supported(test_client, metadata):
    metadata["acr_values_supported"] = [
        "urn:mace:incommon:iap:silver",
        "urn:mace:incommon:iap:bronze",
    ]

    # Nominal case
    body = {
        "default_acr_values": ["urn:mace:incommon:iap:silver"],
        "client_name": "Authlib",
    }
    rv = test_client.post(
        "/create_client", json=body, headers={"Authorization": "bearer abc"}
    )
    resp = json.loads(rv.data)
    assert "client_id" in resp
    assert resp["client_name"] == "Authlib"
    assert resp["default_acr_values"] == ["urn:mace:incommon:iap:silver"]

    # Error case
    body = {
        "default_acr_values": [
            "urn:mace:incommon:iap:silver",
            "urn:mace:incommon:iap:gold",
        ],
        "client_name": "Authlib",
    }
    rv = test_client.post(
        "/create_client", json=body, headers={"Authorization": "bearer abc"}
    )
    resp = json.loads(rv.data)
    assert resp["error"] in "invalid_client_metadata"


def test_request_object_signing_alg_values_supported(test_client, metadata):
    metadata["request_object_signing_alg_values_supported"] = ["RS256", "ES256"]

    # Nominal case
    body = {"request_object_signing_alg": "ES256", "client_name": "Authlib"}
    rv = test_client.post(
        "/create_client", json=body, headers={"Authorization": "bearer abc"}
    )
    resp = json.loads(rv.data)
    assert "client_id" in resp
    assert resp["client_name"] == "Authlib"
    assert resp["request_object_signing_alg"] == "ES256"

    # Error case
    body = {"request_object_signing_alg": "RS512", "client_name": "Authlib"}
    rv = test_client.post(
        "/create_client", json=body, headers={"Authorization": "bearer abc"}
    )
    resp = json.loads(rv.data)
    assert resp["error"] in "invalid_client_metadata"


def test_request_object_encryption_alg_values_supported(test_client, metadata):
    metadata["request_object_encryption_alg_values_supported"] = ["RS256", "ES256"]

    # Nominal case
    body = {
        "request_object_encryption_alg": "ES256",
        "client_name": "Authlib",
    }
    rv = test_client.post(
        "/create_client", json=body, headers={"Authorization": "bearer abc"}
    )
    resp = json.loads(rv.data)
    assert "client_id" in resp
    assert resp["client_name"] == "Authlib"
    assert resp["request_object_encryption_alg"] == "ES256"

    # Error case
    body = {
        "request_object_encryption_alg": "RS512",
        "client_name": "Authlib",
    }
    rv = test_client.post(
        "/create_client", json=body, headers={"Authorization": "bearer abc"}
    )
    resp = json.loads(rv.data)
    assert resp["error"] in "invalid_client_metadata"


def test_request_object_encryption_enc_values_supported(test_client, metadata):
    metadata["request_object_encryption_enc_values_supported"] = [
        "A128CBC-HS256",
        "A256GCM",
    ]

    # Default case
    body = {"client_name": "Authlib"}
    rv = test_client.post(
        "/create_client", json=body, headers={"Authorization": "bearer abc"}
    )
    resp = json.loads(rv.data)
    assert "client_id" in resp
    assert resp["client_name"] == "Authlib"
    assert "request_object_encryption_enc" not in resp

    # If request_object_encryption_alg is specified, the default
    # request_object_encryption_enc value is A128CBC-HS256.
    body = {"request_object_encryption_alg": "RS256", "client_name": "Authlib"}
    rv = test_client.post(
        "/create_client", json=body, headers={"Authorization": "bearer abc"}
    )
    resp = json.loads(rv.data)
    assert "client_id" in resp
    assert resp["client_name"] == "Authlib"
    assert resp["request_object_encryption_enc"] == "A128CBC-HS256"

    # Nominal case
    body = {
        "request_object_encryption_alg": "RS256",
        "request_object_encryption_enc": "A256GCM",
        "client_name": "Authlib",
    }
    rv = test_client.post(
        "/create_client", json=body, headers={"Authorization": "bearer abc"}
    )
    resp = json.loads(rv.data)
    assert "client_id" in resp
    assert resp["client_name"] == "Authlib"
    assert resp["request_object_encryption_alg"] == "RS256"
    assert resp["request_object_encryption_enc"] == "A256GCM"

    # Error case: missing request_object_encryption_alg
    body = {
        "request_object_encryption_enc": "A256GCM",
        "client_name": "Authlib",
    }
    rv = test_client.post(
        "/create_client", json=body, headers={"Authorization": "bearer abc"}
    )
    resp = json.loads(rv.data)
    assert resp["error"] in "invalid_client_metadata"

    # Error case: alg not in server metadata
    body = {
        "request_object_encryption_enc": "A128GCM",
        "client_name": "Authlib",
    }
    rv = test_client.post(
        "/create_client", json=body, headers={"Authorization": "bearer abc"}
    )
    resp = json.loads(rv.data)
    assert resp["error"] in "invalid_client_metadata"


def test_require_auth_time(test_client):
    # Default case
    body = {
        "client_name": "Authlib",
    }
    rv = test_client.post(
        "/create_client", json=body, headers={"Authorization": "bearer abc"}
    )
    resp = json.loads(rv.data)
    assert "client_id" in resp
    assert resp["client_name"] == "Authlib"
    assert resp["require_auth_time"] is False

    # Nominal case
    body = {
        "require_auth_time": True,
        "client_name": "Authlib",
    }
    rv = test_client.post(
        "/create_client", json=body, headers={"Authorization": "bearer abc"}
    )
    resp = json.loads(rv.data)
    assert "client_id" in resp
    assert resp["client_name"] == "Authlib"
    assert resp["require_auth_time"] is True

    # Error case
    body = {
        "require_auth_time": "invalid",
        "client_name": "Authlib",
    }
    rv = test_client.post(
        "/create_client", json=body, headers={"Authorization": "bearer abc"}
    )
    resp = json.loads(rv.data)
    assert resp["error"] in "invalid_client_metadata"


def test_redirect_uri(test_client):
    """RFC6749 indicate that fragments are forbidden in redirect_uri.

        The redirection endpoint URI MUST be an absolute URI as defined by
        [RFC3986] Section 4.3.  [...]  The endpoint URI MUST NOT include a
        fragment component.

    https://www.rfc-editor.org/rfc/rfc6749#section-3.1.2
    """
    # Nominal case
    body = {
        "redirect_uris": ["https://client.test"],
        "client_name": "Authlib",
    }
    rv = test_client.post(
        "/create_client", json=body, headers={"Authorization": "bearer abc"}
    )
    resp = json.loads(rv.data)
    assert "client_id" in resp
    assert resp["client_name"] == "Authlib"
    assert resp["redirect_uris"] == ["https://client.test"]

    # Error case
    body = {
        "redirect_uris": ["https://client.test#fragment"],
        "client_name": "Authlib",
    }
    rv = test_client.post(
        "/create_client", json=body, headers={"Authorization": "bearer abc"}
    )
    resp = json.loads(rv.data)
    assert resp["error"] in "invalid_client_metadata"


def test_backchannel_logout_uri(test_client, monkeypatch):
    """An http backchannel_logout_uri is an invalid_client_metadata error for public clients."""
    # Nominal case
    body = {
        "backchannel_logout_uri": "https://client.test/logout",
        "token_endpoint_auth_method": "none",
        "client_name": "Authlib",
    }
    rv = test_client.post(
        "/create_client", json=body, headers={"Authorization": "bearer abc"}
    )
    resp = json.loads(rv.data)
    assert "client_id" in resp
    assert resp["backchannel_logout_uri"] == "https://client.test/logout"

    # Error case
    body = {
        "backchannel_logout_uri": "http://client.test/logout",
        "token_endpoint_auth_method": "none",
        "client_name": "Authlib",
    }
    with monkeypatch.context() as m:
        m.delenv("AUTHLIB_INSECURE_TRANSPORT")
        rv = test_client.post(
            "/create_client", json=body, headers={"Authorization": "bearer abc"}
        )
    assert rv.status_code == 400
    resp = json.loads(rv.data)
    assert resp["error"] == "invalid_client_metadata"


@pytest.mark.parametrize(
    "client_metadata",
    [
        {"default_acr_values": 5},
        {"default_acr_values": [{"acr": "1"}]},
        {"default_max_age": "60"},
        {"response_types": [5], "id_token_signed_response_alg": "none"},
        {"default_max_age": True},
        {"require_auth_time": "true"},
        {"request_uris": "https://client.test/request"},
        {"id_token_signed_response_alg": ["RS256"]},
        {"backchannel_logout_session_required": "true"},
    ],
)
@pytest.mark.parametrize("with_metadata", [True, False])
def test_invalid_metadata_type(test_client, metadata, client_metadata, with_metadata):
    """OpenID Connect client metadata with an unexpected type is refused."""
    if with_metadata:
        metadata["acr_values_supported"] = ["urn:mace:incommon:iap:silver"]

    headers = {"Authorization": "bearer abc"}
    body = {"client_name": "Authlib", **client_metadata}
    rv = test_client.post("/create_client", json=body, headers=headers)
    resp = json.loads(rv.data)
    assert rv.status_code == 400
    assert resp["error"] == "invalid_client_metadata"


def test_default_max_age_float(test_client):
    """default_max_age is a JSON number, so a float is accepted."""
    headers = {"Authorization": "bearer abc"}
    body = {"client_name": "Authlib", "default_max_age": 3600.0}
    rv = test_client.post("/create_client", json=body, headers=headers)
    assert rv.status_code == 201


def test_null_response_types(test_client):
    """A null response_types is ignored by the OpenID Connect checks."""
    headers = {"Authorization": "bearer abc"}
    body = {
        "client_name": "Authlib",
        "response_types": None,
        "id_token_signed_response_alg": "none",
    }
    rv = test_client.post("/create_client", json=body, headers=headers)
    assert rv.status_code == 201


def test_public_client_with_hmac_alg(test_client, metadata):
    """Per OpenID Connect Core §10.1, a client that requests an HMAC algorithm
    gets a secret, even without client authentication."""
    metadata["id_token_signing_alg_values_supported"] = ["RS256", "HS256"]
    body = {
        "client_name": "Authlib",
        "token_endpoint_auth_method": "none",
        "id_token_signed_response_alg": "HS256",
    }
    rv = test_client.post(
        "/create_client", json=body, headers={"Authorization": "bearer abc"}
    )
    resp = json.loads(rv.data)
    assert rv.status_code == 201
    assert resp["client_secret"]
    assert resp["client_secret_expires_at"] == 0


@pytest.mark.parametrize("alg", ["dir", "A128KW", "A256GCMKW", "PBES2-HS256+A128KW"])
def test_public_client_with_symmetric_encryption(test_client, metadata, alg):
    """Per OpenID Connect Core §10.2, a client that requests a symmetric
    encryption algorithm gets a secret, even without client authentication."""
    metadata["id_token_encryption_alg_values_supported"] = [alg]
    body = {
        "client_name": "Authlib",
        "token_endpoint_auth_method": "none",
        "id_token_encrypted_response_alg": alg,
    }
    rv = test_client.post(
        "/create_client", json=body, headers={"Authorization": "bearer abc"}
    )
    resp = json.loads(rv.data)
    assert rv.status_code == 201
    assert resp["client_secret"]


def test_public_client_with_asymmetric_alg(test_client, metadata):
    """A client that uses neither a secret nor an HMAC algorithm gets no
    secret."""
    metadata["id_token_signing_alg_values_supported"] = ["RS256", "HS256"]
    body = {
        "client_name": "Authlib",
        "token_endpoint_auth_method": "none",
        "id_token_signed_response_alg": "RS256",
        "id_token_encrypted_response_alg": "RSA-OAEP",
    }
    metadata["id_token_encryption_alg_values_supported"] = ["RSA-OAEP"]
    rv = test_client.post(
        "/create_client", json=body, headers={"Authorization": "bearer abc"}
    )
    resp = json.loads(rv.data)
    assert rv.status_code == 201
    assert "client_secret" not in resp


def test_oidc_claims_alone():
    """Without the RFC 7591 claims, a confidential client still gets a
    secret: the OpenID Connect claims only ask for one."""
    endpoint = ClientRegistrationEndpoint(claims_classes=[OIDCClientMetadataClaims])
    metadata = {
        "token_endpoint_auth_method": "client_secret_basic",
        "id_token_signed_response_alg": "RS256",
    }
    assert endpoint.needs_client_secret(metadata)


@pytest.mark.parametrize(
    "body,valid",
    [
        (
            {
                "subject_type": "pairwise",
                "redirect_uris": ["https://a.test/cb", "https://b.test/cb"],
            },
            False,
        ),
        (
            {
                "subject_type": "pairwise",
                "redirect_uris": ["https://a.test/cb", "https://b.test/cb"],
                "sector_identifier_uri": "https://a.test/sector.json",
            },
            True,
        ),
        (
            {
                "subject_type": "pairwise",
                "redirect_uris": ["https://a.test/cb", "https://a.test/other"],
            },
            True,
        ),
        (
            {
                "subject_type": "public",
                "redirect_uris": ["https://a.test/cb", "https://b.test/cb"],
            },
            True,
        ),
    ],
)
def test_pairwise_redirect_uris_hosts(test_client, metadata, body, valid):
    """Per OpenID Connect Core §8.1, a pairwise client with several hosts in its
    redirect_uris must register a sector_identifier_uri."""
    metadata["subject_types_supported"] = ["public", "pairwise"]
    rv = test_client.post(
        "/create_client",
        json={"client_name": "Authlib", **body},
        headers={"Authorization": "bearer abc"},
    )
    resp = json.loads(rv.data)
    if valid:
        assert rv.status_code == 201, resp
    else:
        assert resp["error"] == "invalid_client_metadata"


@pytest.mark.parametrize(
    "document,valid",
    [
        (["https://a.test/cb", "https://b.test/cb"], True),
        (["https://a.test/cb"], False),
    ],
)
def test_sector_identifier_uri_document(test_client, monkeypatch, document, valid):
    """Per OpenID Connect Registration §5, the sector identifier document
    must list every redirect_uri, or registration fails."""
    monkeypatch.setattr(
        OIDCClientMetadataClaims,
        "fetch_sector_identifier_document",
        lambda self, uri: document,
    )
    rv = test_client.post(
        "/create_client",
        json={
            "client_name": "Authlib",
            "subject_type": "pairwise",
            "redirect_uris": ["https://a.test/cb", "https://b.test/cb"],
            "sector_identifier_uri": "https://a.test/sector.json",
        },
        headers={"Authorization": "bearer abc"},
    )
    resp = json.loads(rv.data)
    if valid:
        assert rv.status_code == 201, resp
    else:
        assert resp["error"] == "invalid_client_metadata"
