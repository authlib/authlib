import json
from unittest.mock import Mock

import pytest
from joserfc import jwk
from joserfc import jwt

from authlib.common.security import generate_token
from authlib.common.urls import add_params_to_uri
from authlib.common.urls import url_decode
from authlib.common.urls import url_encode
from authlib.common.urls import urlparse
from authlib.deprecate import AuthlibDeprecationWarning
from authlib.oauth2 import rfc7591
from authlib.oauth2 import rfc9101
from authlib.oauth2.client import OAuth2Client
from authlib.oauth2.multiple_response_types import MultipleResponseTypes
from authlib.oauth2.rfc6749.grants import (
    AuthorizationCodeGrant as _AuthorizationCodeGrant,
)
from authlib.oauth2.rfc6749.grants import ImplicitGrant as _ImplicitGrant
from authlib.oauth2.rfc7636 import CodeChallenge as _CodeChallenge
from authlib.oidc.core import OpenIDCode as _OpenIDCode
from authlib.oidc.core import OpenIDJWTAuthenticationRequest
from authlib.oidc.prompt_create import PromptValues
from tests.util import parse_form
from tests.util import read_file_path

from .models import AuthorizationSession
from .models import Client
from .models import CodeGrantMixin
from .models import exists_nonce
from .models import save_authorization_code
from .oauth2_server import create_basic_header
from .oauth2_server import register_form_post

authorize_url = "/oauth/authorize"

ignore_alg_none_warning = pytest.mark.filterwarnings(
    'ignore:JWS algorithm "none" is deprecated:joserfc.errors.SecurityWarning'
)


@pytest.fixture
def metadata():
    return {}


class ErrorPageAuthorizationSession(AuthorizationSession):
    """An authorization session that does not trust the redirect URIs."""

    def can_redirect_error(self, request, error):
        return False


@pytest.fixture
def error_page(app, server):
    """Return the errors to the user agent instead of redirecting them to the
    client, for the tests that read the errors of the request objects."""
    server.defer_anonymous_errors = False
    app.config["AUTHORIZATION_SESSION"] = ErrorPageAuthorizationSession


@pytest.fixture(autouse=True)
def server(server):
    class AuthorizationCodeGrant(CodeGrantMixin, _AuthorizationCodeGrant):
        TOKEN_ENDPOINT_AUTH_METHODS = [
            "client_secret_basic",
            "client_secret_post",
            "none",
        ]

        def save_authorization_code(self, code, request):
            return save_authorization_code(code, request)

    class OpenIDCode(_OpenIDCode):
        def exists_nonce(self, nonce, request):
            return exists_nonce(nonce, request)

    class CodeChallenge(_CodeChallenge):
        def is_code_challenge_required(self, request):
            return False

    server.register_grant(AuthorizationCodeGrant, [CodeChallenge(), OpenIDCode()])
    return server


@pytest.fixture(autouse=True)
def client_registration_endpoint(app, server, metadata, db):
    class ClientRegistrationEndpoint(rfc7591.ClientRegistrationEndpoint):
        software_statement_alg_values_supported = ["RS256"]

        def authenticate_token(self, request):
            auth_header = request.headers.get("Authorization")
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

        def get_server_metadata(self):
            return metadata

    server.register_endpoint(
        ClientRegistrationEndpoint(
            claims_classes=[
                rfc7591.ClientMetadataClaims,
                rfc9101.ClientMetadataClaims,
            ]
        )
    )

    @app.route("/create_client", methods=["POST"])
    def create_client():
        return server.create_endpoint_response(ClientRegistrationEndpoint.ENDPOINT_NAME)


@pytest.fixture(autouse=True)
def client(client, db):
    client.set_client_metadata(
        {
            "redirect_uris": ["https://client.test"],
            "scope": "profile address",
            "token_endpoint_auth_method": "client_secret_basic",
            "response_types": ["code"],
            "grant_types": ["authorization_code"],
            "jwks": read_file_path("jwks_public.json"),
            "require_signed_request_object": False,
            "request_uris": ["https://client.test/request_object"],
        }
    )
    db.session.add(client)
    db.session.commit()
    return client


def register_request_object_extension(
    server,
    metadata=None,
    request_object=None,
    support_request=True,
    support_request_uri=True,
    extension_cls=rfc9101.JWTAuthenticationRequest,
    use_default_uri_validator=False,
):
    class JWTAuthenticationRequest(extension_cls):
        def resolve_client_jwks(self, client):
            return read_file_path("jwk_public.json")

        def get_request_object(self, request_uri: str):
            return request_object

        def get_server_metadata(self):
            return metadata or {}

        def get_client_require_signed_request_object(self, client):
            return client.client_metadata.get("require_signed_request_object", False)

        def get_client_request_uris(self, client):
            return client.client_metadata.get("request_uris", [])

    extension = JWTAuthenticationRequest(
        support_request=support_request, support_request_uri=support_request_uri
    )
    if not use_default_uri_validator:
        extension.validate_request_uri = lambda uri, client: (
            uri == "https://client.test/request_object"
        )
    server.register_extension(extension)
    return extension


def test_request_parameter_get(test_client, server):
    """Pass the authentication payload in a JWT in the request query parameter."""
    register_request_object_extension(server)
    payload = {"response_type": "code", "client_id": "client-id"}
    request_obj = jwt.encode(
        {"alg": "RS256"}, payload, jwk.import_key(read_file_path("jwk_private.json"))
    )
    url = add_params_to_uri(
        authorize_url, {"client_id": "client-id", "request": request_obj}
    )
    rv = test_client.get(url)
    assert rv.data == b"login"


def test_request_object_created_by_the_client(test_client, server):
    """The server accepts the request object that OAuth2Client creates."""
    register_request_object_extension(server)
    oauth_client = OAuth2Client(
        None,
        client_id="client-id",
        scope="profile",
        redirect_uri="https://client.test",
    )
    url, _ = oauth_client.create_authorization_url(
        authorize_url,
        request_object_key=jwk.import_key(read_file_path("jwk_private.json")),
    )
    rv = test_client.get(url)
    assert rv.data == b"login"


def test_authorization_code_flow_with_request_object(test_client, server):
    """The client sends a request object, then the code is exchanged for a token,
    with the PKCE parameters that only the request object carries."""
    register_request_object_extension(server)
    oauth_client = OAuth2Client(
        None,
        client_id="client-id",
        scope="profile",
        redirect_uri="https://client.test",
        code_challenge_method="S256",
    )
    code_verifier = generate_token(48)
    url, state = oauth_client.create_authorization_url(
        authorize_url,
        code_verifier=code_verifier,
        request_object_key=jwk.import_key(read_file_path("jwk_private.json")),
    )
    assert "code_challenge" not in url

    rv = test_client.get(url)
    assert rv.data == b"login"

    rv = test_client.post(url, data={"user_id": "1"})
    assert rv.status_code == 303
    query = dict(url_decode(urlparse.urlparse(rv.location).query))
    assert query["state"] == state

    data = {
        "grant_type": "authorization_code",
        "code": query["code"],
        "redirect_uri": "https://client.test",
    }
    headers = create_basic_header("client-id", "client-secret")
    rv = test_client.post(
        "/oauth/token", data={**data, "code_verifier": "x" * 48}, headers=headers
    )
    assert rv.json["error"] == "invalid_grant"

    rv = test_client.post(url, data={"user_id": "1"})
    query = dict(url_decode(urlparse.urlparse(rv.location).query))
    rv = test_client.post(
        "/oauth/token",
        data={**data, "code": query["code"], "code_verifier": code_verifier},
        headers=headers,
    )
    assert "access_token" in rv.json


@pytest.mark.usefixtures("error_page")
def test_request_object_created_with_another_key(test_client, server):
    """The server rejects a request object that the client did not sign with
    its registered key."""
    register_request_object_extension(server)
    oauth_client = OAuth2Client(
        None,
        client_id="client-id",
        scope="profile",
        redirect_uri="https://client.test",
    )
    url, _ = oauth_client.create_authorization_url(
        authorize_url,
        request_object_key=jwk.RSAKey.generate_key(2048),
    )
    rv = test_client.get(url)
    assert rv.json["error"] == "invalid_request_object"


@ignore_alg_none_warning
@pytest.mark.usefixtures("error_page")
def test_client_without_keys(test_client, server):
    """A client without keys can send unsigned request objects only."""
    extension = register_request_object_extension(server)
    extension.resolve_client_jwks = lambda client: None
    payload = {"response_type": "code", "client_id": "client-id"}

    request_obj = jwt.encode({"alg": "none"}, payload, None, algorithms=["none"])
    rv = test_client.get(
        add_params_to_uri(
            authorize_url, {"client_id": "client-id", "request": request_obj}
        )
    )
    assert rv.data == b"login"

    request_obj = jwt.encode(
        {"alg": "RS256"}, payload, jwk.import_key(read_file_path("jwk_private.json"))
    )
    rv = test_client.get(
        add_params_to_uri(
            authorize_url, {"client_id": "client-id", "request": request_obj}
        )
    )
    assert rv.json["error"] == "invalid_request_object"


def test_denied_state_in_request_object(test_client, server):
    """When the user denies the request, the state comes from the request
    object."""
    register_request_object_extension(server)
    payload = {"response_type": "code", "client_id": "client-id", "state": "bar"}
    request_obj = jwt.encode(
        {"alg": "RS256"}, payload, jwk.import_key(read_file_path("jwk_private.json"))
    )
    url = add_params_to_uri(
        authorize_url, {"client_id": "client-id", "request": request_obj}
    )
    rv = test_client.post(url)
    params = dict(url_decode(urlparse.urlparse(rv.location).query))
    assert params["error"] == "access_denied"
    assert params["state"] == "bar"


def test_request_uri_parameter_get(test_client, server):
    """Pass the authentication payload in a JWT in the request_uri query parameter."""
    payload = {"response_type": "code", "client_id": "client-id"}
    request_obj = jwt.encode(
        {"alg": "RS256"}, payload, jwk.import_key(read_file_path("jwk_private.json"))
    )
    register_request_object_extension(server, request_object=request_obj)

    url = add_params_to_uri(
        authorize_url,
        {
            "client_id": "client-id",
            "request_uri": "https://client.test/request_object",
        },
    )
    rv = test_client.get(url)
    assert rv.data == b"login"


@pytest.mark.usefixtures("error_page")
def test_request_and_request_uri_parameters(test_client, server):
    """Passing both requests and request_uri parameters should return an error."""

    payload = {"response_type": "code", "client_id": "client-id"}
    request_obj = jwt.encode(
        {"alg": "RS256"}, payload, jwk.import_key(read_file_path("jwk_private.json"))
    )
    register_request_object_extension(server, request_object=request_obj)

    url = add_params_to_uri(
        authorize_url,
        {
            "client_id": "client-id",
            "request": request_obj,
            "request_uri": "https://client.test/request_object",
        },
    )
    rv = test_client.get(url)
    params = json.loads(rv.data)
    assert params["error"] == "invalid_request"
    assert (
        params["error_description"]
        == "The 'request' and 'request_uri' parameters are mutually exclusive."
    )


def test_neither_request_nor_request_uri_parameter(test_client, server):
    """Passing parameters in the query string and not in a request object should still work."""

    register_request_object_extension(server)
    url = add_params_to_uri(
        authorize_url, {"response_type": "code", "client_id": "client-id"}
    )
    rv = test_client.get(url)
    assert rv.data == b"login"


@pytest.mark.usefixtures("error_page")
def test_server_require_request_object(test_client, server, metadata):
    """When server metadata 'require_signed_request_object' is true, request objects must be used."""
    metadata["require_signed_request_object"] = True
    register_request_object_extension(server, metadata=metadata)
    url = add_params_to_uri(
        authorize_url, {"response_type": "code", "client_id": "client-id"}
    )
    rv = test_client.get(url)
    params = json.loads(rv.data)
    assert params["error"] == "invalid_request"
    assert (
        params["error_description"]
        == "Authorization requests for this server must use signed request objects."
    )


@ignore_alg_none_warning
@pytest.mark.usefixtures("error_page")
def test_server_require_request_object_alg_none(test_client, server, metadata):
    """When server metadata 'require_signed_request_object' is true, the JWT alg cannot be none."""

    metadata["require_signed_request_object"] = True
    register_request_object_extension(server, metadata=metadata)
    payload = {"response_type": "code", "client_id": "client-id"}
    request_obj = jwt.encode(
        {"alg": "none"},
        payload,
        jwk.import_key(read_file_path("jwk_private.json")),
        algorithms=["none"],
    )
    url = add_params_to_uri(
        authorize_url, {"client_id": "client-id", "request": request_obj}
    )
    rv = test_client.get(url)
    params = json.loads(rv.data)
    assert params["error"] == "invalid_request_object"
    assert (
        params["error_description"]
        == "The 'alg' of the request object is not accepted."
    )


@pytest.mark.usefixtures("error_page")
def test_client_require_signed_request_object(test_client, client, server, db):
    """When client metadata 'require_signed_request_object' is true, request objects must be used."""

    register_request_object_extension(server)
    client.set_client_metadata(
        {
            "redirect_uris": ["https://client.test"],
            "scope": "profile address",
            "token_endpoint_auth_method": "client_secret_basic",
            "response_types": ["code"],
            "grant_types": ["authorization_code"],
            "jwks": read_file_path("jwks_public.json"),
            "require_signed_request_object": True,
        }
    )
    db.session.add(client)
    db.session.commit()

    url = add_params_to_uri(
        authorize_url, {"response_type": "code", "client_id": "client-id"}
    )
    rv = test_client.get(url)
    params = json.loads(rv.data)
    assert params["error"] == "invalid_request"
    assert (
        params["error_description"]
        == "Authorization requests for this client must use signed request objects."
    )


@ignore_alg_none_warning
@pytest.mark.usefixtures("error_page")
def test_client_require_signed_request_object_alg_none(test_client, client, server, db):
    """When client metadata 'require_signed_request_object' is true, the JWT alg cannot be none."""

    register_request_object_extension(server)
    client.set_client_metadata(
        {
            "redirect_uris": ["https://client.test"],
            "scope": "profile address",
            "token_endpoint_auth_method": "client_secret_basic",
            "response_types": ["code"],
            "grant_types": ["authorization_code"],
            "jwks": read_file_path("jwks_public.json"),
            "require_signed_request_object": True,
        }
    )
    db.session.add(client)
    db.session.commit()

    payload = {"response_type": "code", "client_id": "client-id"}
    request_obj = jwt.encode(
        {"alg": "none"}, payload, jwk.generate_key("oct"), algorithms=["none"]
    )
    url = add_params_to_uri(
        authorize_url, {"client_id": "client-id", "request": request_obj}
    )
    rv = test_client.get(url)
    params = json.loads(rv.data)
    assert params["error"] == "invalid_request_object"
    assert (
        params["error_description"]
        == "The 'alg' of the request object is not accepted."
    )


@pytest.mark.usefixtures("error_page")
def test_unsupported_request_parameter(test_client, server):
    """Passing the request parameter when unsupported should raise a 'request_not_supported' error."""

    register_request_object_extension(server, support_request=False)
    payload = {"response_type": "code", "client_id": "client-id"}
    request_obj = jwt.encode(
        {"alg": "RS256"}, payload, jwk.import_key(read_file_path("jwk_private.json"))
    )
    url = add_params_to_uri(
        authorize_url, {"client_id": "client-id", "request": request_obj}
    )
    rv = test_client.get(url)
    params = json.loads(rv.data)
    assert params["error"] == "request_not_supported"
    assert (
        params["error_description"]
        == "The authorization server does not support the use of the request parameter."
    )


@pytest.mark.usefixtures("error_page")
def test_unsupported_request_uri_parameter(test_client, server):
    """Passing the request parameter when unsupported should raise a 'request_uri_not_supported' error."""

    payload = {"response_type": "code", "client_id": "client-id"}
    request_obj = jwt.encode(
        {"alg": "RS256"}, payload, jwk.import_key(read_file_path("jwk_private.json"))
    )
    register_request_object_extension(
        server, request_object=request_obj, support_request_uri=False
    )

    url = add_params_to_uri(
        authorize_url,
        {
            "client_id": "client-id",
            "request_uri": "https://client.test/request_object",
        },
    )
    rv = test_client.get(url)
    params = json.loads(rv.data)
    assert params["error"] == "request_uri_not_supported"
    assert (
        params["error_description"]
        == "The authorization server does not support the use of the request_uri parameter."
    )


@pytest.mark.usefixtures("error_page")
def test_invalid_request_uri_parameter(test_client, server):
    """Invalid request_uri (or unreachable etc.) should raise a invalid_request_uri error."""

    register_request_object_extension(server)
    url = add_params_to_uri(
        authorize_url,
        {
            "client_id": "client-id",
            "request_uri": "https://client.test/request_object",
        },
    )
    rv = test_client.get(url)
    params = json.loads(rv.data)
    assert params["error"] == "invalid_request_uri"
    assert (
        params["error_description"]
        == "The request_uri in the authorization request returns an error or contains invalid data."
    )


@pytest.mark.usefixtures("error_page")
def test_invalid_request_object(test_client, server):
    """Invalid request object should raise a invalid_request_object error."""

    register_request_object_extension(server)
    url = add_params_to_uri(
        authorize_url,
        {
            "client_id": "client-id",
            "request": "invalid",
        },
    )
    rv = test_client.get(url)
    params = json.loads(rv.data)
    assert params["error"] == "invalid_request_object"
    assert (
        params["error_description"]
        == "The request parameter contains an invalid Request Object."
    )


def test_missing_client_id(test_client, server):
    """The client_id parameter is mandatory."""

    register_request_object_extension(server)
    payload = {"response_type": "code", "client_id": "client-id"}
    request_obj = jwt.encode(
        {"alg": "RS256"}, payload, jwk.import_key(read_file_path("jwk_private.json"))
    )
    url = add_params_to_uri(authorize_url, {"request": request_obj})

    rv = test_client.get(url)
    assert rv.status_code == 400
    params = json.loads(rv.data)
    assert params["error"] == "invalid_client"
    assert params["error_description"] == "Missing 'client_id' parameter."


def test_invalid_client_id(test_client, server):
    """The client_id parameter is mandatory."""

    register_request_object_extension(server)
    payload = {"response_type": "code", "client_id": "invalid"}
    request_obj = jwt.encode(
        {"alg": "RS256"}, payload, jwk.import_key(read_file_path("jwk_private.json"))
    )
    url = add_params_to_uri(
        authorize_url, {"client_id": "invalid", "request": request_obj}
    )

    rv = test_client.get(url)
    assert rv.status_code == 400
    params = json.loads(rv.data)
    assert params["error"] == "invalid_client"
    assert params["error_description"] == "The client does not exist on this server."


@pytest.mark.usefixtures("error_page")
def test_different_client_id(test_client, server):
    """The client_id parameter should be the same in the request payload and the request object."""

    register_request_object_extension(server)
    payload = {"response_type": "code", "client_id": "other-code-client"}
    request_obj = jwt.encode(
        {"alg": "RS256"}, payload, jwk.import_key(read_file_path("jwk_private.json"))
    )
    url = add_params_to_uri(
        authorize_url, {"client_id": "client-id", "request": request_obj}
    )
    rv = test_client.get(url)
    params = json.loads(rv.data)
    assert params["error"] == "invalid_request"
    assert (
        params["error_description"]
        == "The 'client_id' claim from the request parameters and the request object claims don't match."
    )


@pytest.mark.usefixtures("error_page")
def test_request_param_in_request_object(test_client, server):
    """The request and request_uri parameters should not be present in the request object."""

    register_request_object_extension(server)
    payload = {
        "response_type": "code",
        "client_id": "client-id",
        "request_uri": "https://client.test/request_object",
    }
    request_obj = jwt.encode(
        {"alg": "RS256"}, payload, jwk.import_key(read_file_path("jwk_private.json"))
    )
    url = add_params_to_uri(
        authorize_url, {"client_id": "client-id", "request": request_obj}
    )
    rv = test_client.get(url)
    params = json.loads(rv.data)
    assert params["error"] == "invalid_request"
    assert (
        params["error_description"]
        == "The 'request' and 'request_uri' parameters must not be included in the request object."
    )


def _signed_request_object(**claims):
    payload = {"response_type": "code", "client_id": "client-id", **claims}
    return jwt.encode(
        {"alg": "RS256"}, payload, jwk.import_key(read_file_path("jwk_private.json"))
    )


def _error_request_params(name):
    """Return the query parameters of an authorization request that triggers
    the error of the same name, and the extension to register."""
    if name == "request_not_supported":
        return {"request": _signed_request_object()}, {"support_request": False}
    if name == "request_uri_not_supported":
        return (
            {"request_uri": "https://client.test/request_object"},
            {"support_request_uri": False},
        )
    if name == "invalid_request_uri":
        return {"request_uri": "https://client.test/other"}, {}
    if name == "invalid_request_object":
        return {"request": "invalid"}, {}
    if name == "invalid_request":
        return {
            "request": _signed_request_object(),
            "request_uri": "https://client.test/request_object",
        }, {}
    raise ValueError(name)


ERROR_NAMES = [
    "request_not_supported",
    "request_uri_not_supported",
    "invalid_request_uri",
    "invalid_request_object",
    "invalid_request",
]


@pytest.mark.parametrize("error", ERROR_NAMES)
def test_error_redirected_with_state_without_redirect_uri(test_client, server, error):
    """The error goes to the registered redirect URI of the client with the
    state, when the request has no redirect_uri parameter."""
    params, extension_kwargs = _error_request_params(error)
    register_request_object_extension(server, **extension_kwargs)
    url = add_params_to_uri(
        authorize_url,
        {"client_id": "client-id", "state": "foo", "user_id": "1", **params},
    )
    rv = test_client.get(url)
    assert rv.status_code == 303
    location = urlparse.urlparse(rv.location)
    assert f"{location.scheme}://{location.netloc}{location.path}" == (
        "https://client.test"
    )
    query = dict(url_decode(location.query))
    assert query["error"] == error
    assert query["state"] == "foo"


@pytest.mark.parametrize("error", ERROR_NAMES)
def test_error_redirected_to_registered_redirect_uri(test_client, server, error):
    """The redirect_uri parameter is used when the client registered it."""
    params, extension_kwargs = _error_request_params(error)
    register_request_object_extension(server, **extension_kwargs)
    url = add_params_to_uri(
        authorize_url,
        {
            "client_id": "client-id",
            "redirect_uri": "https://client.test",
            "state": "foo",
            "user_id": "1",
            **params,
        },
    )
    rv = test_client.get(url)
    assert rv.status_code == 303
    query = dict(url_decode(urlparse.urlparse(rv.location).query))
    assert query["error"] == error
    assert query["state"] == "foo"


def test_error_after_request_object_decoding_redirected(test_client, server):
    """Errors about the content of the request object are redirected too."""
    register_request_object_extension(server)
    url = add_params_to_uri(
        authorize_url,
        {
            "client_id": "client-id",
            "request": _signed_request_object(client_id="other-code-client"),
            "state": "foo",
            "user_id": "1",
        },
    )
    rv = test_client.get(url)
    assert rv.status_code == 303
    query = dict(url_decode(urlparse.urlparse(rv.location).query))
    assert query["error"] == "invalid_request"
    assert query["state"] == "foo"


def test_parameter_type_error_redirected(test_client, server):
    """The type errors of the parameters that the grant declares are redirected
    too."""
    register_request_object_extension(server)
    url = add_params_to_uri(
        authorize_url,
        {
            "client_id": "client-id",
            "request": _signed_request_object(code_challenge=123, state="foo"),
            "user_id": "1",
        },
    )
    rv = test_client.get(url)
    assert rv.status_code == 303
    query = dict(url_decode(urlparse.urlparse(rv.location).query))
    assert query["error"] == "invalid_request_object"
    assert query["state"] == "foo"


@pytest.mark.parametrize("error", ERROR_NAMES)
def test_error_uses_query_response_mode(test_client, server, error):
    """An error about the request object uses the response_mode of the
    query."""
    register_form_post(server)
    params, extension_kwargs = _error_request_params(error)
    register_request_object_extension(server, **extension_kwargs)
    url = add_params_to_uri(
        authorize_url,
        {
            "client_id": "client-id",
            "response_mode": "form_post",
            "state": "foo",
            "user_id": "1",
            **params,
        },
    )
    rv = test_client.get(url)
    assert rv.status_code == 200
    form = parse_form(rv.data)
    assert form.action == "https://client.test"
    assert form.values["error"] == error
    assert form.values["state"] == "foo"


def test_error_after_request_object_decoding_uses_query_response_mode(
    test_client, server
):
    """An error about the content of the request object uses the
    response_mode of the query, not the one of the request object."""
    register_form_post(server)
    register_request_object_extension(server)
    request_object = _signed_request_object(
        client_id="other-code-client", response_mode="query"
    )
    url = add_params_to_uri(
        authorize_url,
        {
            "client_id": "client-id",
            "request": request_object,
            "response_mode": "form_post",
            "state": "foo",
            "user_id": "1",
        },
    )
    rv = test_client.get(url)
    assert rv.status_code == 200
    form = parse_form(rv.data)
    assert form.values["error"] == "invalid_request"
    assert form.values["state"] == "foo"


def test_parameter_type_error_uses_request_object_response_mode(test_client, server):
    """A type error of a parameter that the grant declares uses the
    response_mode of the request object."""
    register_form_post(server)
    register_request_object_extension(server)
    request_object = _signed_request_object(
        code_challenge=123, response_mode="form_post", state="foo"
    )
    url = add_params_to_uri(
        authorize_url,
        {"client_id": "client-id", "request": request_object, "user_id": "1"},
    )
    rv = test_client.get(url)
    assert rv.status_code == 200
    form = parse_form(rv.data)
    assert form.values["error"] == "invalid_request_object"
    assert form.values["state"] == "foo"


def test_implicit_error_redirected_in_fragment(test_client, server, client, db):
    """Per RFC 6749 §4.2.2.1, the errors of the implicit grant are added to the
    fragment."""

    class ImplicitGrant(_ImplicitGrant):
        pass

    server.register_grant(ImplicitGrant)
    client.set_client_metadata(
        {
            **client.client_metadata,
            "response_types": ["code", "token"],
            "grant_types": ["authorization_code", "implicit"],
            "token_endpoint_auth_method": "none",
        }
    )
    db.session.add(client)
    db.session.commit()
    register_request_object_extension(server, support_request=False)
    url = add_params_to_uri(
        authorize_url,
        {
            "client_id": "client-id",
            "response_type": "token",
            "request": "x",
            "state": "foo",
            "user_id": "1",
        },
    )
    rv = test_client.get(url)
    assert rv.status_code == 303
    location = urlparse.urlparse(rv.location)
    assert location.query == ""
    fragment = dict(url_decode(location.fragment))
    assert fragment["error"] == "request_not_supported"
    assert fragment["state"] == "foo"


def test_error_redirected_for_anonymous_user_without_deferral(test_client, server):
    """Without deferral of the errors of anonymous users, they are redirected."""
    server.defer_anonymous_errors = False
    register_request_object_extension(server, support_request=False)
    url = add_params_to_uri(
        authorize_url,
        {"client_id": "client-id", "request": "x", "state": "foo"},
    )
    rv = test_client.get(url)
    assert rv.status_code == 303
    query = dict(url_decode(urlparse.urlparse(rv.location).query))
    assert query["error"] == "request_not_supported"
    assert query["state"] == "foo"


@pytest.mark.parametrize("error", ERROR_NAMES)
def test_error_deferred_for_anonymous_user(test_client, server, error):
    """Per RFC 9700 §4.11.2, with the default defer_anonymous_errors, the
    errors raised before the grant is found ask anonymous users to log in."""
    params, extension_kwargs = _error_request_params(error)
    register_request_object_extension(server, **extension_kwargs)
    url = add_params_to_uri(
        authorize_url, {"client_id": "client-id", "state": "foo", **params}
    )
    rv = test_client.get(url)
    assert rv.status_code == 200
    assert rv.data == b"login"


@pytest.mark.parametrize(
    "params,extension_kwargs,error",
    [
        ({"response_type": "unknown"}, {}, "unsupported_response_type"),
        (
            {"request_uri": "https://client.test/request_object"},
            {"support_request_uri": False},
            "request_uri_not_supported",
        ),
    ],
)
def test_error_without_grant_redirected_with_prompt_none(
    test_client, server, params, extension_kwargs, error
):
    """With prompt=none there is no login, so an error raised before the
    grant is found is redirected at once to an anonymous user."""
    register_request_object_extension(server, **extension_kwargs)
    url = add_params_to_uri(
        authorize_url,
        {
            "client_id": "client-id",
            "scope": "openid",
            "prompt": "none",
            "state": "foo",
            **params,
        },
    )
    rv = test_client.get(url)
    assert rv.status_code == 303
    query = dict(url_decode(urlparse.urlparse(rv.location).query))
    assert query["error"] == error
    assert query["state"] == "foo"


@pytest.mark.parametrize(
    "query_prompt,object_prompt,silent",
    [(None, "none", True), ("none", None, False)],
)
def test_prompt_none_of_request_object_for_error_without_grant(
    test_client, server, query_prompt, object_prompt, silent
):
    """Per RFC 9101 §6.3, only the parameters of the request object are used.
    Its prompt=none, and not the one of the query, makes the error of an
    anonymous user redirected at once."""
    register_request_object_extension(server)
    claims = {"response_type": "unknown", "scope": "openid", "state": "foo"}
    if object_prompt:
        claims["prompt"] = object_prompt
    params = {"client_id": "client-id", "request": _signed_request_object(**claims)}
    if query_prompt:
        params["prompt"] = query_prompt
    rv = test_client.get(add_params_to_uri(authorize_url, params))
    if silent:
        assert rv.status_code == 303
        query = dict(url_decode(urlparse.urlparse(rv.location).query))
        assert query["error"] == "unsupported_response_type"
        assert query["state"] == "foo"
    else:
        assert rv.data == b"login"


@pytest.mark.parametrize("error", ERROR_NAMES)
def test_error_not_redirected_to_unregistered_redirect_uri(test_client, server, error):
    """The error is not redirected to a redirect URI that the client did not
    register."""
    params, extension_kwargs = _error_request_params(error)
    register_request_object_extension(server, **extension_kwargs)
    url = add_params_to_uri(
        authorize_url,
        {
            "client_id": "client-id",
            "redirect_uri": "https://attacker.test/callback",
            "state": "foo",
            "user_id": "1",
            **params,
        },
    )
    rv = test_client.get(url)
    assert rv.status_code == 400
    assert "Location" not in rv.headers
    assert rv.json["error"] == error
    assert rv.json["state"] == "foo"


def test_error_not_redirected_without_default_redirect_uri(
    test_client, server, client, db
):
    """The error is not redirected when the client has no redirect URI."""
    client.set_client_metadata({**client.client_metadata, "redirect_uris": []})
    db.session.add(client)
    db.session.commit()
    register_request_object_extension(server, support_request=False)
    url = add_params_to_uri(
        authorize_url,
        {"client_id": "client-id", "request": "x", "state": "foo", "user_id": "1"},
    )
    rv = test_client.get(url)
    assert rv.status_code == 400
    assert "Location" not in rv.headers
    assert rv.json["error"] == "request_not_supported"


@pytest.mark.parametrize("redirect_uri", [None, "https://client.test"])
def test_invalid_client_not_redirected(test_client, server, redirect_uri):
    """The error of an unknown client is never redirected."""
    register_request_object_extension(server, support_request=False)
    params = {"client_id": "invalid", "request": "x", "state": "foo", "user_id": "1"}
    if redirect_uri:
        params["redirect_uri"] = redirect_uri
    rv = test_client.get(add_params_to_uri(authorize_url, params))
    assert rv.status_code == 400
    assert "Location" not in rv.headers
    assert rv.json["error"] == "invalid_client"


def test_registration(test_client, server):
    """The 'require_signed_request_object' parameter should be available for client registration."""
    register_request_object_extension(server)
    headers = {"Authorization": "bearer abc"}

    # Default case
    body = {
        "client_name": "Authlib",
    }
    rv = test_client.post("/create_client", json=body, headers=headers)
    resp = json.loads(rv.data)
    assert resp["client_name"] == "Authlib"
    assert resp["require_signed_request_object"] is False

    # Nominal case
    body = {
        "require_signed_request_object": True,
        "client_name": "Authlib",
    }
    rv = test_client.post("/create_client", json=body, headers=headers)
    resp = json.loads(rv.data)
    assert resp["client_name"] == "Authlib"
    assert resp["require_signed_request_object"] is True

    # Error case
    body = {
        "require_signed_request_object": "invalid",
        "client_name": "Authlib",
    }
    rv = test_client.post("/create_client", json=body, headers=headers)
    resp = json.loads(rv.data)
    assert resp["error"] == "invalid_client_metadata"


@ignore_alg_none_warning
@pytest.mark.parametrize("require_signed", ["server", "client", None])
@pytest.mark.parametrize("algorithm_source", ["metadata", "override", "only_none"])
@pytest.mark.parametrize("parameter", ["request", "request_uri"])
@pytest.mark.parametrize("algorithm", ["none", "RS256"])
@pytest.mark.usefixtures("error_page")
def test_signature_requirement_with_explicit_algorithms(
    test_client,
    server,
    client,
    db,
    require_signed,
    algorithm_source,
    parameter,
    algorithm,
):
    metadata = {"require_signed_request_object": require_signed == "server"}
    if require_signed == "client":
        client.set_client_metadata(
            {**client.client_metadata, "require_signed_request_object": True}
        )
        db.session.commit()
    request_object = jwt.encode(
        {"alg": algorithm},
        {"client_id": "client-id", "response_type": "code"},
        jwk.import_key(read_file_path("jwk_private.json")),
        algorithms=[algorithm],
    )
    if algorithm_source == "metadata":
        metadata["request_object_signing_alg_values_supported"] = ["RS256", "none"]
    elif algorithm_source == "only_none":
        metadata["request_object_signing_alg_values_supported"] = ["none"]
    extension = register_request_object_extension(
        server, metadata=metadata, request_object=request_object
    )
    if algorithm_source == "override":
        extension.get_request_object_signing_algorithms = lambda client: [
            "RS256",
            "none",
        ]
    value = (
        request_object
        if parameter == "request"
        else "https://client.test/request_object"
    )
    response = test_client.get(
        add_params_to_uri(authorize_url, {"client_id": "client-id", parameter: value})
    )
    if (require_signed and algorithm == "none") or (
        algorithm_source == "only_none" and algorithm == "RS256"
    ):
        assert response.status_code == 400
        assert response.json["error"] == "invalid_request_object"
        assert response.json["error_description"] == (
            "The 'alg' of the request object is not accepted."
        )
    else:
        assert response.data == b"login"


@pytest.mark.parametrize(
    "request_uri",
    [
        "http://169.254.169.254/latest/meta-data/",
        "https://127.0.0.1/admin",
        "file:///etc/passwd",
        "https://other.test/request_object",
        "https://client.test/request_object/extra",
        "https://client.test/request_object?target=internal",
        "https://client.test@other.test/request_object",
        "",
    ],
)
@pytest.mark.usefixtures("error_page")
def test_unapproved_request_uri_rejected_before_fetch(test_client, server, request_uri):
    extension = register_request_object_extension(server)
    extension.get_request_object = Mock(return_value="unexpected fetch")
    response = test_client.get(
        add_params_to_uri(
            authorize_url,
            {"client_id": "client-id", "request_uri": request_uri, "state": "s"},
        )
    )
    assert response.status_code == 400
    assert response.json["error"] == "invalid_request_uri"
    assert response.json["state"] == "s"
    extension.get_request_object.assert_not_called()


@pytest.mark.parametrize("require_registration", [False, True])
@pytest.mark.parametrize("registered", [False, True])
@pytest.mark.parametrize("parameter", ["request", "request_uri"])
@pytest.mark.usefixtures("error_page")
def test_oidc_request_uri_validator_and_registration(
    test_client, server, client, db, require_registration, registered, parameter
):
    request_uri = "urn:example:stored-request"
    if registered:
        client.set_client_metadata(
            {**client.client_metadata, "request_uris": [request_uri]}
        )
        db.session.commit()
    request_object = jwt.encode(
        {"alg": "RS256"},
        {"client_id": "client-id", "response_type": "code"},
        jwk.import_key(read_file_path("jwk_private.json")),
    )
    extension = register_request_object_extension(
        server,
        metadata={"require_request_uri_registration": require_registration},
        extension_cls=OpenIDJWTAuthenticationRequest,
    )
    extension.validate_request_uri = Mock(
        side_effect=lambda uri, client: uri == request_uri
    )
    extension.get_request_object = Mock(return_value=request_object)
    response = test_client.get(
        add_params_to_uri(
            authorize_url,
            {
                "client_id": "client-id",
                parameter: request_uri
                if parameter == "request_uri"
                else request_object,
            },
        )
    )
    if parameter == "request":
        assert response.data == b"login"
        extension.validate_request_uri.assert_not_called()
        extension.get_request_object.assert_not_called()
    elif require_registration and not registered:
        assert response.status_code == 400
        assert response.json["error"] == "invalid_request_uri"
        extension.get_request_object.assert_not_called()
        extension.validate_request_uri.assert_not_called()
    else:
        assert response.data == b"login"
        extension.validate_request_uri.assert_called_once_with(request_uri, client)
        extension.get_request_object.assert_called_once_with(request_uri)


@pytest.mark.parametrize(
    "extension_cls", [rfc9101.JWTAuthenticationRequest, OpenIDJWTAuthenticationRequest]
)
@pytest.mark.usefixtures("error_page")
def test_request_uri_without_validation_policy(test_client, server, extension_cls):
    extension = register_request_object_extension(
        server,
        metadata={"require_request_uri_registration": True},
        extension_cls=extension_cls,
        use_default_uri_validator=True,
    )
    extension.get_request_object = Mock(return_value="unexpected fetch")
    response = test_client.get(
        add_params_to_uri(
            authorize_url,
            {
                "client_id": "client-id",
                "request_uri": "https://client.test/request_object",
            },
        )
    )
    assert response.status_code == 400
    assert response.json["error"] == "invalid_request_uri"
    extension.get_request_object.assert_not_called()


@pytest.mark.parametrize("parameter", ["request", "request_uri"])
@pytest.mark.usefixtures("error_page")
def test_invalid_request_object_signature(test_client, server, parameter):
    request_object = jwt.encode(
        {"alg": "RS256"},
        {"client_id": "client-id", "response_type": "code"},
        jwk.generate_key("RSA", 2048),
    )
    register_request_object_extension(
        server,
        metadata={"require_signed_request_object": True},
        request_object=request_object,
    )
    value = (
        request_object
        if parameter == "request"
        else "https://client.test/request_object"
    )
    response = test_client.get(
        add_params_to_uri(authorize_url, {"client_id": "client-id", parameter: value})
    )
    assert response.status_code == 400
    assert response.json["error"] == "invalid_request_object"


@pytest.mark.parametrize("require_registration", [False, True])
@pytest.mark.usefixtures("error_page")
def test_oidc_request_uri_policy_rejects_registered_uri(
    test_client, server, require_registration
):
    extension = register_request_object_extension(
        server,
        metadata={"require_request_uri_registration": require_registration},
        extension_cls=OpenIDJWTAuthenticationRequest,
    )
    extension.validate_request_uri = lambda uri, client: False
    extension.get_request_object = Mock(return_value="unexpected fetch")
    response = test_client.get(
        add_params_to_uri(
            authorize_url,
            {
                "client_id": "client-id",
                "request_uri": "https://client.test/request_object",
            },
        )
    )
    assert response.status_code == 400
    assert response.json["error"] == "invalid_request_uri"
    extension.get_request_object.assert_not_called()


@pytest.mark.parametrize("require_registration", [False, True])
def test_jar_request_uri_does_not_require_oidc_registration(
    test_client, server, require_registration
):
    request_object = jwt.encode(
        {"alg": "RS256"},
        {"client_id": "client-id", "response_type": "code"},
        jwk.import_key(read_file_path("jwk_private.json")),
    )
    extension = register_request_object_extension(
        server,
        metadata={"require_request_uri_registration": require_registration},
        request_object=request_object,
    )
    extension.get_client_request_uris = Mock(return_value=[])
    response = test_client.get(
        add_params_to_uri(
            authorize_url,
            {
                "client_id": "client-id",
                "request_uri": "https://client.test/request_object",
            },
        )
    )
    assert response.data == b"login"
    extension.get_client_request_uris.assert_not_called()


@pytest.mark.usefixtures("error_page")
def test_oidc_request_uri_without_registration_hook(test_client, server, monkeypatch):
    extension = register_request_object_extension(
        server,
        metadata={"require_request_uri_registration": True},
        extension_cls=OpenIDJWTAuthenticationRequest,
    )
    # An implementation that does not provide registered URIs must reject the URI.
    monkeypatch.delattr(type(extension), "get_client_request_uris")
    extension.validate_request_uri = Mock(return_value=True)
    extension.get_request_object = Mock(return_value="unexpected fetch")
    response = test_client.get(
        add_params_to_uri(
            authorize_url,
            {
                "client_id": "client-id",
                "request_uri": "https://client.test/request_object",
                "state": "s",
            },
        )
    )
    assert response.status_code == 400
    assert response.json["error"] == "invalid_request_uri"
    assert response.json["state"] == "s"
    extension.validate_request_uri.assert_not_called()
    extension.get_request_object.assert_not_called()


@pytest.mark.parametrize(
    "extension_cls", [rfc9101.JWTAuthenticationRequest, OpenIDJWTAuthenticationRequest]
)
@pytest.mark.usefixtures("error_page")
def test_empty_request_uri_rejected_before_policy(test_client, server, extension_cls):
    extension = register_request_object_extension(server, extension_cls=extension_cls)
    extension.validate_request_uri = Mock(return_value=True)
    extension.get_request_object = Mock(return_value="unexpected fetch")
    response = test_client.get(
        add_params_to_uri(
            authorize_url,
            {"client_id": "client-id", "request_uri": ""},
        )
    )
    assert response.status_code == 400
    assert response.json["error"] == "invalid_request_uri"
    extension.validate_request_uri.assert_not_called()
    extension.get_request_object.assert_not_called()


def authorize_with_request_object(test_client, claims):
    """Send an authorization request with a request object."""
    payload = {"response_type": "code", "client_id": "client-id", **claims}
    request_obj = jwt.encode(
        {"alg": "RS256"}, payload, jwk.import_key(read_file_path("jwk_private.json"))
    )
    url = add_params_to_uri(
        authorize_url, {"client_id": "client-id", "request": request_obj}
    )
    return test_client.get(url)


@pytest.mark.parametrize(
    "extension_cls", [rfc9101.JWTAuthenticationRequest, OpenIDJWTAuthenticationRequest]
)
@pytest.mark.parametrize(
    "claims",
    [
        {"response_type": ["code"]},
        {"redirect_uri": 1},
        {"scope": ["profile"]},
        {"state": {}},
        {"code_challenge": True},
        {"scope": "openid", "prompt": ["login"]},
        {"scope": "openid", "ui_locales": ["fr"]},
        {"scope": "openid", "nonce": 1},
        {"scope": "openid", "max_age": []},
        {"scope": "openid", "max_age": "60"},
        {"scope": "openid", "max_age": True},
        {"scope": "openid", "claims": "{}"},
        {"scope": "openid", "registration": "{}"},
    ],
)
@pytest.mark.usefixtures("error_page")
def test_request_object_parameter_types(test_client, server, extension_cls, claims):
    """Request object parameters with an invalid JSON type are rejected."""
    register_request_object_extension(server, extension_cls=extension_cls)
    rv = authorize_with_request_object(test_client, claims)
    assert rv.status_code == 400
    assert rv.json["error"] == "invalid_request_object"
    assert rv.json["error_description"].endswith("parameter has an invalid type.")


@pytest.mark.usefixtures("error_page")
def test_request_object_server_extension_parameter_type(test_client, server):
    """The parameters of the server extensions are checked."""
    server.register_extension(MultipleResponseTypes())
    register_request_object_extension(server)
    rv = authorize_with_request_object(test_client, {"response_mode": ["query"]})
    assert rv.status_code == 400
    assert rv.json["error"] == "invalid_request_object"


def test_request_object_unsupported_prompt(test_client, server):
    """The prompt values of the request object are checked against
    prompt_values_supported."""

    class LimitedPromptValues(PromptValues):
        def get_server_metadata(self):
            return {"prompt_values_supported": ["login", "create"]}

    server.register_extension(LimitedPromptValues())
    register_request_object_extension(server)
    rv = authorize_with_request_object(
        test_client,
        {"scope": "openid", "prompt": "consent", "redirect_uri": "https://client.test"},
    )
    assert rv.status_code == 400
    assert rv.json["error"] == "invalid_request"
    assert "prompt" in rv.json["error_description"]


def test_request_object_redirect_uri(test_client, server):
    """The redirect_uri of the request object meets the OpenID Connect
    requirement."""
    register_request_object_extension(server)
    rv = authorize_with_request_object(
        test_client, {"scope": "openid", "redirect_uri": "https://client.test"}
    )
    assert rv.data == b"login"


def test_request_object_missing_redirect_uri(test_client, server):
    """A request object with the openid scope and no redirect_uri is rejected.
    The error is not redirected."""
    register_request_object_extension(server)
    rv = authorize_with_request_object(test_client, {"scope": "openid"})
    assert rv.status_code == 400
    assert "Location" not in rv.headers
    assert rv.json["error"] == "invalid_request"
    assert "redirect_uri" in rv.json["error_description"]


def test_request_object_openid_parameters_without_openid_scope(test_client, server):
    """Without the openid scope, the OpenID Connect parameters are not
    checked."""
    register_request_object_extension(server)
    rv = authorize_with_request_object(test_client, {"prompt": ["login"]})
    assert rv.data == b"login"


@pytest.mark.parametrize(
    "name,value", [("client_id", "other"), ("request", "a"), ("request_uri", "a")]
)
def test_repeated_parameter_before_request_object(test_client, server, name, value):
    """A repeated client_id, request or request_uri is rejected before the
    request object is fetched."""
    extension = register_request_object_extension(server)
    extension.get_request_object = Mock(return_value="unexpected fetch")
    params = [
        ("client_id", "client-id"),
        ("request_uri" if name == "client_id" else name, "a"),
        (name, value),
    ]
    rv = test_client.get(authorize_url + "?" + url_encode(params))
    assert rv.status_code == 400
    assert rv.json["error"] == "invalid_request"
    assert rv.json["error_description"] == f"Multiple '{name}' in request."
    extension.get_request_object.assert_not_called()


def test_request_object_parameter_numbers(test_client, server):
    """Numerical request object parameters are accepted as JSON numbers."""
    register_request_object_extension(
        server, extension_cls=OpenIDJWTAuthenticationRequest
    )
    payload = {"response_type": "code", "client_id": "client-id", "max_age": 60}
    request_obj = jwt.encode(
        {"alg": "RS256"}, payload, jwk.import_key(read_file_path("jwk_private.json"))
    )
    url = add_params_to_uri(
        authorize_url, {"client_id": "client-id", "request": request_obj}
    )
    rv = test_client.get(url)
    assert rv.data == b"login"


@pytest.mark.parametrize(
    "aud",
    ["https://provider.test", ["https://other.test", "https://provider.test"]],
)
def test_request_object_audience(test_client, server, aud):
    """A request object whose aud contains the issuer is accepted."""
    register_request_object_extension(
        server, metadata={"issuer": "https://provider.test"}
    )
    rv = authorize_with_request_object(test_client, {"aud": aud})
    assert rv.data == b"login"


@pytest.mark.parametrize(
    "metadata,aud",
    [
        ({"issuer": "https://provider.test"}, "https://other.test"),
        ({"issuer": "https://provider.test"}, []),
        ({"issuer": "https://provider.test"}, 1),
        ({}, "https://provider.test"),
    ],
)
@pytest.mark.usefixtures("error_page")
def test_request_object_unexpected_audience(test_client, server, metadata, aud):
    """A request object whose aud does not contain the issuer is rejected."""
    register_request_object_extension(server, metadata=metadata)
    rv = authorize_with_request_object(test_client, {"aud": aud})
    params = json.loads(rv.data)
    assert params["error"] == "invalid_request_object"


@pytest.mark.usefixtures("error_page")
def test_request_object_custom_audiences(test_client, server):
    """get_audiences can accept other aud values than the issuer."""

    class JWTAuthenticationRequest(rfc9101.JWTAuthenticationRequest):
        def get_audiences(self):
            return ["https://provider.test/oauth/authorize"]

    register_request_object_extension(
        server,
        metadata={"issuer": "https://provider.test"},
        extension_cls=JWTAuthenticationRequest,
    )
    rv = authorize_with_request_object(
        test_client, {"aud": "https://provider.test/oauth/authorize"}
    )
    assert rv.data == b"login"

    rv = authorize_with_request_object(test_client, {"aud": "https://provider.test"})
    assert json.loads(rv.data)["error"] == "invalid_request_object"


HMAC_SECRET = "a-client-secret-long-enough-for-hs512-" + "s" * 26


class _SecretExtension(rfc9101.JWTAuthenticationRequest):
    def resolve_client_secret(self, client):
        return HMAC_SECRET


class _OpenIDSecretExtension(OpenIDJWTAuthenticationRequest):
    def resolve_client_secret(self, client):
        return HMAC_SECRET


def _hmac_request(test_client, alg="HS256", secret=HMAC_SECRET):
    payload = {"response_type": "code", "client_id": "client-id"}
    request_obj = jwt.encode(
        {"alg": alg}, payload, jwk.import_key(secret, "oct"), algorithms=[alg]
    )
    url = add_params_to_uri(
        authorize_url, {"client_id": "client-id", "request": request_obj}
    )
    return test_client.get(url)


@pytest.mark.parametrize("extension_cls", [_SecretExtension, _OpenIDSecretExtension])
@pytest.mark.parametrize("alg", ["HS256", "HS384", "HS512"])
@pytest.mark.usefixtures("error_page")
def test_hmac_request_object(test_client, server, extension_cls, alg):
    """An HMAC Request Object is verified with the client secret."""
    register_request_object_extension(
        server,
        metadata={"request_object_signing_alg_values_supported": [alg]},
        extension_cls=extension_cls,
    )
    rv = _hmac_request(test_client, alg, HMAC_SECRET * 2)
    assert json.loads(rv.data)["error"] == "invalid_request_object"

    rv = _hmac_request(test_client, alg)
    assert rv.data == b"login"


@pytest.mark.usefixtures("error_page")
def test_hmac_request_object_without_secret(test_client, server):
    """Without resolve_client_secret, HS256 Request Objects are rejected."""
    register_request_object_extension(server)
    rv = _hmac_request(test_client)
    assert json.loads(rv.data)["error"] == "invalid_request_object"


@pytest.mark.parametrize(
    "extension_cls,accepted",
    [(OpenIDJWTAuthenticationRequest, True), (rfc9101.JWTAuthenticationRequest, False)],
)
@pytest.mark.usefixtures("error_page")
def test_hmac_request_object_with_client_secret(
    test_client, server, client, db, extension_cls, accepted
):
    """Per OpenID Connect Core §10.1, the OpenID Connect extension verifies
    HS256 Request Objects with the client secret by default. The OAuth
    extension does not."""
    client.client_secret = HMAC_SECRET
    db.session.commit()
    register_request_object_extension(server, extension_cls=extension_cls)
    rv = _hmac_request(test_client)
    if accepted:
        assert rv.data == b"login"
    else:
        assert json.loads(rv.data)["error"] == "invalid_request_object"


@pytest.mark.usefixtures("error_page")
def test_hmac_request_object_with_secret_in_public_keys(test_client, server):
    """A symmetric key returned as a public key does not verify HS256."""
    extension = register_request_object_extension(server)
    extension.resolve_client_jwks = lambda client: jwk.KeySet(
        [jwk.import_key(HMAC_SECRET, "oct")]
    )
    rv = _hmac_request(test_client)
    assert json.loads(rv.data)["error"] == "invalid_request_object"


def test_callable_public_key(test_client, server):
    """resolve_client_jwks can return a key resolver."""
    extension = register_request_object_extension(server)
    public_key = jwk.import_key(read_file_path("jwk_public.json"))
    extension.resolve_client_jwks = lambda client: lambda obj: public_key
    payload = {"response_type": "code", "client_id": "client-id"}
    request_obj = jwt.encode(
        {"alg": "RS256"}, payload, jwk.import_key(read_file_path("jwk_private.json"))
    )
    url = add_params_to_uri(
        authorize_url, {"client_id": "client-id", "request": request_obj}
    )
    rv = test_client.get(url)
    assert rv.data == b"login"


def _signed_or_unsigned_request(test_client, alg):
    payload = {"response_type": "code", "client_id": "client-id"}
    if alg == "none":
        request_obj = jwt.encode({"alg": "none"}, payload, None, algorithms=["none"])
    elif alg == "RS256":
        request_obj = jwt.encode(
            {"alg": alg}, payload, jwk.import_key(read_file_path("jwk_private.json"))
        )
    else:
        request_obj = jwt.encode(
            {"alg": alg}, payload, jwk.import_key(HMAC_SECRET, "oct"), algorithms=[alg]
        )
    return test_client.get(
        add_params_to_uri(
            authorize_url, {"client_id": "client-id", "request": request_obj}
        )
    )


class _RegisteredAlgExtension(_OpenIDSecretExtension):
    registered_alg = None

    def get_client_algorithm(self, client):
        return self.registered_alg


def _register_registered_alg_extension(server, registered_alg, metadata=None):
    class Extension(_RegisteredAlgExtension):
        pass

    Extension.registered_alg = registered_alg
    return register_request_object_extension(
        server, metadata=metadata, extension_cls=Extension
    )


@ignore_alg_none_warning
@pytest.mark.parametrize("alg", ["none", "RS256", "HS256"])
def test_oidc_request_object_without_registered_alg(test_client, server, alg):
    """Without a registered alg, any algorithm accepted by the server works."""
    _register_registered_alg_extension(server, None)
    assert _signed_or_unsigned_request(test_client, alg).data == b"login"


@ignore_alg_none_warning
def test_oidc_request_object_default_hook(test_client, server):
    """A client without a registered alg is not restricted by default."""
    register_request_object_extension(server, extension_cls=_OpenIDSecretExtension)
    assert _signed_or_unsigned_request(test_client, "none").data == b"login"
    assert _signed_or_unsigned_request(test_client, "RS256").data == b"login"


def test_oidc_request_object_matching_registered_alg(test_client, server):
    _register_registered_alg_extension(server, "RS256")
    assert _signed_or_unsigned_request(test_client, "RS256").data == b"login"


@ignore_alg_none_warning
@pytest.mark.parametrize("alg", ["none", "HS256"])
@pytest.mark.usefixtures("error_page")
def test_oidc_request_object_mismatching_registered_alg(test_client, server, alg):
    """A request object signed with another alg than the registered one,
    including an unsigned one, is rejected."""
    _register_registered_alg_extension(server, "RS256")
    rv = _signed_or_unsigned_request(test_client, alg)
    assert rv.status_code == 400
    assert rv.json["error"] == "invalid_request_object"
    assert rv.json["error_description"] == (
        "The 'alg' of the request object is not accepted."
    )


@ignore_alg_none_warning
@pytest.mark.usefixtures("error_page")
def test_oidc_request_object_registered_alg_none(test_client, server):
    """A client that registered the none alg can only send unsigned objects."""
    _register_registered_alg_extension(server, "none")
    assert _signed_or_unsigned_request(test_client, "none").data == b"login"
    rv = _signed_or_unsigned_request(test_client, "RS256")
    assert rv.json["error"] == "invalid_request_object"


@ignore_alg_none_warning
@pytest.mark.usefixtures("error_page")
def test_oidc_request_object_registered_alg_none_when_signature_required(
    test_client, server
):
    """Registering none does not bypass a signature requirement."""
    _register_registered_alg_extension(
        server, "none", metadata={"require_signed_request_object": True}
    )
    rv = _signed_or_unsigned_request(test_client, "none")
    assert rv.json["error"] == "invalid_request_object"


@pytest.mark.usefixtures("error_page")
def test_oidc_request_object_registered_alg_not_supported_by_server(
    test_client, server
):
    """The registered alg cannot widen the algorithms of the server."""
    _register_registered_alg_extension(
        server,
        "RS256",
        metadata={"request_object_signing_alg_values_supported": ["ES256"]},
    )
    rv = _signed_or_unsigned_request(test_client, "RS256")
    assert rv.json["error"] == "invalid_request_object"


def test_jar_ignores_registered_alg(test_client, server, client, db):
    """The generic JAR extension has no OpenID registered alg."""
    client.set_client_metadata(
        {**client.client_metadata, "request_object_signing_alg": "HS256"}
    )
    db.session.add(client)
    db.session.commit()
    register_request_object_extension(server)
    assert _signed_or_unsigned_request(test_client, "RS256").data == b"login"


@pytest.mark.usefixtures("error_page")
def test_oidc_request_object_registered_alg_from_metadata(
    test_client, server, client, db
):
    """By default, the registered alg is read from the client metadata."""
    client.set_client_metadata(
        {**client.client_metadata, "request_object_signing_alg": "RS256"}
    )
    db.session.add(client)
    db.session.commit()
    register_request_object_extension(server, extension_cls=_OpenIDSecretExtension)
    assert _signed_or_unsigned_request(test_client, "RS256").data == b"login"
    rv = _signed_or_unsigned_request(test_client, "HS256")
    assert rv.json["error"] == "invalid_request_object"


def test_oidc_request_object_client_without_metadata():
    """A client without client_metadata has no registered alg."""
    extension = OpenIDJWTAuthenticationRequest()
    assert extension.get_client_algorithm(object()) is None


def signed_request_object_url():
    """Return an authorization URL with a request object signed with RS256."""
    payload = {"response_type": "code", "client_id": "client-id"}
    request_obj = jwt.encode(
        {"alg": "RS256"}, payload, jwk.import_key(read_file_path("jwk_private.json"))
    )
    return add_params_to_uri(
        authorize_url, {"client_id": "client-id", "request": request_obj}
    )


def test_client_keys_from_client_model(test_client, server, client, db):
    """Without an override, the request object is verified with the keys of
    the client model."""
    client.set_client_metadata(
        {
            **client.client_metadata,
            "jwks": {"keys": [read_file_path("jwk_public.json")]},
        }
    )
    db.session.commit()
    server.register_extension(rfc9101.JWTAuthenticationRequest())
    rv = test_client.get(signed_request_object_url())
    assert rv.data == b"login"


def test_deprecated_resolve_client_public_key(test_client, server):
    """'resolve_client_public_key' still verifies the request objects, with
    a deprecation warning."""
    with pytest.warns(AuthlibDeprecationWarning, match="resolve_client_public_key"):

        class LegacyExtension(rfc9101.JWTAuthenticationRequest):
            def resolve_client_public_key(self, client):
                return jwk.import_key(read_file_path("jwk_public.json"))

    server.register_extension(LegacyExtension())
    rv = test_client.get(signed_request_object_url())
    assert rv.data == b"login"
