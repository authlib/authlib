"""The authorization server follows the metadata it publishes. The metadata
gives the default client authentication and PKCE methods."""

import pytest
from flask import json

from authlib.common.urls import url_decode
from authlib.common.urls import urlparse
from authlib.integrations.sqla_oauth2 import create_query_token_func
from authlib.integrations.sqla_oauth2 import create_revocation_endpoint
from authlib.oauth2.rfc6749 import grants
from authlib.oauth2.rfc6749.util import _DefaultMethods
from authlib.oauth2.rfc7636 import CodeChallenge
from authlib.oauth2.rfc7662 import IntrospectionEndpoint as _IntrospectionEndpoint

from .models import CodeGrantMixin
from .models import Token
from .models import User
from .models import db
from .models import save_authorization_code
from .oauth2_server import create_basic_header

CODE_CHALLENGE = "Zhs2POMonIVVHZteWfoU7cSXQSm0YjghikFGJSDI2_s"

post_credentials = {"client_id": "client-id", "client_secret": "client-secret"}
query_token = create_query_token_func(db.session, Token)


class AuthorizationCodeGrant(CodeGrantMixin, grants.AuthorizationCodeGrant):
    def save_authorization_code(self, code, request):
        return save_authorization_code(code, request)


class IntrospectionEndpoint(_IntrospectionEndpoint):
    def check_permission(self, token, client, request):
        return True

    def query_token(self, token, token_type_hint):
        return query_token(token, token_type_hint)

    def introspect_token(self, token):
        return {"active": True}


@pytest.fixture
def publish(server, monkeypatch):
    """Set the metadata of the server."""

    def publish(**metadata):
        monkeypatch.setattr(
            server, "get_server_metadata", lambda: metadata, raising=False
        )

    return publish


@pytest.fixture
def register_client(client, db):
    """Register the client with a token endpoint authentication method."""

    def register_client(auth_method):
        client.set_client_metadata(
            {
                "redirect_uris": ["https://client.test"],
                "scope": "profile",
                "token_endpoint_auth_method": auth_method,
                "response_types": ["code"],
                "grant_types": ["authorization_code", "client_credentials"],
            }
        )
        db.session.add(client)
        db.session.commit()

    return register_client


@pytest.fixture
def client_credentials(server, test_client):
    """Send a client credentials request."""
    server.register_grant(grants.ClientCredentialsGrant)

    def client_credentials(headers=None, **data):
        return test_client.post(
            "/oauth/token",
            data={"grant_type": "client_credentials", **data},
            headers=headers,
        )

    return client_credentials


@pytest.fixture
def revoke(server, app, client, test_client):
    server.register_endpoint(create_revocation_endpoint(db.session, Token))

    @app.route("/oauth/revoke", methods=["POST"])
    def revoke_token():
        return server.create_endpoint_response("revocation")

    def revoke(headers=None, **data):
        return test_client.post(
            "/oauth/revoke", data={"token": "a1", **data}, headers=headers
        )

    return revoke


@pytest.fixture
def introspect(server, app, client, test_client):
    server.register_endpoint(IntrospectionEndpoint)

    @app.route("/oauth/introspect", methods=["POST"])
    def introspect_token():
        return server.create_endpoint_response("introspection")

    def introspect(headers=None, **data):
        return test_client.post(
            "/oauth/introspect", data={"token": "a1", **data}, headers=headers
        )

    return introspect


@pytest.fixture
def authorize(server, test_client, register_client):
    """Send an authorization request with PKCE, and return the parameters of
    the response."""

    def authorize(code_challenge=None, **params):
        server.register_grant(
            AuthorizationCodeGrant, [code_challenge or CodeChallenge()]
        )
        register_client("none")
        rv = test_client.post(
            "/oauth/authorize",
            query_string={
                "response_type": "code",
                "client_id": "client-id",
                "code_challenge": CODE_CHALLENGE,
                **params,
            },
            data={"user_id": "1"},
        )
        return dict(url_decode(urlparse.urlparse(rv.location).query))

    return authorize


def test_default_metadata(server):
    """A server publishes no metadata by default."""
    assert server.get_server_metadata() == {}


def test_token_endpoint_refuses_unpublished_method(
    server, publish, register_client, client_credentials
):
    """A server that only publishes private_key_jwt refuses client_secret_basic."""
    server.register_client_auth_method(
        "private_key_jwt", lambda query_client, request: None
    )
    publish(token_endpoint_auth_methods_supported=["private_key_jwt"])
    register_client("client_secret_basic")

    rv = client_credentials(create_basic_header("client-id", "client-secret"))
    assert rv.status_code == 401
    assert json.loads(rv.data)["error"] == "invalid_client"


def test_token_endpoint_accepts_published_method(
    publish, register_client, client_credentials
):
    """A published method is accepted without a subclass of the grant."""
    publish(token_endpoint_auth_methods_supported=["client_secret_post"])
    register_client("client_secret_post")

    rv = client_credentials(**post_credentials)
    assert rv.status_code == 200
    assert "access_token" in json.loads(rv.data)


def test_client_credentials_ignores_published_none(
    publish, register_client, client_credentials
):
    """Per RFC 6749 §4.4, only confidential clients can use the client
    credentials grant, even if the server publishes 'none' for other grants."""
    publish(token_endpoint_auth_methods_supported=["client_secret_post", "none"])
    register_client("client_secret_post")
    rv = client_credentials(**post_credentials)
    assert rv.status_code == 200

    register_client("none")
    rv = client_credentials(client_id="client-id")
    assert json.loads(rv.data)["error"] == "invalid_client"


def test_published_method_not_registered(
    publish, register_client, client_credentials, caplog
):
    """A published method that the server cannot check is ignored."""
    publish(token_endpoint_auth_methods_supported=["private_key_jwt"])
    register_client("client_secret_basic")

    rv = client_credentials(create_basic_header("client-id", "client-secret"))
    assert rv.status_code == 401
    assert json.loads(rv.data)["error"] == "invalid_client"
    assert "Ignore 'private_key_jwt'" in caplog.text


def test_explicit_method_not_registered(
    server, publish, register_client, client_credentials, monkeypatch
):
    """A method set on a grant but not registered is a configuration error."""
    monkeypatch.setattr(
        grants.ClientCredentialsGrant,
        "TOKEN_ENDPOINT_AUTH_METHODS",
        ["private_key_jwt"],
    )
    register_client("client_secret_basic")

    with pytest.raises(RuntimeError, match="private_key_jwt"):
        client_credentials(create_basic_header("client-id", "client-secret"))


def test_revocation_endpoint_refuses_unpublished_method(publish, revoke, token):
    publish(revocation_endpoint_auth_methods_supported=["client_secret_basic"])

    rv = revoke(**post_credentials)
    assert json.loads(rv.data)["error"] == "invalid_client"
    assert not token.is_revoked()

    rv = revoke(create_basic_header("client-id", "client-secret"))
    assert rv.status_code == 200
    assert token.is_revoked()


def test_introspection_endpoint_follows_metadata(publish, introspect, token):
    publish(introspection_endpoint_auth_methods_supported=["client_secret_post"])

    rv = introspect(**post_credentials)
    assert json.loads(rv.data) == {"active": True}

    rv = introspect(create_basic_header("client-id", "client-secret"))
    assert json.loads(rv.data)["error"] == "invalid_client"


def test_introspection_endpoint_ignores_published_none(
    publish, register_client, introspect, token
):
    """Per RFC 7662 §2.1, the introspection endpoint MUST require some form of
    authorization."""
    publish(
        introspection_endpoint_auth_methods_supported=["client_secret_post", "none"]
    )
    rv = introspect(**post_credentials)
    assert json.loads(rv.data) == {"active": True}

    register_client("none")
    rv = introspect(client_id="client-id")
    assert json.loads(rv.data)["error"] == "invalid_client"


@pytest.mark.parametrize("params", [{"code_challenge_method": "plain"}, {}])
def test_code_challenge_refuses_unpublished_method(publish, authorize, params):
    """Per RFC 7636 §4.3, a missing code_challenge_method means 'plain'."""
    publish(code_challenge_methods_supported=["S256"])

    response = authorize(**params)
    assert response["error"] == "invalid_request"
    assert response["error_description"] == "Unsupported 'code_challenge_method'"


def test_code_challenge_accepts_published_method(publish, authorize):
    """A published method is accepted when the extension can verify it."""

    class CustomCodeChallenge(CodeChallenge):
        CODE_CHALLENGE_METHODS = {
            **CodeChallenge.CODE_CHALLENGE_METHODS,
            "S128": lambda verifier, challenge: True,
        }

    publish(code_challenge_methods_supported=["S256", "S128"])

    response = authorize(CustomCodeChallenge(), code_challenge_method="S128")
    assert "code" in response


def test_code_challenge_refuses_published_method_without_verifier(publish, authorize):
    """A code whose verifier can never be checked is not issued."""
    publish(code_challenge_methods_supported=["S256", "S512"])

    response = authorize(code_challenge_method="S512")
    assert response["error_description"] == "Unsupported 'code_challenge_method'"


@pytest.mark.parametrize("metadata", [None, {}, {"issuer": "https://provider.test"}])
def test_default_methods_without_published_methods(
    server, monkeypatch, register_client, client_credentials, authorize, metadata
):
    """Without a published value, the default methods apply."""
    monkeypatch.setattr(server, "get_server_metadata", lambda: metadata)

    register_client("client_secret_basic")
    rv = client_credentials(create_basic_header("client-id", "client-secret"))
    assert rv.status_code == 200

    register_client("client_secret_post")
    rv = client_credentials(**post_credentials)
    assert json.loads(rv.data)["error"] == "invalid_client"

    assert "code" in authorize(code_challenge_method="plain")


def test_explicit_grant_methods_win(server, publish, register_client, test_client):
    class BasicClientCredentialsGrant(grants.ClientCredentialsGrant):
        TOKEN_ENDPOINT_AUTH_METHODS = ["client_secret_basic"]

    server.register_grant(BasicClientCredentialsGrant)
    publish(token_endpoint_auth_methods_supported=["client_secret_post"])
    register_client("client_secret_basic")

    rv = test_client.post(
        "/oauth/token",
        data={"grant_type": "client_credentials"},
        headers=create_basic_header("client-id", "client-secret"),
    )
    assert rv.status_code == 200


def test_explicit_methods_built_from_the_default_ones_win(
    server, publish, register_client, test_client
):
    class PostClientCredentialsGrant(grants.ClientCredentialsGrant):
        TOKEN_ENDPOINT_AUTH_METHODS = [
            *grants.ClientCredentialsGrant.TOKEN_ENDPOINT_AUTH_METHODS,
            "client_secret_post",
        ]

    server.register_grant(PostClientCredentialsGrant)
    publish(token_endpoint_auth_methods_supported=["client_secret_basic"])
    register_client("client_secret_post")

    rv = test_client.post(
        "/oauth/token", data={"grant_type": "client_credentials", **post_credentials}
    )
    assert rv.status_code == 200


def test_explicit_endpoint_methods_win(publish, introspect, token, monkeypatch):
    monkeypatch.setattr(
        IntrospectionEndpoint, "CLIENT_AUTH_METHODS", ["client_secret_basic"]
    )
    publish(introspection_endpoint_auth_methods_supported=["client_secret_post"])

    rv = introspect(create_basic_header("client-id", "client-secret"))
    assert json.loads(rv.data) == {"active": True}


def test_explicit_code_challenge_methods_win(publish, authorize):
    class PlainCodeChallenge(CodeChallenge):
        SUPPORTED_CODE_CHALLENGE_METHOD = ["plain"]

    publish(code_challenge_methods_supported=["S256"])

    response = authorize(PlainCodeChallenge(), code_challenge_method="plain")
    assert "code" in response


def test_authorization_code_follows_published_none(publish, authorize, test_client):
    """A public client can exchange its code when the server publishes 'none',
    without a subclass that sets the methods."""
    publish(token_endpoint_auth_methods_supported=["client_secret_basic", "none"])
    response = authorize(code_challenge_method="plain")

    rv = test_client.post(
        "/oauth/token",
        data={
            "grant_type": "authorization_code",
            "code": response["code"],
            "client_id": "client-id",
            "code_verifier": CODE_CHALLENGE,
        },
    )
    assert "access_token" in json.loads(rv.data)


def test_revocation_endpoint_follows_published_none(
    publish, revoke, register_client, token
):
    """Per RFC 7009 §5, public clients can revoke their tokens."""
    publish(revocation_endpoint_auth_methods_supported=["none"])
    register_client("none")

    rv = revoke(client_id="client-id")
    assert rv.status_code == 200
    assert token.is_revoked()


def test_introspection_endpoint_with_published_token_type(publish, introspect, token):
    """Per RFC 8414 §2, the metadata of the introspection endpoint can list
    access token types."""
    publish(
        introspection_endpoint_auth_methods_supported=["client_secret_basic", "Bearer"]
    )
    rv = introspect(create_basic_header("client-id", "client-secret"))
    assert json.loads(rv.data) == {"active": True}

    rv = introspect(create_basic_header("client-id", "invalid-secret"))
    assert rv.status_code == 401
    assert json.loads(rv.data)["error"] == "invalid_client"


def test_renamed_endpoint_follows_metadata(server, app, publish, test_client, client):
    class RenamedIntrospectionEndpoint(IntrospectionEndpoint):
        ENDPOINT_NAME = "my_introspection"

    server.register_endpoint(RenamedIntrospectionEndpoint)

    @app.route("/oauth/my-introspect", methods=["POST"])
    def my_introspect():
        return server.create_endpoint_response("my_introspection")

    publish(introspection_endpoint_auth_methods_supported=["client_secret_post"])
    rv = test_client.post(
        "/oauth/my-introspect",
        data={"token": "a1"},
        headers=create_basic_header("client-id", "client-secret"),
    )
    assert json.loads(rv.data)["error"] == "invalid_client"


@pytest.mark.parametrize("rotation", [True, False])
def test_refresh_token_follows_published_none_with_rotation(
    server, publish, client, token, test_client, rotation
):
    """Per RFC 9700 §4.14.2, the refresh tokens of public clients MUST be
    sender-constrained or use rotation."""

    class RefreshTokenGrant(grants.RefreshTokenGrant):
        INCLUDE_NEW_REFRESH_TOKEN = rotation

        def authenticate_refresh_token(self, refresh_token):
            return Token.query.filter_by(refresh_token=refresh_token).first()

        def authenticate_user(self, refresh_token):
            return db.session.get(User, refresh_token.user_id)

        def revoke_old_credential(self, refresh_token):
            refresh_token.refresh_token_revoked_at = 1

    server.register_grant(RefreshTokenGrant)
    publish(token_endpoint_auth_methods_supported=["client_secret_basic", "none"])
    client.set_client_metadata(
        {
            "scope": "profile",
            "token_endpoint_auth_method": "none",
            "grant_types": ["refresh_token"],
        }
    )
    db.session.commit()

    rv = test_client.post(
        "/oauth/token",
        data={
            "grant_type": "refresh_token",
            "refresh_token": "r1",
            "client_id": "client-id",
        },
    )
    if rotation:
        assert "access_token" in json.loads(rv.data)
    else:
        assert json.loads(rv.data)["error"] == "invalid_client"


def test_default_methods_changed_in_place_win(
    publish, register_client, client_credentials, monkeypatch, caplog
):
    methods = _DefaultMethods(["client_secret_basic"])
    monkeypatch.setattr(
        grants.ClientCredentialsGrant, "TOKEN_ENDPOINT_AUTH_METHODS", methods
    )
    methods.append("client_secret_post")
    publish(token_endpoint_auth_methods_supported=["client_secret_basic"])
    register_client("client_secret_post")

    rv = client_credentials(**post_credentials)
    assert rv.status_code == 200
    assert "The server accepts ['client_secret_post']" in caplog.text


def test_no_warning_for_a_grant_with_fewer_methods(
    publish, register_client, client_credentials, monkeypatch, caplog
):
    """A grant can accept fewer methods than the server publishes."""
    monkeypatch.setattr(
        grants.ClientCredentialsGrant,
        "TOKEN_ENDPOINT_AUTH_METHODS",
        ["client_secret_basic"],
    )
    publish(
        token_endpoint_auth_methods_supported=["client_secret_basic", "private_key_jwt"]
    )
    register_client("client_secret_basic")

    rv = client_credentials(create_basic_header("client-id", "client-secret"))
    assert rv.status_code == 200
    assert "The server accepts" not in caplog.text


def test_empty_published_client_auth_methods(
    publish, register_client, client_credentials
):
    """An empty list accepts no method. It is not a missing value."""
    publish(token_endpoint_auth_methods_supported=[])
    register_client("client_secret_basic")

    rv = client_credentials(create_basic_header("client-id", "client-secret"))
    assert json.loads(rv.data)["error"] == "invalid_client"


def test_empty_published_code_challenge_methods(publish, authorize):
    """An empty list accepts no method. It is not a missing value."""
    publish(code_challenge_methods_supported=[])

    response = authorize(code_challenge_method="S256")
    assert response["error_description"] == "Unsupported 'code_challenge_method'"


def test_renamed_revocation_endpoint_follows_metadata(
    server, app, publish, test_client, client, token
):
    class RenamedRevocationEndpoint(create_revocation_endpoint(db.session, Token)):
        ENDPOINT_NAME = "my_revocation"

    server.register_endpoint(RenamedRevocationEndpoint)

    @app.route("/oauth/my-revoke", methods=["POST"])
    def my_revoke():
        return server.create_endpoint_response("my_revocation")

    publish(revocation_endpoint_auth_methods_supported=["client_secret_basic"])
    rv = test_client.post("/oauth/my-revoke", data={"token": "a1", **post_credentials})
    assert json.loads(rv.data)["error"] == "invalid_client"
    assert not token.is_revoked()
