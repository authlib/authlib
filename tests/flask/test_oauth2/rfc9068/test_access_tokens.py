"""JWTAccessTokens registered as a token format on the introspection and
revocation endpoints, next to opaque tokens."""

import time

import pytest
from joserfc.jwk import KeySet
from joserfc.jwk import RSAKey

from authlib.deprecate import AuthlibDeprecationWarning
from authlib.integrations.sqla_oauth2 import create_query_token_func
from authlib.integrations.sqla_oauth2 import create_revocation_endpoint
from authlib.oauth2.rfc7662 import IntrospectionEndpoint
from authlib.oauth2.rfc9068 import JWTAccessTokens
from authlib.oauth2.rfc9068 import JWTIntrospectionEndpoint
from authlib.oauth2.rfc9068 import JWTRevocationEndpoint
from tests.util import read_file_path

from ..models import Token
from ..models import User
from ..models import db
from ..oauth2_server import create_basic_header
from ..oauth2_server import use_client_secret_jwt
from .test_token_introspection import create_access_token
from .test_token_introspection import create_access_token_claims

issuer = "https://provider.test/"
query_token = create_query_token_func(db.session, Token)


@pytest.fixture
def jwks():
    return KeySet.import_key_set(read_file_path("jwks_private.json"))


@pytest.fixture(autouse=True)
def endpoints(server, app, jwks):
    class MyJWTAccessTokens(JWTAccessTokens):
        def resolve_jwks(self):
            return jwks

        def get_username(self, user_id):
            return db.session.get(User, int(user_id)).username

    class MyIntrospectionEndpoint(IntrospectionEndpoint):
        def query_token(self, token_string, token_type_hint):
            return query_token(token_string, token_type_hint)

        def check_permission(self, token, client, request):
            return token.check_client(client)

        def introspect_token(self, token):
            return {"client_id": token.client_id, "scope": token.scope}

    jwt_access_tokens = MyJWTAccessTokens(issuer=issuer)
    introspection = MyIntrospectionEndpoint()
    introspection.register_token_format(jwt_access_tokens)
    server.register_endpoint(introspection)

    revocation = create_revocation_endpoint(db.session, Token)()
    revocation.register_token_format(jwt_access_tokens)
    server.register_endpoint(revocation)

    @app.route("/oauth/introspect", methods=["POST"])
    def introspect_token():
        return server.create_endpoint_response("introspection")

    @app.route("/oauth/revoke", methods=["POST"])
    def revoke_token():
        return server.create_endpoint_response("revocation")

    return introspection, revocation


@pytest.fixture(autouse=True)
def user(db):
    user = User(username="foo")
    db.session.add(user)
    db.session.commit()
    yield user
    db.session.delete(user)


@pytest.fixture(autouse=True)
def client(client, db):
    client.set_client_metadata({"scope": "profile"})
    db.session.add(client)
    db.session.commit()
    return client


@pytest.fixture
def claims(client, user):
    return create_access_token_claims(client, user)


@pytest.fixture
def access_token(claims, jwks):
    return create_access_token(claims, jwks)


def post(test_client, url, token_string, client_id="client-id"):
    headers = create_basic_header(client_id, "client-secret")
    return test_client.post(url, data={"token": token_string}, headers=headers)


def test_introspect_jwt_access_token(test_client, access_token, claims):
    rv = post(test_client, "/oauth/introspect", access_token)
    assert rv.status_code == 200
    assert rv.json == {
        "active": True,
        "token_type": "Bearer",
        "client_id": "client-id",
        "sub": claims["sub"],
        "aud": claims["aud"],
        "iss": issuer,
        "exp": claims["exp"],
        "iat": claims["iat"],
        "scope": "profile",
        "username": "foo",
    }


def test_introspect_opaque_tokens(test_client, token, db):
    """The same endpoint introspects the opaque tokens."""
    token.issued_at = int(time.time()) - token.expires_in - 60
    db.session.commit()
    assert post(test_client, "/oauth/introspect", "a1").json == {"active": False}
    assert post(test_client, "/oauth/introspect", "r1").json == {
        "active": True,
        "client_id": "client-id",
        "scope": "profile",
    }


def test_introspect_jwt_access_token_permission(test_client, claims, jwks):
    """check_permission gets the claims of the JWT access token."""
    claims["client_id"] = "other-client"
    access_token = create_access_token(claims, jwks)
    rv = post(test_client, "/oauth/introspect", access_token)
    assert rv.json == {"active": False}


def test_introspect_expired_jwt_access_token(test_client, claims, jwks):
    claims["exp"] = int(time.time()) - 60
    access_token = create_access_token(claims, jwks)
    rv = post(test_client, "/oauth/introspect", access_token)
    assert rv.json == {"active": False}


@pytest.mark.parametrize(
    "url,status_code,body",
    [
        ("/oauth/introspect", 200, {"active": False}),
        ("/oauth/revoke", 200, {}),
    ],
)
def test_invalid_signature(
    test_client, server, client, endpoints, claims, url, status_code, body
):
    """Per RFC 7662 §2.2 and RFC 7009 §2.2, a JWT of this issuer with an invalid
    signature is an invalid token, not an error. The client is authenticated
    once, so the jti of its assertion is checked once."""
    for endpoint in endpoints:
        endpoint.CLIENT_AUTH_METHODS = ["client_secret_jwt"]

    jtis, data = use_client_secret_jwt(server, client, f"https://provider.test{url}")
    other_key = RSAKey.generate_key(2048)
    access_token = create_access_token(claims, other_key)
    rv = test_client.post(url, data={"token": access_token, **data})
    assert rv.status_code == status_code
    assert rv.json == body
    assert len(jtis) == 1


def test_revoke_jwt_access_token(test_client, access_token):
    """Per RFC 7009 §2.2.1, JWT access tokens cannot be revoked."""
    rv = post(test_client, "/oauth/revoke", access_token)
    assert rv.status_code == 400
    assert rv.json["error"] == "unsupported_token_type"


def test_revoke_jwt_access_token_of_another_issuer(test_client, claims, jwks):
    """Per RFC 9068 §4, a JWT of another issuer is not a JWT access token of
    this server."""
    claims["iss"] = "https://other.test/"
    access_token = create_access_token(claims, jwks)
    rv = post(test_client, "/oauth/revoke", access_token)
    assert rv.status_code == 200


def test_revoke_opaque_tokens(test_client, token):
    """The same endpoint revokes the opaque tokens."""
    assert post(test_client, "/oauth/revoke", "r1").status_code == 200
    assert token.is_revoked()
    assert not token.is_refresh_token_active()


def test_deprecated_endpoints(server):
    with pytest.warns(AuthlibDeprecationWarning, match="JWTAccessTokens"):
        JWTIntrospectionEndpoint(issuer=issuer)

    with pytest.warns(AuthlibDeprecationWarning, match="JWTAccessTokens"):
        JWTRevocationEndpoint(issuer=issuer)

    with pytest.warns(AuthlibDeprecationWarning, match="register_token_format"):
        server.register_endpoint(IntrospectionEndpoint)


def test_only_jwt_access_tokens(test_client, endpoints, token, access_token):
    """With JWT access tokens only, query_token only searches refresh tokens."""
    introspection = endpoints[0]
    introspection.SUPPORTED_TOKEN_TYPES = ("refresh_token",)
    assert post(test_client, "/oauth/introspect", access_token).json["active"] is True
    assert post(test_client, "/oauth/introspect", "r1").json["active"] is True
    assert post(test_client, "/oauth/introspect", "a1").json == {"active": False}


def test_default_username(jwks, access_token):
    """By default, the response has no username."""

    class MyJWTAccessTokens(JWTAccessTokens):
        def resolve_jwks(self):
            return jwks

    jwt_access_tokens = MyJWTAccessTokens(issuer=issuer)
    claims = jwt_access_tokens.query_token(access_token)
    payload = jwt_access_tokens.introspect_token(claims, None)
    assert payload["active"] is True
    assert "username" not in payload


def test_server_keys(test_client, app, endpoints, jwks, access_token):
    """Without an override, the access tokens are verified with the keys of
    the server of the endpoint."""
    app.config["OAUTH2_JWT_KEY"] = jwks
    introspection = endpoints[0]
    introspection.token_formats = []
    introspection.register_token_format(JWTAccessTokens(issuer=issuer))
    assert post(test_client, "/oauth/introspect", access_token).json["active"] is True


def test_deprecated_get_jwks(jwks, access_token):
    """'get_jwks' still verifies the access tokens, with a deprecation
    warning."""
    with pytest.warns(AuthlibDeprecationWarning, match="get_jwks"):

        class LegacyJWTAccessTokens(JWTAccessTokens):
            def get_jwks(self):
                return jwks

    jwt_access_tokens = LegacyJWTAccessTokens(issuer=issuer)
    assert jwt_access_tokens.query_token(access_token) is not None
