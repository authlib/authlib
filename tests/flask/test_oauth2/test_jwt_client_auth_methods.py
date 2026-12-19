import pytest
from flask import json
from joserfc import jwt
from joserfc.jwk import ECKey
from joserfc.jwk import KeySet
from joserfc.jwk import OctKey
from joserfc.jwk import OKPKey
from joserfc.jwk import RSAKey

from authlib.oauth2.rfc6749 import InvalidClientError
from authlib.oauth2.rfc6749.grants import ClientCredentialsGrant
from authlib.oauth2.rfc7523 import JWTBearerClientAssertion
from authlib.oauth2.rfc7523 import client_secret_jwt_sign
from authlib.oauth2.rfc7523 import private_key_jwt_sign
from authlib.oidc.core import ClientSecretJWTAuthentication
from authlib.oidc.core import PrivateKeyJWTAuthentication
from authlib.oidc.registration import TokenEndpointAuthSigningAlg
from tests.util import HMAC_SECRET

TOKEN_ENDPOINT = "https://provider.test/oauth/token"
secret_key = OctKey.import_key(HMAC_SECRET)
rsa_key = RSAKey.generate_key(2048, private=True)


class _Audiences:
    def get_audiences(self):
        return [TOKEN_ENDPOINT]

    def validate_jti(self, claims, jti):
        return True


class SecretAuth(_Audiences, ClientSecretJWTAuthentication):
    def resolve_client_secret(self, client):
        return client.client_secret


class KeyAuth(_Audiences, PrivateKeyJWTAuthentication):
    public_key = rsa_key

    def resolve_client_jwks(self, client):
        return self.public_key


@pytest.fixture(autouse=True)
def server(server):
    class Grant(ClientCredentialsGrant):
        TOKEN_ENDPOINT_AUTH_METHODS = ["client_secret_jwt", "private_key_jwt"]

    server.register_grant(Grant)
    server.register_client_auth_method("client_secret_jwt", SecretAuth())
    server.register_client_auth_method("private_key_jwt", KeyAuth())
    return server


def set_auth_method(client, db, method, **metadata):
    client.client_secret = HMAC_SECRET
    client.set_client_metadata(
        {
            "scope": "profile",
            "redirect_uris": ["https://client.test/authorized"],
            "grant_types": ["client_credentials"],
            "token_endpoint_auth_method": method,
            **metadata,
        }
    )
    db.session.add(client)
    db.session.commit()


def request_token(test_client, assertion):
    rv = test_client.post(
        "/oauth/token",
        data={
            "grant_type": "client_credentials",
            "client_assertion_type": JWTBearerClientAssertion.CLIENT_ASSERTION_TYPE,
            "client_assertion": assertion,
        },
    )
    return json.loads(rv.data)


def sign_with_secret(alg="HS256"):
    return client_secret_jwt_sign(
        secret_key, client_id="client-id", token_endpoint=TOKEN_ENDPOINT, alg=alg
    )


def sign_with_key(key=rsa_key, alg="RS256"):
    return private_key_jwt_sign(
        key, client_id="client-id", token_endpoint=TOKEN_ENDPOINT, alg=alg
    )


@pytest.mark.parametrize("alg", ["HS256", "HS512"])
def test_client_secret_jwt(test_client, client, db, alg):
    """A client_secret_jwt client authenticates with its secret."""
    set_auth_method(client, db, "client_secret_jwt")
    assert "access_token" in request_token(test_client, sign_with_secret(alg))


def test_client_secret_jwt_with_private_key(test_client, client, db):
    """A client_secret_jwt client cannot authenticate with a private key."""
    set_auth_method(client, db, "client_secret_jwt")
    resp = request_token(test_client, sign_with_key())
    assert resp["error"] == "invalid_client"


@pytest.mark.parametrize(
    "key,alg",
    [
        (rsa_key, "RS256"),
        (rsa_key, "PS256"),
        (ECKey.generate_key("P-384", private=True), "ES384"),
        (OKPKey.generate_key("Ed25519", private=True), "Ed25519"),
    ],
)
def test_private_key_jwt(test_client, client, db, monkeypatch, key, alg):
    """A private_key_jwt client authenticates with its private key."""
    set_auth_method(client, db, "private_key_jwt")
    monkeypatch.setattr(KeyAuth, "public_key", key)
    assert "access_token" in request_token(test_client, sign_with_key(key, alg))


def test_private_key_jwt_with_secret(test_client, client, db):
    """A private_key_jwt client cannot authenticate with its secret."""
    set_auth_method(client, db, "private_key_jwt")
    resp = request_token(test_client, sign_with_secret())
    assert resp["error"] == "invalid_client"


def test_private_key_jwt_with_symmetric_key_in_jwks(
    test_client, client, db, monkeypatch
):
    """An oct key in the client JWK set cannot verify private_key_jwt assertions."""
    set_auth_method(client, db, "private_key_jwt")
    oct_key = OctKey.import_key(HMAC_SECRET, {"kid": "sym"})
    monkeypatch.setattr(KeyAuth, "public_key", KeySet([rsa_key, oct_key]))
    assertion = jwt.encode(
        {"alg": "HS256", "kid": "sym"},
        {
            "iss": "client-id",
            "sub": "client-id",
            "aud": TOKEN_ENDPOINT,
            "exp": 9999999999,
            "jti": "jti",
        },
        oct_key,
    )
    resp = request_token(test_client, assertion)
    assert resp["error"] == "invalid_client"


def test_other_auth_method(test_client, client, db):
    """A client registered with another method cannot use JWT assertions."""
    set_auth_method(client, db, "client_secret_basic")
    resp = request_token(test_client, sign_with_secret())
    assert resp["error"] == "invalid_client"


@pytest.mark.parametrize("secret", [None, ""])
def test_client_secret_jwt_without_secret(test_client, client, db, secret):
    """A client_secret_jwt client without a secret gets invalid_client."""
    set_auth_method(client, db, "client_secret_jwt")
    client.client_secret = secret
    db.session.add(client)
    db.session.commit()
    resp = request_token(test_client, sign_with_secret())
    assert resp["error"] == "invalid_client"


@pytest.fixture
def signing_alg(server):
    server.register_extension(TokenEndpointAuthSigningAlg())
    return server


def test_registered_alg_without_extension(test_client, client, db):
    """Without the extension, the registered algorithm is not checked."""
    set_auth_method(
        client, db, "client_secret_jwt", token_endpoint_auth_signing_alg="HS512"
    )
    assert "access_token" in request_token(test_client, sign_with_secret("HS256"))


def test_client_secret_jwt_registered_alg(test_client, client, db, signing_alg):
    """A client_secret_jwt client signs with its registered algorithm."""
    set_auth_method(
        client, db, "client_secret_jwt", token_endpoint_auth_signing_alg="HS512"
    )
    assert "access_token" in request_token(test_client, sign_with_secret("HS512"))
    resp = request_token(test_client, sign_with_secret("HS256"))
    assert resp["error"] == "invalid_client"
    assert "registered algorithm" in resp["error_description"]


def test_private_key_jwt_registered_alg(test_client, client, db, signing_alg):
    """A private_key_jwt client signs with its registered algorithm."""
    set_auth_method(
        client, db, "private_key_jwt", token_endpoint_auth_signing_alg="PS256"
    )
    assert "access_token" in request_token(test_client, sign_with_key(alg="PS256"))
    resp = request_token(test_client, sign_with_key(alg="RS256"))
    assert resp["error"] == "invalid_client"


def test_registered_alg_outside_algorithms(
    test_client, client, db, signing_alg, monkeypatch
):
    """A registered algorithm outside ALGORITHMS is rejected."""
    monkeypatch.setattr(SecretAuth, "ALGORITHMS", ["HS256"])
    set_auth_method(
        client, db, "client_secret_jwt", token_endpoint_auth_signing_alg="HS512"
    )
    resp = request_token(test_client, sign_with_secret("HS512"))
    assert resp["error"] == "invalid_client"


@pytest.mark.parametrize("alg", [None, ""])
def test_no_registered_alg(test_client, client, db, signing_alg, alg):
    """Without a registered algorithm, all the algorithms are accepted."""
    set_auth_method(
        client, db, "client_secret_jwt", token_endpoint_auth_signing_alg=alg
    )
    assert "access_token" in request_token(test_client, sign_with_secret("HS512"))


def test_registered_alg_checked_after_signature(test_client, client, db, signing_alg):
    """An assertion with a bad signature does not reveal the registered algorithm."""
    set_auth_method(
        client, db, "client_secret_jwt", token_endpoint_auth_signing_alg="HS512"
    )
    other_key = OctKey.import_key("another-secret-of-thirty-two-bytes!!")
    assertion = client_secret_jwt_sign(
        other_key, client_id="client-id", token_endpoint=TOKEN_ENDPOINT, alg="HS256"
    )
    resp = request_token(test_client, assertion)
    assert resp["error"] == "invalid_client"
    assert "registered algorithm" not in resp.get("error_description", "")


def test_registered_alg_override(test_client, client, db, server):
    """The registered algorithm can come from elsewhere than the metadata."""

    class SigningAlg(TokenEndpointAuthSigningAlg):
        def get_client_token_endpoint_auth_signing_alg(self, client):
            return "PS256"

    server.register_extension(SigningAlg())
    set_auth_method(client, db, "private_key_jwt")
    resp = request_token(test_client, sign_with_key(alg="RS256"))
    assert resp["error"] == "invalid_client"
    assert "access_token" in request_token(test_client, sign_with_key(alg="PS256"))


def test_client_without_metadata():
    """A client without client_metadata has no registered algorithm."""
    extension = TokenEndpointAuthSigningAlg()
    assert extension.get_client_token_endpoint_auth_signing_alg(object()) is None


class _Request:
    def __init__(self, auth_method, assertion):
        self.auth_method = auth_method
        self.form = {"client_assertion": assertion}


class _Client:
    client_metadata = {"token_endpoint_auth_signing_alg": "PS256"}


@pytest.mark.parametrize(
    "auth_method,endpoint",
    [
        ("private_key_jwt", "introspection"),
        ("private_key_jwt", "revocation"),
        ("client_assertion_jwt", "token"),
    ],
)
def test_registered_alg_not_checked(auth_method, endpoint):
    """The registered algorithm only applies to the OpenID Connect methods
    at the token endpoint."""
    client = _Client()
    request = _Request(auth_method, sign_with_key(alg="RS256"))
    result = TokenEndpointAuthSigningAlg().check_signing_alg(
        None, lambda *args: client, request, [auth_method], endpoint
    )
    assert result is client


@pytest.mark.parametrize("assertion", [None, "not-a-jwt"])
def test_registered_alg_without_valid_assertion(assertion):
    """A JWT method without a readable assertion gets invalid_client."""
    request = _Request("private_key_jwt", assertion)
    with pytest.raises(InvalidClientError):
        TokenEndpointAuthSigningAlg().check_signing_alg(
            None, lambda *args: _Client(), request, ["private_key_jwt"]
        )


@pytest.mark.parametrize(
    "method,assertion",
    [
        ("client_secret_jwt", sign_with_secret),
        ("private_key_jwt", sign_with_key),
    ],
)
def test_keys_from_client_model(test_client, server, client, db, method, assertion):
    """Without overrides, the methods use the secret and the keys of the
    client model."""

    class DefaultSecretAuth(_Audiences, ClientSecretJWTAuthentication):
        pass

    class DefaultKeyAuth(_Audiences, PrivateKeyJWTAuthentication):
        pass

    server.register_client_auth_method("client_secret_jwt", DefaultSecretAuth())
    server.register_client_auth_method("private_key_jwt", DefaultKeyAuth())
    set_auth_method(client, db, method, jwks=KeySet([rsa_key]).as_dict(private=False))
    assert "access_token" in request_token(test_client, assertion())
