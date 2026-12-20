import time

import pytest
from flask import json
from joserfc import jws
from joserfc import jwt
from joserfc.jwk import ECKey
from joserfc.jwk import KeySet
from joserfc.jwk import OctKey

from authlib.deprecate import AuthlibDeprecationWarning
from authlib.oauth2.rfc7523 import JWTBearerGrant as _JWTBearerGrant
from authlib.oauth2.rfc7523 import JWTBearerTokenGenerator
from tests.util import HMAC_SECRET
from tests.util import read_file_path

from .models import Client
from .models import db

foo_key = OctKey.import_key(HMAC_SECRET, {"kid": "1"})


class JWTBearerGrant(_JWTBearerGrant):
    def get_audiences(self):
        return ["https://provider.test/token", "https://provider.test"]

    def resolve_issuer_client(self, issuer):
        return Client.query.filter_by(client_id=issuer).first()

    def resolve_client_secret(self, client):
        return HMAC_SECRET

    def authenticate_user(self, subject):
        return None

    def has_granted_permission(self, client, user):
        return True


@pytest.fixture(autouse=True)
def server(server):
    server.register_grant(JWTBearerGrant)
    return server


@pytest.fixture(autouse=True)
def client(client, db):
    client.set_client_metadata(
        {
            "scope": "profile",
            "redirect_uris": ["https://client.test/authorized"],
            "grant_types": [JWTBearerGrant.GRANT_TYPE],
        }
    )
    db.session.add(client)
    db.session.commit()
    return client


def test_missing_assertion(test_client):
    rv = test_client.post(
        "/oauth/token", data={"grant_type": JWTBearerGrant.GRANT_TYPE}
    )
    resp = json.loads(rv.data)
    assert resp["error"] == "invalid_request"
    assert "assertion" in resp["error_description"]


def test_invalid_assertion(test_client):
    assertion = JWTBearerGrant.sign(
        foo_key,
        issuer="client-id",
        audience="https://provider.test/token",
        subject="none",
        header={"alg": "HS256", "kid": "1"},
    )
    rv = test_client.post(
        "/oauth/token",
        data={"grant_type": JWTBearerGrant.GRANT_TYPE, "assertion": assertion},
    )
    resp = json.loads(rv.data)
    assert resp["error"] == "invalid_grant"


def test_authorize_token(test_client):
    assertion = JWTBearerGrant.sign(
        foo_key,
        issuer="client-id",
        audience="https://provider.test/token",
        subject=None,
        header={"alg": "HS256", "kid": "1"},
    )
    rv = test_client.post(
        "/oauth/token",
        data={"grant_type": JWTBearerGrant.GRANT_TYPE, "assertion": assertion},
    )
    resp = json.loads(rv.data)
    assert "access_token" in resp


def test_unauthorized_client(test_client, client):
    client.set_client_metadata(
        {
            "scope": "profile",
            "redirect_uris": ["https://client.test/authorized"],
            "grant_types": ["password"],
        }
    )
    db.session.add(client)
    db.session.commit()

    assertion = JWTBearerGrant.sign(
        foo_key,
        issuer="client-id",
        audience="https://provider.test/token",
        subject=None,
        header={"alg": "HS256", "kid": "1"},
    )
    rv = test_client.post(
        "/oauth/token",
        data={"grant_type": JWTBearerGrant.GRANT_TYPE, "assertion": assertion},
    )
    resp = json.loads(rv.data)
    assert resp["error"] == "unauthorized_client"


def test_token_generator(test_client, app, server):
    m = "tests.flask.test_oauth2.oauth2_server:token_generator"
    app.config.update({"OAUTH2_ACCESS_TOKEN_GENERATOR": m})
    server.load_config(app.config)
    assertion = JWTBearerGrant.sign(
        foo_key,
        issuer="client-id",
        audience="https://provider.test/token",
        subject=None,
        header={"alg": "HS256", "kid": "1"},
    )
    rv = test_client.post(
        "/oauth/token",
        data={"grant_type": JWTBearerGrant.GRANT_TYPE, "assertion": assertion},
    )
    resp = json.loads(rv.data)
    assert "access_token" in resp
    assert "c-" in resp["access_token"]


@pytest.mark.filterwarnings(
    "ignore:'authlib.oauth2.rfc7523.JWTBearerTokenGenerator' is deprecated"
)
def test_jwt_bearer_token_generator(test_client, server):
    private_key = KeySet.import_key_set(read_file_path("jwks_private.json"))
    server.register_token_generator(
        JWTBearerGrant.GRANT_TYPE,
        JWTBearerTokenGenerator(private_key),
    )
    assertion = JWTBearerGrant.sign(
        foo_key,
        issuer="client-id",
        audience="https://provider.test/token",
        subject=None,
        header={"alg": "HS256", "kid": "1"},
    )
    rv = test_client.post(
        "/oauth/token",
        data={"grant_type": JWTBearerGrant.GRANT_TYPE, "assertion": assertion},
    )
    resp = json.loads(rv.data)
    assert "access_token" in resp
    assert resp["access_token"].count(".") == 2


@pytest.mark.filterwarnings(
    "ignore:'authlib.oauth2.rfc7523.JWTBearerTokenGenerator' is deprecated"
)
def test_jwt_bearer_token_generator_jwks_dict(client):
    """A JWKS dict is still accepted as the generator key but deprecated."""
    with pytest.warns(AuthlibDeprecationWarning, match="KeySet.import_key_set"):
        generator = JWTBearerTokenGenerator(read_file_path("jwks_private.json"))
    token = generator.generate(JWTBearerGrant.GRANT_TYPE, client)
    assert token["access_token"].count(".") == 2


@pytest.mark.filterwarnings(
    "ignore:Using implicit key type is not recommended:joserfc.errors.SecurityWarning"
)
def test_sign_with_raw_key(test_client):
    """A raw secret is still accepted as the signing key but deprecated."""
    with pytest.warns(AuthlibDeprecationWarning, match="Please use OctKey"):
        assertion = JWTBearerGrant.sign(
            HMAC_SECRET,
            issuer="client-id",
            audience="https://provider.test/token",
            header={"alg": "HS256", "kid": "1"},
        )
    rv = test_client.post(
        "/oauth/token",
        data={"grant_type": JWTBearerGrant.GRANT_TYPE, "assertion": assertion},
    )
    assert "access_token" in json.loads(rv.data)


@pytest.mark.filterwarnings(
    "ignore:'authlib.oauth2.rfc7523.JWTBearerTokenGenerator' is deprecated"
)
def test_jwt_bearer_token_generator_casts_sub_to_string(client, user):
    """The generated JWT ``sub`` must be a string (RFC 7519 Section 4.1.2), even
    when ``get_user_id()`` returns a non-string such as an integer primary key.
    ``joserfc`` 1.7.3 rejects non-string ``sub`` claims."""
    generator = JWTBearerTokenGenerator(
        KeySet.import_key_set(read_file_path("jwks_private.json")),
        issuer="https://provider.test",
    )
    token = generator.generate(
        JWTBearerGrant.GRANT_TYPE, client, user=user, scope="profile"
    )
    claims = jwt.decode(
        token["access_token"], generator.secret_key, algorithms=["RS256"]
    ).claims
    assert isinstance(user.get_user_id(), int)
    assert claims["sub"] == str(user.get_user_id())


@pytest.mark.filterwarnings(
    "ignore:'authlib.oauth2.rfc7523.JWTBearerTokenGenerator' is deprecated"
)
def test_jwt_bearer_token_generator_filters_scope(client, monkeypatch):
    """The response and the JWT carry the same filtered scope."""
    monkeypatch.setattr(client, "get_allowed_scope", lambda scope: "profile")
    generator = JWTBearerTokenGenerator(
        KeySet.import_key_set(read_file_path("jwks_private.json"))
    )
    token = generator.generate(JWTBearerGrant.GRANT_TYPE, client, scope="profile email")
    claims = jwt.decode(
        token["access_token"], generator.secret_key, algorithms=["RS256"]
    ).claims
    assert token["scope"] == "profile"
    assert claims["scope"] == "profile"


def test_invalid_payload_assertion(test_client):
    assertion = jws.serialize_compact(
        {"alg": "HS256", "kid": "1"},
        "text",
        foo_key,
    )
    rv = test_client.post(
        "/oauth/token",
        data={"grant_type": JWTBearerGrant.GRANT_TYPE, "assertion": assertion},
    )
    resp = json.loads(rv.data)
    assert "Invalid JWT" in resp["error_description"]


def test_missing_assertion_claims(test_client):
    assertion = jwt.encode(
        {"alg": "HS256", "kid": "1"},
        {"iss": "client-id"},
        foo_key,
    )
    rv = test_client.post(
        "/oauth/token",
        data={"grant_type": JWTBearerGrant.GRANT_TYPE, "assertion": assertion},
    )
    resp = json.loads(rv.data)
    assert "Missing claim" in resp["error_description"]


@pytest.mark.parametrize(
    "audience",
    ["https://evil.test/token", ["https://evil.test/token", "https://other.test"]],
)
def test_invalid_audience(test_client, audience):
    """RFC 7523 Section 3: The authorization server MUST reject any JWT that
    does not contain its own identity as the intended audience."""

    assertion = JWTBearerGrant.sign(
        foo_key,
        issuer="client-id",
        audience=audience,
        subject=None,
        header={"alg": "HS256", "kid": "1"},
    )
    rv = test_client.post(
        "/oauth/token",
        data={"grant_type": JWTBearerGrant.GRANT_TYPE, "assertion": assertion},
    )
    resp = json.loads(rv.data)
    assert resp["error"] == "invalid_grant"


@pytest.mark.parametrize(
    "audience",
    ["https://provider.test", ["https://other.test", "https://provider.test/token"]],
)
def test_valid_audience(test_client, audience):
    assertion = JWTBearerGrant.sign(
        foo_key,
        issuer="client-id",
        audience=audience,
        header={"alg": "HS256", "kid": "1"},
    )
    rv = test_client.post(
        "/oauth/token",
        data={"grant_type": JWTBearerGrant.GRANT_TYPE, "assertion": assertion},
    )
    assert "access_token" in json.loads(rv.data)


@pytest.mark.parametrize("audiences", [None, []])
def test_missing_audience_configuration(test_client, monkeypatch, audiences):
    if audiences is None:
        monkeypatch.setattr(
            JWTBearerGrant, "get_audiences", _JWTBearerGrant.get_audiences
        )
    else:
        monkeypatch.setattr(JWTBearerGrant, "get_audiences", lambda self: audiences)

    assertion = JWTBearerGrant.sign(
        foo_key,
        issuer="client-id",
        audience="https://provider.test/token",
        header={"alg": "HS256", "kid": "1"},
    )
    rv = test_client.post(
        "/oauth/token",
        data={"grant_type": JWTBearerGrant.GRANT_TYPE, "assertion": assertion},
    )
    assert rv.status_code == 400
    resp = json.loads(rv.data)
    assert resp["error"] == "invalid_grant"
    assert "audience" in resp["error_description"]
    assert "access_token" not in resp


def test_malformed_assertion(test_client):
    """An 'assertion' that is not a compact JWS is rejected with an OAuth
    error."""
    rv = test_client.post(
        "/oauth/token",
        data={"grant_type": JWTBearerGrant.GRANT_TYPE, "assertion": "not-a-jwt"},
    )
    resp = json.loads(rv.data)
    assert resp["error"] == "invalid_grant"
    assert resp["error_description"] == "Invalid JWT assertion."


def test_non_object_payload_assertion(test_client):
    """An assertion payload that is valid JSON but not a JSON object cannot
    hold claims."""
    assertion = jws.serialize_compact(
        {"alg": "HS256", "kid": "1"},
        '["client-id"]',
        foo_key,
    )
    rv = test_client.post(
        "/oauth/token",
        data={"grant_type": JWTBearerGrant.GRANT_TYPE, "assertion": assertion},
    )
    resp = json.loads(rv.data)
    assert resp["error"] == "invalid_grant"
    assert resp["error_description"] == "Invalid JWT payload."


def test_deeply_nested_payload_assertion(test_client):
    assertion = jws.serialize_compact(
        {"alg": "HS256", "kid": "1"},
        "[" * 30000 + "]" * 30000,
        foo_key,
    )
    rv = test_client.post(
        "/oauth/token",
        data={"grant_type": JWTBearerGrant.GRANT_TYPE, "assertion": assertion},
    )
    resp = json.loads(rv.data)
    assert resp["error"] == "invalid_grant"
    assert resp["error_description"] == "Invalid JWT payload."


def test_missing_iss_claim(test_client):
    """The 'iss' claim is read before the claims are verified, so its absence
    must be reported as an OAuth error."""
    assertion = jwt.encode(
        {"alg": "HS256", "kid": "1"},
        {"aud": "https://provider.test/token", "exp": int(time.time() + 3600)},
        foo_key,
    )
    rv = test_client.post(
        "/oauth/token",
        data={"grant_type": JWTBearerGrant.GRANT_TYPE, "assertion": assertion},
    )
    resp = json.loads(rv.data)
    assert resp["error"] == "invalid_grant"
    assert resp["error_description"] == "Missing claim: 'iss'"


def test_non_string_iss_claim(test_client):
    """A non-string 'iss' claim must not reach 'resolve_issuer_client'."""
    assertion = jwt.encode(
        {"alg": "HS256", "kid": "1"},
        {
            "iss": ["client-id"],
            "aud": "https://provider.test/token",
            "exp": int(time.time() + 3600),
        },
        foo_key,
    )
    rv = test_client.post(
        "/oauth/token",
        data={"grant_type": JWTBearerGrant.GRANT_TYPE, "assertion": assertion},
    )
    resp = json.loads(rv.data)
    assert resp["error"] == "invalid_grant"
    assert resp["error_description"] == "Invalid claim: 'iss'"


def test_unknown_issuer(test_client):
    """'resolve_issuer_client' returning None yields an 'invalid_grant'
    error."""
    assertion = JWTBearerGrant.sign(
        foo_key,
        issuer="unknown-client",
        audience="https://provider.test/token",
        subject=None,
        header={"alg": "HS256", "kid": "1"},
    )
    rv = test_client.post(
        "/oauth/token",
        data={"grant_type": JWTBearerGrant.GRANT_TYPE, "assertion": assertion},
    )
    resp = json.loads(rv.data)
    assert resp["error"] == "invalid_grant"
    assert resp["error_description"] == "The client does not exist on this server."


def test_jwt_bearer_token_generator_deprecated():
    """The generator is deprecated in favor of the RFC 9068 one."""
    with pytest.warns(AuthlibDeprecationWarning, match="rfc9068"):
        JWTBearerTokenGenerator(
            KeySet.import_key_set(read_file_path("jwks_private.json"))
        )


@pytest.mark.filterwarnings(
    "ignore:'authlib.oauth2.rfc7523.JWTBearerTokenGenerator' is deprecated"
)
@pytest.mark.parametrize("use_jwt_generator", [False, True])
def test_default_scope_given_once(
    test_client, server, client, monkeypatch, use_jwt_generator
):
    """JWTBearerGrant gives the default scope. An empty scope is not given the
    default scope again by the token generator."""
    if use_jwt_generator:
        private_key = KeySet.import_key_set(read_file_path("jwks_private.json"))
        server.register_token_generator(
            JWTBearerGrant.GRANT_TYPE,
            JWTBearerTokenGenerator(private_key),
        )

    def get_allowed_scope(scope):
        if not scope:
            return "openid profile"
        return "" if scope == "disallowed" else scope

    monkeypatch.setattr(client, "get_allowed_scope", get_allowed_scope)

    assertion = JWTBearerGrant.sign(
        foo_key,
        issuer="client-id",
        audience="https://provider.test/token",
        subject=None,
        header={"alg": "HS256", "kid": "1"},
    )

    rv = test_client.post(
        "/oauth/token",
        data={
            "grant_type": JWTBearerGrant.GRANT_TYPE,
            "assertion": assertion,
            "scope": "disallowed",
        },
    )
    resp = json.loads(rv.data)
    assert "access_token" in resp
    assert "scope" not in resp

    rv = test_client.post(
        "/oauth/token",
        data={"grant_type": JWTBearerGrant.GRANT_TYPE, "assertion": assertion},
    )
    resp = json.loads(rv.data)
    assert resp["scope"] == "openid profile"

    monkeypatch.setattr(client, "get_allowed_scope", lambda scope: None)
    rv = test_client.post(
        "/oauth/token",
        data={"grant_type": JWTBearerGrant.GRANT_TYPE, "assertion": assertion},
    )
    assert json.loads(rv.data)["error"] == "invalid_scope"


def request_token_with_es256_assertion(test_client, key):
    """Send an assertion of the client signed with ES256."""
    assertion = JWTBearerGrant.sign(
        key,
        issuer="client-id",
        audience="https://provider.test/token",
        subject=None,
        header={"alg": "ES256", "kid": key.kid},
    )
    rv = test_client.post(
        "/oauth/token",
        data={"grant_type": JWTBearerGrant.GRANT_TYPE, "assertion": assertion},
    )
    return json.loads(rv.data)


CLIENT_EC_KEY = ECKey.generate_key("P-256", parameters={"kid": "ec"}, private=True)


def test_client_keys_from_client_model(test_client, client, db):
    """Without an override, the assertion is verified with the keys of the
    client model."""
    client.set_client_metadata(
        {
            **client.client_metadata,
            "jwks": KeySet([CLIENT_EC_KEY]).as_dict(private=False),
        }
    )
    db.session.commit()
    resp = request_token_with_es256_assertion(test_client, CLIENT_EC_KEY)
    assert "access_token" in resp


def test_unknown_issuer_with_custom_claims_processing(test_client, server):
    """An unknown issuer yields an 'invalid_grant' error, even when
    'process_assertion_claims' is overridden and does not resolve the
    client."""

    class CustomJWTBearerGrant(JWTBearerGrant):
        def process_assertion_claims(self, assertion):
            return {"iss": "unknown-client", "sub": None}

    server._token_grants.clear()
    server.register_grant(CustomJWTBearerGrant)
    rv = test_client.post(
        "/oauth/token",
        data={"grant_type": JWTBearerGrant.GRANT_TYPE, "assertion": "assertion"},
    )
    resp = json.loads(rv.data)
    assert resp["error"] == "invalid_grant"
    assert resp["error_description"] == "The client does not exist on this server."


def test_hmac_assertion_without_secret(test_client, server, client, db):
    """Without resolve_client_secret, HS256 assertions are rejected, even
    when the client has a secret."""

    class OAuthJWTBearerGrant(JWTBearerGrant):
        resolve_client_secret = _JWTBearerGrant.resolve_client_secret

    client.client_secret = HMAC_SECRET
    db.session.commit()
    server._token_grants.clear()
    server.register_grant(OAuthJWTBearerGrant)
    assertion = JWTBearerGrant.sign(
        foo_key,
        issuer="client-id",
        audience="https://provider.test/token",
        subject=None,
        header={"alg": "HS256", "kid": "1"},
    )
    rv = test_client.post(
        "/oauth/token",
        data={"grant_type": JWTBearerGrant.GRANT_TYPE, "assertion": assertion},
    )
    assert json.loads(rv.data)["error"] == "invalid_grant"


def test_deprecated_resolve_client_public_key(test_client, server):
    """'resolve_client_public_key' still verifies the assertions, with a
    deprecation warning."""
    with pytest.warns(AuthlibDeprecationWarning, match="resolve_client_public_key"):

        class LegacyJWTBearerGrant(JWTBearerGrant):
            def resolve_client_public_key(self, client):
                return KeySet([CLIENT_EC_KEY])

    server._token_grants.clear()
    server.register_grant(LegacyJWTBearerGrant)
    resp = request_token_with_es256_assertion(test_client, CLIENT_EC_KEY)
    assert "access_token" in resp
