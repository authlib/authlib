import time

import pytest
from joserfc import jwk
from joserfc import jwt

from authlib.common.urls import url_decode
from authlib.common.urls import urlparse
from authlib.oauth2.client import OAuth2Client
from authlib.oauth2.rfc9101 import sign_request_object
from tests.util import read_file_path

CLIENT_SECRET = "a-client-secret-that-is-long-enough-for-hs256"


@pytest.fixture
def rsa_key():
    return jwk.import_key(read_file_path("jwk_private.json"))


def query_of(url):
    return dict(url_decode(urlparse.urlparse(url).query))


def test_sign_request_object(rsa_key):
    request_object = sign_request_object(
        rsa_key,
        "client-id",
        {"response_type": "code", "scope": "openid", "nonce": None},
        audience="https://server.test",
    )
    token = jwt.decode(request_object, rsa_key, algorithms=["RS256"])
    claims = token.claims
    assert claims["response_type"] == "code"
    assert claims["scope"] == "openid"
    assert "nonce" not in claims
    assert claims["iss"] == "client-id"
    assert claims["client_id"] == "client-id"
    assert claims["aud"] == "https://server.test"


def test_sign_request_object_time_claims(rsa_key):
    before = int(time.time())
    request_object = sign_request_object(rsa_key, "client-id", {})
    claims = jwt.decode(request_object, rsa_key, algorithms=["RS256"]).claims
    assert before <= claims["iat"] <= int(time.time())
    assert claims["nbf"] == claims["iat"]
    assert claims["exp"] == claims["iat"] + 300
    assert len(claims["jti"]) == 36

    other = sign_request_object(rsa_key, "client-id", {}, expires_in=60)
    other_claims = jwt.decode(other, rsa_key, algorithms=["RS256"]).claims
    assert other_claims["exp"] == other_claims["iat"] + 60
    assert other_claims["jti"] != claims["jti"]


def test_sign_request_object_params_replace_time_claims(rsa_key):
    request_object = sign_request_object(
        rsa_key, "client-id", {"exp": 1999999999, "jti": "my-id"}
    )
    claims = jwt.decode(request_object, rsa_key, algorithms=["RS256"]).claims
    assert claims["exp"] == 1999999999
    assert claims["jti"] == "my-id"


@pytest.mark.parametrize(
    ("key", "alg"),
    [
        (jwk.OctKey.import_key(CLIENT_SECRET), "HS256"),
        (jwk.RSAKey.generate_key(2048), "RS256"),
        (jwk.ECKey.generate_key("P-256"), "ES256"),
        (jwk.ECKey.generate_key("P-384"), "ES384"),
        (jwk.ECKey.generate_key("P-521"), "ES512"),
        (jwk.OKPKey.generate_key("Ed25519"), "Ed25519"),
    ],
)
def test_sign_request_object_chooses_the_algorithm(key, alg):
    request_object = sign_request_object(key, "client-id", {"response_type": "code"})
    token = jwt.decode(request_object, key, algorithms=[alg])
    assert token.header["alg"] == alg


def test_sign_request_object_cannot_choose_the_algorithm():
    key_set = jwk.KeySet([jwk.RSAKey.generate_key(2048)])
    with pytest.raises(ValueError, match="pass 'alg'"):
        sign_request_object(key_set, "client-id", {})


def test_sign_request_object_header(rsa_key):
    request_object = sign_request_object(
        rsa_key,
        "client-id",
        {"response_type": "code"},
        header={"typ": "oauth-authz-req+jwt"},
    )
    token = jwt.decode(request_object, rsa_key, algorithms=["RS256"])
    assert token.header["typ"] == "oauth-authz-req+jwt"
    assert token.header["alg"] == "RS256"
    assert "aud" not in token.claims


def test_sign_request_object_hmac():
    key = jwk.OctKey.import_key(CLIENT_SECRET)
    request_object = sign_request_object(
        key, "client-id", {"response_type": "code"}, alg="HS256"
    )
    token = jwt.decode(request_object, key, algorithms=["HS256"])
    assert token.header["alg"] == "HS256"


def test_sign_request_object_rejects_none(rsa_key):
    with pytest.raises(ValueError, match="must be signed"):
        sign_request_object(rsa_key, "client-id", {}, alg="none")


@pytest.mark.parametrize("name", ["request", "request_uri"])
def test_sign_request_object_rejects_nested_request(rsa_key, name):
    with pytest.raises(ValueError, match="cannot contain"):
        sign_request_object(rsa_key, "client-id", {name: "value"})


def test_create_authorization_url_without_request_object():
    client = OAuth2Client(None, client_id="client-id", scope="openid")
    url, state = client.create_authorization_url(
        "https://server.test/authorize", nonce="n"
    )
    query = query_of(url)
    assert query["nonce"] == "n"
    assert query["state"] == state
    assert "request" not in query


def test_create_authorization_url_with_request_object(rsa_key):
    client = OAuth2Client(
        None,
        client_id="client-id",
        scope="openid profile",
        redirect_uri="https://client.test/cb",
        code_challenge_method="S256",
    )
    url, state = client.create_authorization_url(
        "https://server.test/authorize",
        code_verifier="v" * 48,
        nonce="n",
        request_object_key=rsa_key,
        request_object_audience="https://server.test",
    )
    query = query_of(url)

    # Only these parameters stay in the URL.
    assert set(query) == {"client_id", "response_type", "scope", "state", "request"}
    assert query["state"] == state
    assert query["client_id"] == "client-id"
    assert query["response_type"] == "code"
    assert query["scope"] == "openid profile"

    # The other parameters are in the signed request object.
    claims = jwt.decode(query["request"], rsa_key, algorithms=["RS256"]).claims
    assert claims["client_id"] == query["client_id"]
    assert claims["response_type"] == query["response_type"]
    assert claims["scope"] == query["scope"]
    assert claims["state"] == state
    assert claims["nonce"] == "n"
    assert claims["redirect_uri"] == "https://client.test/cb"
    assert claims["code_challenge_method"] == "S256"
    assert "code_challenge" in claims
    assert claims["iss"] == "client-id"
    assert claims["aud"] == "https://server.test"


def test_create_authorization_url_request_object_hmac():
    key = jwk.OctKey.import_key(CLIENT_SECRET)
    client = OAuth2Client(None, client_id="client-id", scope="openid")
    url, _ = client.create_authorization_url(
        "https://server.test/authorize",
        request_object_key=key,
    )
    request_object = query_of(url)["request"]
    token = jwt.decode(request_object, key, algorithms=["HS256"])
    assert token.claims["scope"] == "openid"
