import base64
import time
from copy import deepcopy
from unittest import mock

import pytest
import requests
from joserfc.jwk import OctKey
from joserfc.jwk import RSAKey

from authlib.common.security import generate_token
from authlib.common.urls import add_params_to_uri
from authlib.common.urls import url_decode
from authlib.common.urls import url_encode
from authlib.common.urls import urlparse
from authlib.integrations.base_client import MissingTokenError
from authlib.integrations.requests_client import OAuth2Session
from authlib.integrations.requests_client import OAuthError
from authlib.oauth2.rfc6749 import MismatchingStateException
from authlib.oauth2.rfc6749 import MissingCodeException
from authlib.oauth2.rfc7523 import ClientSecretJWT
from authlib.oauth2.rfc7523 import PrivateKeyJWT
from tests.util import HMAC_SECRET

from ..util import read_key_file


def mock_json_response(payload):
    def fake_send(r, **kwargs):
        resp = mock.MagicMock()
        resp.status_code = 200
        resp.json = lambda: payload
        return resp

    return fake_send


def mock_raw_response(body, status_code):
    def fake_send(r, **kwargs):
        resp = requests.Response()
        resp.status_code = status_code
        resp._content = body
        resp.url = r.url
        return resp

    return fake_send


def mock_assertion_response(token, session):
    def fake_send(r, **kwargs):
        assert "client_assertion=" in r.body
        assert "client_assertion_type=" in r.body
        resp = mock.MagicMock()
        resp.status_code = 200
        resp.json = lambda: token
        return resp

    session.send = fake_send


@pytest.fixture
def token():
    return {
        "token_type": "Bearer",
        "access_token": "a",
        "refresh_token": "b",
        "expires_in": "3600",
        "expires_at": int(time.time()) + 3600,
    }


def test_invalid_token_type(token):
    token = {
        "token_type": "invalid",
        "access_token": "a",
        "refresh_token": "b",
        "expires_in": "3600",
        "expires_at": int(time.time()) + 3600,
    }
    with OAuth2Session("foo", token=token) as sess:
        with pytest.raises(OAuthError):
            sess.get("https://provider.test")


def test_add_token_to_header(token):
    expected_header = "Bearer " + token["access_token"]

    def verifier(r, **kwargs):
        auth_header = r.headers.get("Authorization", None)
        assert auth_header == expected_header
        resp = mock.MagicMock()
        return resp

    sess = OAuth2Session(client_id="foo", token=token)
    sess.send = verifier
    sess.get("https://provider.test")


def test_session_headers():
    """The headers given to the session are sent with every request."""

    def verifier(r, **kwargs):
        assert r.headers["X-Api-Key"] == "secret"
        assert r.headers["User-Agent"] == requests.utils.default_user_agent()
        return mock.MagicMock()

    sess = OAuth2Session(client_id="foo", headers={"X-Api-Key": "secret"})
    sess.send = verifier
    sess.get("https://provider.test", withhold_token=True)


def test_add_token_to_body(token):
    def verifier(r, **kwargs):
        assert token["access_token"] in r.body
        resp = mock.MagicMock()
        return resp

    sess = OAuth2Session(client_id="foo", token=token, token_placement="body")
    sess.send = verifier
    sess.post("https://provider.test")


def test_add_token_to_uri(token):
    def verifier(r, **kwargs):
        assert token["access_token"] in r.url
        resp = mock.MagicMock()
        return resp

    sess = OAuth2Session(client_id="foo", token=token, token_placement="uri")
    sess.send = verifier
    sess.get("https://provider.test")


def test_create_authorization_url():
    url = "https://provider.test/authorize?foo=bar"

    sess = OAuth2Session(client_id="foo")
    auth_url, state = sess.create_authorization_url(url)
    assert state in auth_url
    assert "foo" in auth_url
    assert "response_type=code" in auth_url

    sess = OAuth2Session(client_id="foo", prompt="none")
    auth_url, state = sess.create_authorization_url(
        url, state="foo", redirect_uri="https://provider.test", scope="profile"
    )
    assert state == "foo"
    assert "provider.test" in auth_url
    assert "profile" in auth_url
    assert "prompt=none" in auth_url


def test_code_challenge():
    sess = OAuth2Session(client_id="foo", code_challenge_method="S256")

    url = "https://provider.test/authorize"
    auth_url, _ = sess.create_authorization_url(url, code_verifier=generate_token(48))
    assert "code_challenge" in auth_url
    assert "code_challenge_method=S256" in auth_url


def test_plain_code_challenge():
    """With plain, the code_challenge is the code_verifier."""
    sess = OAuth2Session(client_id="foo", code_challenge_method="plain")
    code_verifier = generate_token(48)
    auth_url, _ = sess.create_authorization_url(
        "https://provider.test/authorize", code_verifier=code_verifier
    )
    params = dict(url_decode(urlparse.urlparse(auth_url).query))
    assert params["code_challenge"] == code_verifier
    assert params["code_challenge_method"] == "plain"


def test_hybrid_code_challenge():
    """A response_type that contains code gets a code_challenge."""
    sess = OAuth2Session(client_id="foo", code_challenge_method="S256")
    auth_url, _ = sess.create_authorization_url(
        "https://provider.test/authorize",
        code_verifier=generate_token(48),
        response_type="code id_token",
    )
    params = dict(url_decode(urlparse.urlparse(auth_url).query))
    assert params["code_challenge_method"] == "S256"


def test_unsupported_code_challenge_method():
    """An unknown code_challenge_method raises an error."""
    sess = OAuth2Session(client_id="foo", code_challenge_method="s256")
    with pytest.raises(ValueError, match="s256"):
        sess.create_authorization_url(
            "https://provider.test/authorize", code_verifier=generate_token(48)
        )


def test_token_from_fragment(token):
    sess = OAuth2Session("foo")
    response_url = "https://provider.test/callback#" + url_encode(token.items())
    assert sess.token_from_fragment(response_url) == token
    token = sess.fetch_token(authorization_response=response_url)
    assert token == token


def test_token_from_fragment_error_response():
    """The error of an implicit response is reported to the application."""
    sess = OAuth2Session("foo")
    response_url = (
        "https://client.test/cb#error=access_denied"
        "&error_description=The+user+said+no&state=saved"
    )
    with pytest.raises(OAuthError) as exc_info:
        sess.fetch_token(authorization_response=response_url, state="saved")

    assert exc_info.value.error == "access_denied"
    assert exc_info.value.description == "The user said no"


def test_fetch_token_from_fragment_is_expired():
    """The token of an implicit response is an OAuth2Token, like the token of
    the token endpoint."""
    sess = OAuth2Session("foo")
    token = sess.fetch_token(
        authorization_response="https://provider.test/callback"
        "#access_token=a&token_type=bearer&expires_at=100"
    )
    assert token.is_expired()


def test_fetch_token_post(token):
    url = "https://provider.test/token"

    def fake_send(r, **kwargs):
        assert "code=v" in r.body
        assert "client_id=" in r.body
        assert "grant_type=authorization_code" in r.body
        resp = mock.MagicMock()
        resp.status_code = 200
        resp.json = lambda: token
        return resp

    sess = OAuth2Session(client_id="foo")
    sess.send = fake_send
    assert (
        sess.fetch_token(url, authorization_response="https://provider.test/?code=v")
        == token
    )

    sess = OAuth2Session(
        client_id="foo",
        token_endpoint_auth_method="none",
    )
    sess.send = fake_send
    token = sess.fetch_token(url, code="v")
    assert token == token

    error = {"error": "invalid_request"}
    sess = OAuth2Session(client_id="foo", token=token)
    sess.send = mock_json_response(error)
    with pytest.raises(OAuthError):
        sess.fetch_access_token(url)


@pytest.mark.parametrize("body", [b"429 Too Many Requests", b"429", b"null"])
def test_fetch_token_non_json_object_error_response(body):
    sess = OAuth2Session("foo")
    sess.send = mock_raw_response(body, 429)
    with pytest.raises(requests.HTTPError):
        sess.fetch_token("https://provider.test/token")


@pytest.mark.parametrize("status_code", [200, 302])
def test_fetch_token_non_json_object_success_response(status_code):
    sess = OAuth2Session("foo")
    sess.send = mock_raw_response(b"<html></html>", status_code)
    with pytest.raises(ValueError, match="not a JSON object"):
        sess.fetch_token("https://provider.test/token")


def test_fetch_token_json_error_response():
    sess = OAuth2Session("foo")
    sess.send = mock_raw_response(b'{"error": "invalid_grant"}', 400)
    with pytest.raises(OAuthError, match="invalid_grant"):
        sess.fetch_token("https://provider.test/token")


def test_fetch_token_server_error_json_response():
    sess = OAuth2Session("foo")
    sess.send = mock_raw_response(b'{"message": "upstream timeout"}', 500)
    with pytest.raises(requests.HTTPError):
        sess.fetch_token("https://provider.test/token")


def test_fetch_token_get(token):
    url = "https://provider.test/token"

    def fake_send(r, **kwargs):
        assert "code=v" in r.url
        assert "grant_type=authorization_code" in r.url
        resp = mock.MagicMock()
        resp.status_code = 200
        resp.json = lambda: token
        return resp

    sess = OAuth2Session(client_id="foo")
    sess.send = fake_send
    token = sess.fetch_token(
        url, authorization_response="https://provider.test/?code=v", method="GET"
    )
    assert token == token

    sess = OAuth2Session(
        client_id="foo",
        token_endpoint_auth_method="none",
    )
    sess.send = fake_send
    token = sess.fetch_token(url, code="v", method="GET")
    assert token == token

    token = sess.fetch_token(url + "?q=a", code="v", method="GET")
    assert token == token


def test_token_auth_method_client_secret_post(token):
    url = "https://provider.test/token"

    def fake_send(r, **kwargs):
        assert "code=v" in r.body
        assert "client_id=" in r.body
        assert "client_secret=bar" in r.body
        assert "grant_type=authorization_code" in r.body
        resp = mock.MagicMock()
        resp.status_code = 200
        resp.json = lambda: token
        return resp

    sess = OAuth2Session(
        client_id="foo",
        client_secret="bar",
        token_endpoint_auth_method="client_secret_post",
    )
    sess.send = fake_send
    token = sess.fetch_token(url, code="v")
    assert token == token


@pytest.mark.parametrize(
    "encode_client_credentials,credentials",
    [
        (True, "demo%3Afoo:s%2B%2F%3D%25%20"),
        (False, "demo:foo:s+/=% "),
    ],
    ids=["encoded", "not-encoded"],
)
def test_token_auth_method_client_secret_basic(
    token, encode_client_credentials, credentials
):
    """Per RFC 6749 §2.3.1, the credentials are encoded before they are
    sent, unless the encoding is disabled.
    """
    url = "https://provider.test/token"
    expected = "Basic " + base64.b64encode(credentials.encode()).decode()

    def fake_send(r, **kwargs):
        assert r.headers["Authorization"] == expected
        resp = mock.MagicMock()
        resp.status_code = 200
        resp.json = lambda: token
        return resp

    sess = OAuth2Session(
        client_id="demo:foo",
        client_secret="s+/=% ",
        encode_client_credentials=encode_client_credentials,
    )
    sess.send = fake_send
    assert sess.fetch_token(url, code="v") == token


def test_token_auth_method_client_secret_basic_integer_client_id(token):
    """A client ID given as an integer is sent as text."""
    url = "https://provider.test/token"
    expected = "Basic " + base64.b64encode(b"12345:s").decode()

    def fake_send(r, **kwargs):
        assert r.headers["Authorization"] == expected
        resp = mock.MagicMock()
        resp.status_code = 200
        resp.json = lambda: token
        return resp

    sess = OAuth2Session(client_id=12345, client_secret="s")
    sess.send = fake_send
    assert sess.fetch_token(url, code="v") == token


def test_access_token_response_hook(token):
    url = "https://provider.test/token"

    def access_token_response_hook(resp):
        assert resp.json() == token
        return resp

    sess = OAuth2Session(client_id="foo", token=token)
    sess.register_compliance_hook("access_token_response", access_token_response_hook)
    sess.send = mock_json_response(token)
    assert sess.fetch_token(url) == token


def test_password_grant_type(token):
    url = "https://provider.test/token"

    def fake_send(r, **kwargs):
        assert "username=v" in r.body
        assert "grant_type=password" in r.body
        assert "scope=profile" in r.body
        resp = mock.MagicMock()
        resp.status_code = 200
        resp.json = lambda: token
        return resp

    sess = OAuth2Session(client_id="foo", scope="profile")
    sess.send = fake_send
    token = sess.fetch_token(url, username="v", password="v")
    assert token == token


def test_client_credentials_type(token):
    url = "https://provider.test/token"

    def fake_send(r, **kwargs):
        assert "grant_type=client_credentials" in r.body
        assert "scope=profile" in r.body
        resp = mock.MagicMock()
        resp.status_code = 200
        resp.json = lambda: token
        return resp

    sess = OAuth2Session(
        client_id="foo",
        client_secret="v",
        scope="profile",
    )
    sess.send = fake_send
    token = sess.fetch_token(url)
    assert token == token


def test_cleans_previous_token_before_fetching_new_one(token):
    """Makes sure the previous token is cleaned before fetching a new one.
    The reason behind it is that, if the previous token is expired, this
    method shouldn't fail with a TokenExpiredError, since it's attempting
    to get a new one (which shouldn't be expired).
    """
    now = int(time.time())
    new_token = deepcopy(token)
    past = now - 7200
    token["expires_at"] = past
    new_token["expires_at"] = now + 3600
    url = "https://provider.test/token"

    with mock.patch("time.time", lambda: now):
        sess = OAuth2Session(client_id="foo", token=token)
        sess.send = mock_json_response(new_token)
        assert sess.fetch_token(url) == new_token


def test_mis_match_state(token):
    sess = OAuth2Session("foo")
    with pytest.raises(MismatchingStateException):
        sess.fetch_token(
            "https://provider.test/token",
            authorization_response="https://provider.test/no-state?code=abc",
            state="somestate",
        )


def test_token_status():
    token = dict(access_token="a", token_type="bearer", expires_at=100)
    sess = OAuth2Session("foo", token=token)

    assert sess.token.is_expired


def test_token_status2():
    token = dict(access_token="a", token_type="bearer", expires_in=10)
    sess = OAuth2Session("foo", token=token, leeway=15)

    assert sess.token.is_expired(sess.leeway)


def test_token_status3():
    token = dict(access_token="a", token_type="bearer", expires_in=10)
    sess = OAuth2Session("foo", token=token, leeway=5)

    assert not sess.token.is_expired(sess.leeway)


def test_expires_in_used_when_expires_at_unparseable():
    """Test that expires_in is used as fallback when expires_at is unparsable."""
    token = dict(
        access_token="a",
        token_type="bearer",
        expires_in=3600,  # 1 hour from now
        expires_at="2024-01-01T00:00:00Z",  # Unparsable - should fall back to expires_in
    )
    sess = OAuth2Session("foo", token=token)

    # The token should use expires_in since expires_at is unparsable
    # So it should be considered expired with leeway > 3600
    assert sess.token.is_expired(leeway=3700) is True
    # And not expired with leeway < 3600
    assert sess.token.is_expired(leeway=0) is False
    # expires_at should be calculated from expires_in
    assert isinstance(sess.token["expires_at"], int)


def test_unparseable_expires_at_returns_none():
    """Test that is_expired returns None when expires_at is unparsable and no expires_in."""
    token = dict(
        access_token="a",
        token_type="bearer",
        expires_at="2024-01-01T00:00:00Z",  # Unparsable date string
    )
    sess = OAuth2Session("foo", token=token)

    # Should return None since we can't determine expiration
    assert sess.token.is_expired() is None
    # The unparsable expires_at should be preserved in the token
    assert sess.token["expires_at"] == "2024-01-01T00:00:00Z"
    # No expires_in should be calculated
    assert "expires_in" not in sess.token


def test_token_expired():
    token = dict(access_token="a", token_type="bearer", expires_at=100)
    sess = OAuth2Session("foo", token=token)
    with pytest.raises(OAuthError):
        sess.get(
            "https://provider.test/token",
        )


def test_missing_token():
    sess = OAuth2Session("foo")
    with pytest.raises(OAuthError):
        sess.get(
            "https://provider.test/token",
        )


def test_register_compliance_hook(token):
    sess = OAuth2Session("foo")
    with pytest.raises(ValueError):
        sess.register_compliance_hook(
            "invalid_hook",
            lambda o: o,
        )

    def protected_request(url, headers, data):
        assert "Authorization" in headers
        return url, headers, data

    sess = OAuth2Session("foo", token=token)
    sess.register_compliance_hook(
        "protected_request",
        protected_request,
    )
    sess.send = mock_json_response({"name": "a"})
    sess.get("https://resource.test/user")


def test_auto_refresh_token(token):
    def _update_token(token_, refresh_token=None, access_token=None):
        assert refresh_token == "b"
        assert token == token_

    update_token = mock.Mock(side_effect=_update_token)
    old_token = dict(
        access_token="a", refresh_token="b", token_type="bearer", expires_at=100
    )
    sess = OAuth2Session(
        "foo",
        token=old_token,
        token_endpoint="https://provider.test/token",
        update_token=update_token,
    )
    sess.send = mock_json_response(token)
    sess.get("https://resource.test/user")
    assert update_token.called


def test_auto_refresh_token2(token):
    def _update_token(token_, refresh_token=None, access_token=None):
        assert access_token == "a"
        assert token == token_

    update_token = mock.Mock(side_effect=_update_token)
    old_token = dict(access_token="a", token_type="bearer", expires_at=100)

    sess = OAuth2Session(
        "foo",
        token=old_token,
        token_endpoint="https://provider.test/token",
        grant_type="client_credentials",
    )
    sess.send = mock_json_response(token)
    sess.get("https://resource.test/user")
    assert not update_token.called

    sess = OAuth2Session(
        "foo",
        token=old_token,
        token_endpoint="https://provider.test/token",
        grant_type="client_credentials",
        update_token=update_token,
    )
    sess.send = mock_json_response(token)
    sess.get("https://resource.test/user")
    assert update_token.called


def test_auto_refresh_token_after_explicit_client_credentials(token):
    sess = OAuth2Session("foo", token_endpoint="https://provider.test/token")
    sess.send = mock_json_response(token)
    sess.fetch_token(grant_type="client_credentials")

    sess.token = dict(access_token="a", token_type="bearer", expires_at=100)
    sess.get("https://resource.test/user")
    assert sess.token["access_token"] == token["access_token"]


def _recording_urls(urls, token):
    def fake_send(r, **kwargs):
        urls.append(r.url)
        return mock_json_response(token)(r)

    return fake_send


def test_auto_refresh_token_with_fetch_token_url(token):
    """Without a token_endpoint, a new token is fetched from the fetch_token URL."""
    urls = []
    sess = OAuth2Session("foo")
    sess.send = _recording_urls(urls, token)
    sess.fetch_token("https://provider.test/token")

    sess.token = dict(access_token="a", token_type="bearer", expires_at=100)
    sess.get("https://resource.test/user")
    assert urls == [
        "https://provider.test/token",
        "https://provider.test/token",
        "https://resource.test/user",
    ]


def test_fetch_token_url_does_not_replace_token_endpoint(token):
    urls = []
    sess = OAuth2Session("foo", token_endpoint="https://provider.test/token")
    sess.send = _recording_urls(urls, token)
    sess.fetch_token("https://other.test/token")

    sess.token = dict(access_token="a", token_type="bearer", expires_at=100)
    sess.get("https://resource.test/user")
    assert urls[1] == "https://provider.test/token"


def test_authorization_code_fetch_token_url_is_not_remembered(token):
    sess = OAuth2Session("foo")
    sess.send = mock_json_response(token)
    sess.fetch_token("https://provider.test/token", code="c")
    assert sess.metadata.get("token_endpoint") is None


def _recording_send(bodies, token):
    def fake_send(r, **kwargs):
        bodies.append(r.body)
        resp = mock.MagicMock()
        resp.status_code = 200
        resp.json = lambda: token
        return resp

    return fake_send


def test_auto_refresh_token_sends_access_token_params(token):
    """A new token fetched on expiry is requested with access_token_params."""
    bodies = []
    sess = OAuth2Session(
        "foo",
        token=dict(access_token="a", token_type="bearer", expires_at=100),
        token_endpoint="https://provider.test/token",
        grant_type="client_credentials",
        access_token_params={"audience": "api"},
    )
    sess.send = _recording_send(bodies, token)
    sess.get("https://resource.test/user")
    assert "audience=api" in bodies[0]


def test_initial_token_fetch_sends_access_token_params(token):
    """The first automatic token fetch is requested with access_token_params."""
    bodies = []
    sess = OAuth2Session(
        "foo",
        token_endpoint="https://provider.test/token",
        grant_type="client_credentials",
        access_token_params={"audience": "api"},
    )
    sess.send = _recording_send(bodies, token)
    sess.get("https://resource.test/user")
    assert "audience=api" in bodies[0]


def test_fetch_token_arguments_override_access_token_params(token):
    """The arguments of fetch_token take precedence over access_token_params."""
    bodies = []
    sess = OAuth2Session("foo", access_token_params={"audience": "api"})
    sess.send = _recording_send(bodies, token)
    sess.fetch_token(
        "https://provider.test/token",
        grant_type="client_credentials",
        audience="other",
    )
    assert "audience=other" in bodies[0]
    assert "audience=api" not in bodies[0]


def test_access_token_params_grant_type(token):
    """A grant_type in access_token_params is used when none is given."""
    bodies = []
    sess = OAuth2Session("foo", access_token_params={"grant_type": "urn:custom"})
    sess.send = _recording_send(bodies, token)
    sess.fetch_token("https://provider.test/token")
    sess.fetch_token("https://provider.test/token", grant_type="client_credentials")
    assert "grant_type=urn%3Acustom" in bodies[0]
    assert "grant_type=client_credentials" in bodies[1]


def test_explicit_authorization_code_grant_is_not_remembered(token):
    sess = OAuth2Session("foo", token_endpoint="https://provider.test/token")
    sess.send = mock_json_response(token)
    sess.fetch_token(grant_type="authorization_code", code="c")
    assert sess.metadata.get("grant_type") is None


def test_revoke_token():
    sess = OAuth2Session("a")
    answer = {"status": "ok"}
    sess.send = mock_json_response(answer)
    resp = sess.revoke_token("https://provider.test/token", "hi")
    assert resp.json() == answer
    resp = sess.revoke_token(
        "https://provider.test/token", "hi", token_type_hint="access_token"
    )
    assert resp.json() == answer

    def revoke_token_request(url, headers, data):
        assert url == "https://provider.test/token"
        return url, headers, data

    sess.register_compliance_hook(
        "revoke_token_request",
        revoke_token_request,
    )
    sess.revoke_token(
        "https://provider.test/token", "hi", body="", token_type_hint="access_token"
    )


def test_introspect_token():
    sess = OAuth2Session("a")
    answer = {
        "active": True,
        "client_id": "l238j323ds-23ij4",
        "username": "jdoe",
        "scope": "read write dolphin",
        "sub": "Z5O3upPC88QrAjx00dis",
        "aud": "https://resource.test/resource",
        "iss": "https://provider.test/",
        "exp": 1419356238,
        "iat": 1419350238,
    }
    sess.send = mock_json_response(answer)
    resp = sess.introspect_token("https://provider.test/token", "hi")
    assert resp.json() == answer


def test_client_secret_jwt(token):
    sess = OAuth2Session(
        "id", HMAC_SECRET, token_endpoint_auth_method="client_secret_jwt"
    )
    sess.register_client_auth_method(ClientSecretJWT())

    mock_assertion_response(token, sess)
    token = sess.fetch_token("https://provider.test/token")
    assert token == token


def test_client_secret_jwt2(token):
    sess = OAuth2Session(
        "id",
        OctKey.import_key(HMAC_SECRET),
        token_endpoint_auth_method=ClientSecretJWT(),
    )
    mock_assertion_response(token, sess)
    token = sess.fetch_token("https://provider.test/token")
    assert token == token


def test_unregistered_client_auth_method():
    sess = OAuth2Session(
        "id", HMAC_SECRET, token_endpoint_auth_method="client_secret_jwt"
    )
    with pytest.raises(ValueError, match="client_secret_jwt"):
        sess.fetch_token("https://provider.test/token")


def test_private_key_jwt(token):
    client_secret = read_key_file("rsa_private.pem")
    sess = OAuth2Session(
        "id", client_secret, token_endpoint_auth_method="private_key_jwt"
    )
    sess.register_client_auth_method(PrivateKeyJWT())
    mock_assertion_response(token, sess)
    token = sess.fetch_token("https://provider.test/token")
    assert token == token


def test_private_key_jwt2(token):
    client_secret = RSAKey.import_key(read_key_file("rsa_private.pem"))
    sess = OAuth2Session(
        "id",
        client_secret,
        token_endpoint_auth_method=PrivateKeyJWT(),
    )
    mock_assertion_response(token, sess)
    token = sess.fetch_token("https://provider.test/token")
    assert token == token


def test_custom_client_auth_method(token):
    def auth_client(client, method, uri, headers, body):
        uri = add_params_to_uri(
            uri,
            [
                ("client_id", client.client_id),
                ("client_secret", client.client_secret),
            ],
        )
        uri = uri + "&" + body
        body = ""
        return uri, headers, body

    sess = OAuth2Session("id", "secret", token_endpoint_auth_method="client_secret_uri")
    sess.register_client_auth_method(("client_secret_uri", auth_client))

    def fake_send(r, **kwargs):
        assert "client_id=" in r.url
        assert "client_secret=" in r.url
        resp = mock.MagicMock()
        resp.status_code = 200
        resp.json = lambda: token
        return resp

    sess.send = fake_send
    token = sess.fetch_token("https://provider.test/token")
    assert token == token


def test_use_client_token_auth(token):
    import requests

    expected_header = "Bearer " + token["access_token"]

    def verifier(r, **kwargs):
        auth_header = r.headers.get("Authorization", None)
        assert auth_header == expected_header
        resp = mock.MagicMock()
        return resp

    client = OAuth2Session(client_id="foo", token=token)

    sess = requests.Session()
    sess.send = verifier
    sess.get("https://provider.test", auth=client.token_auth)


def test_use_default_request_timeout(token):
    expected_timeout = 15

    def verifier(r, **kwargs):
        timeout = kwargs.get("timeout")
        assert timeout == expected_timeout
        resp = mock.MagicMock()
        return resp

    client = OAuth2Session(
        client_id="foo",
        token=token,
        default_timeout=expected_timeout,
    )

    client.send = verifier
    client.request("GET", "https://provider.test", withhold_token=False)


def test_override_default_request_timeout(token):
    default_timeout = 15
    expected_timeout = 10

    def verifier(r, **kwargs):
        timeout = kwargs.get("timeout")
        assert timeout == expected_timeout
        resp = mock.MagicMock()
        return resp

    client = OAuth2Session(
        client_id="foo",
        token=token,
        default_timeout=default_timeout,
    )

    client.send = verifier
    client.request(
        "GET", "https://provider.test", withhold_token=False, timeout=expected_timeout
    )


def test_initial_client_credentials_auto_fetch(token):
    """Fetch a token before the first protected request."""
    requests_sent = []
    token_url = "https://provider.test/token"
    resource_url = "https://resource.test/user"

    def fake_send(request, **kwargs):
        requests_sent.append(request.url)

        response = mock.MagicMock()
        response.status_code = 200

        if request.url == token_url:
            assert request.method == "POST"
            assert "grant_type=client_credentials" in request.body
            response.json.return_value = token

        elif request.url == resource_url:
            assert request.headers.get("Authorization") == "Bearer a"

        else:
            raise AssertionError(f"Unexpected request: {request.url}")

        return response

    with OAuth2Session(
        client_id="foo",
        client_secret="bar",
        token_endpoint=token_url,
        grant_type="client_credentials",
    ) as client:
        client.send = fake_send
        response = client.get(resource_url)
        assert response.status_code == 200

    assert requests_sent == [token_url, resource_url]


def test_initial_client_credentials_missing_endpoint():
    """Missing endpoint must raise before any HTTP request."""
    with OAuth2Session(
        client_id="foo",
        client_secret="bar",
        grant_type="client_credentials",
    ) as client:
        client.send = mock.Mock()

        with pytest.raises(MissingTokenError):
            client.get("https://resource.test/user")

        client.send.assert_not_called()


def test_repeated_body_parameters(token):
    """The RFC 8707 resource and RFC 8693 audience parameters keep all their values."""
    bodies = []

    def fake_send(r, **kwargs):
        bodies.append(r.body)
        resp = mock.MagicMock()
        resp.status_code = 200
        resp.json = lambda: token
        return resp

    url = "https://provider.test/token"
    body = (
        "resource=https%3A%2F%2Fa.test%2F&resource=https%3A%2F%2Fb.test%2F"
        "&audience=c&audience=d"
    )
    sess = OAuth2Session("foo", "bar", token=token)
    sess.send = fake_send
    sess.fetch_token(url, body=body, grant_type="client_credentials")
    sess.refresh_token(url, refresh_token="b", body=body)
    sess.revoke_token(url, "hi", body=body)
    sess.introspect_token(url, "hi", body=body)

    assert len(bodies) == 4
    for sent in bodies:
        params = url_decode(sent)
        assert [value for key, value in params if key == "resource"] == [
            "https://a.test/",
            "https://b.test/",
        ]
        assert [value for key, value in params if key == "audience"] == ["c", "d"]
        keys = [key for key, _ in params]
        assert len(set(keys)) == len(keys) - 2


def test_duplicate_body_parameters(token):
    """Other body parameters given twice are sent once, with the last value."""
    bodies = []

    def fake_send(r, **kwargs):
        bodies.append(r.body)
        resp = mock.MagicMock()
        resp.status_code = 200
        resp.json = lambda: token
        return resp

    sess = OAuth2Session("foo", scope="openid")
    sess.send = fake_send
    sess.fetch_token(
        "https://provider.test/token",
        body="grant_type=client_credentials&scope=profile",
    )

    params = url_decode(bodies[0])
    assert [value for key, value in params if key == "grant_type"] == [
        "client_credentials"
    ]
    assert [value for key, value in params if key == "scope"] == ["openid"]


def test_list_parameters(token):
    """The resource and audience parameters accept a list of values."""
    bodies = []

    def fake_send(r, **kwargs):
        bodies.append(r.body)
        resp = mock.MagicMock()
        resp.status_code = 200
        resp.json = lambda: token
        return resp

    url = "https://provider.test/token"
    sess = OAuth2Session("foo", token=token)
    sess.send = fake_send
    sess.fetch_token(
        url, grant_type="client_credentials", resource=["a", "b"], audience=["c"]
    )
    sess.refresh_token(url, refresh_token="r", resource=["a", "b"], audience=["c"])

    for sent in bodies:
        params = url_decode(sent)
        assert [value for key, value in params if key == "resource"] == ["a", "b"]
        assert [value for key, value in params if key == "audience"] == ["c"]


CALLBACKS_WITHOUT_CODE = [
    "https://client.test/cb?x=1",
    "https://client.test/cb?state=other",
    "https://client.test/cb?error=access_denied&state=saved",
]


@pytest.mark.parametrize("authorization_response", CALLBACKS_WITHOUT_CODE)
def test_fetch_token_authorization_response_without_code(authorization_response):
    """A callback without code never falls back to another grant."""
    sess = OAuth2Session("foo", "secret")
    sess.send = mock.Mock()
    with pytest.raises(MissingCodeException):
        sess.fetch_token(
            "https://provider.test/token",
            authorization_response=authorization_response,
            state="saved",
        )

    sess.send.assert_not_called()


def test_refresh_token_keeps_the_refresh_token_missing_from_the_response():
    """A refresh response without refresh_token keeps the previous one."""
    old_token = dict(access_token="a", refresh_token="b", token_type="bearer")
    sess = OAuth2Session("foo", token=old_token)
    sess.send = mock_json_response(
        {"access_token": "c", "token_type": "bearer", "expires_in": 3600}
    )
    sess.refresh_token("https://provider.test/token")
    assert sess.token["access_token"] == "c"
    assert sess.token["refresh_token"] == "b"


def test_ensure_active_token_without_argument(token):
    """Without argument, ensure_active_token refreshes the token of the session."""
    old_token = dict(
        access_token="a", refresh_token="b", token_type="bearer", expires_at=100
    )
    sess = OAuth2Session(
        "foo", token=old_token, token_endpoint="https://provider.test/token"
    )
    sess.send = mock_json_response(token)
    assert sess.ensure_active_token() is True
    assert sess.token["access_token"] == token["access_token"]


def test_ensure_active_token_without_token():
    """Without a token, ensure_active_token raises MissingTokenError."""
    sess = OAuth2Session("foo")
    with pytest.raises(MissingTokenError):
        sess.ensure_active_token()


def test_refresh_token_without_token():
    """Without a refresh token or a token, refresh_token raises
    MissingTokenError."""
    sess = OAuth2Session("foo")
    with pytest.raises(MissingTokenError):
        sess.refresh_token("https://provider.test/token")


def test_revoke_token_without_token():
    """Without a token to revoke, revoke_token raises MissingTokenError."""
    sess = OAuth2Session("foo")
    with pytest.raises(MissingTokenError):
        sess.revoke_token("https://provider.test/revoke")
