import time
from unittest import mock

import pytest
from django.test import override_settings
from joserfc import jwk
from joserfc import jwt

from authlib.common.urls import url_decode
from authlib.common.urls import urlparse
from authlib.integrations.base_client import InvalidIDTokenError
from authlib.integrations.django_client import OAuth
from authlib.integrations.django_client import OAuthError
from authlib.oidc.core.grants.util import create_half_hash
from tests.util import HMAC_SECRET

from ..util import get_bearer_token
from ..util import get_bearer_token_with_claims
from ..util import mock_send_value

dev_client = {"client_id": "dev-key", "client_secret": "dev-secret"}


def test_register_remote_app():
    oauth = OAuth()
    with pytest.raises(AttributeError):
        oauth.dev  # noqa:B018

    oauth.register(
        "dev",
        client_id="dev",
        client_secret="dev",
        request_token_url="https://provider.test/request-token",
        api_base_url="https://resource.test/api",
        access_token_url="https://provider.test/token",
        authorize_url="https://provider.test/authorize",
    )
    assert oauth.dev.name == "dev"
    assert oauth.dev.client_id == "dev"


def test_register_with_overwrite():
    oauth = OAuth()
    oauth.register(
        "dev_overwrite",
        overwrite=True,
        client_id="dev",
        client_secret="dev",
        request_token_url="https://provider.test/request-token",
        api_base_url="https://resource.test/api",
        access_token_url="https://provider.test/token",
        access_token_params={"foo": "foo"},
        authorize_url="https://provider.test/authorize",
    )
    assert oauth.dev_overwrite.client_id == "dev-client-id"
    assert oauth.dev_overwrite.access_token_params["foo"] == "foo-1"


@override_settings(AUTHLIB_OAUTH_CLIENTS={"dev": dev_client})
def test_register_from_settings():
    oauth = OAuth()
    oauth.register("dev")
    assert oauth.dev.client_id == "dev-key"
    assert oauth.dev.client_secret == "dev-secret"


def test_oauth1_authorize(factory):
    request = factory.get("/login")
    request.session = factory.session

    oauth = OAuth()
    client = oauth.register(
        "dev",
        client_id="dev",
        client_secret="dev",
        request_token_url="https://provider.test/request-token",
        api_base_url="https://resource.test/api",
        access_token_url="https://provider.test/token",
        authorize_url="https://provider.test/authorize",
    )

    with mock.patch("requests.sessions.Session.send") as send:
        send.return_value = mock_send_value("oauth_token=foo&oauth_verifier=baz")

        resp = client.authorize_redirect(request)
        assert resp.status_code == 302
        url = resp.get("Location")
        assert "oauth_token=foo" in url

    request2 = factory.get(url)
    request2.session = request.session
    with mock.patch("requests.sessions.Session.send") as send:
        send.return_value = mock_send_value("oauth_token=a&oauth_token_secret=b")
        token = client.authorize_access_token(request2)
        assert token["oauth_token"] == "a"


def test_oauth2_authorize(factory):
    request = factory.get("/login")
    request.session = factory.session

    oauth = OAuth()
    client = oauth.register(
        "dev",
        client_id="dev",
        client_secret="dev",
        api_base_url="https://resource.test/api",
        access_token_url="https://provider.test/token",
        authorize_url="https://provider.test/authorize",
    )
    rv = client.authorize_redirect(request, "https://client.test/callback")
    assert rv.status_code == 302
    url = rv.get("Location")
    assert "state=" in url
    state = dict(url_decode(urlparse.urlparse(url).query))["state"]

    with mock.patch("requests.sessions.Session.send") as send:
        send.return_value = mock_send_value(get_bearer_token())
        request2 = factory.get(f"/authorize?state={state}&code=foo")
        request2.session = request.session

        token = client.authorize_access_token(request2)
        assert token["access_token"] == "a"


def test_oauth2_authorize_access_denied(factory):
    oauth = OAuth()
    client = oauth.register(
        "dev",
        client_id="dev",
        client_secret="dev",
        api_base_url="https://resource.test/api",
        access_token_url="https://provider.test/token",
        authorize_url="https://provider.test/authorize",
    )

    with mock.patch("requests.sessions.Session.send"):
        request = factory.get("/?error=access_denied&error_description=Not+Allowed")
        request.session = factory.session
        with pytest.raises(OAuthError):
            client.authorize_access_token(request)


def test_oauth2_access_denied_with_post(factory):
    """An error response sent with form_post raises an OAuthError."""
    oauth = OAuth()
    client = oauth.register(
        "dev",
        client_id="dev",
        client_secret="dev",
        access_token_url="https://provider.test/token",
        authorize_url="https://provider.test/authorize",
    )

    with mock.patch("requests.sessions.Session.send") as send:
        request = factory.post(
            "/", {"error": "access_denied", "error_description": "Not Allowed"}
        )
        request.session = factory.session
        with pytest.raises(OAuthError) as exc_info:
            client.authorize_access_token(request)

        assert exc_info.value.error == "access_denied"
        assert exc_info.value.description == "Not Allowed"
        send.assert_not_called()


def test_oauth2_authorize_code_challenge(factory):
    request = factory.get("/login")
    request.session = factory.session

    oauth = OAuth()
    client = oauth.register(
        "dev",
        client_id="dev",
        api_base_url="https://resource.test/api",
        access_token_url="https://provider.test/token",
        authorize_url="https://provider.test/authorize",
        client_kwargs={"code_challenge_method": "S256"},
    )
    rv = client.authorize_redirect(request, "https://client.test/callback")
    assert rv.status_code == 302
    url = rv.get("Location")
    assert "state=" in url
    assert "code_challenge=" in url

    state = dict(url_decode(urlparse.urlparse(url).query))["state"]
    state_data = request.session[f"_state_dev_{state}"]["data"]
    verifier = state_data["code_verifier"]

    def fake_send(sess, req, **kwargs):
        assert f"code_verifier={verifier}" in req.body
        return mock_send_value(get_bearer_token())

    with mock.patch("requests.sessions.Session.send", fake_send):
        request2 = factory.get(f"/authorize?state={state}&code=foo")
        request2.session = request.session
        token = client.authorize_access_token(request2)
        assert token["access_token"] == "a"


def test_oauth2_authorize_code_verifier(factory):
    request = factory.get("/login")
    request.session = factory.session

    oauth = OAuth()
    client = oauth.register(
        "dev",
        client_id="dev",
        api_base_url="https://resource.test/api",
        access_token_url="https://provider.test/token",
        authorize_url="https://provider.test/authorize",
        client_kwargs={"code_challenge_method": "S256"},
    )
    state = "foo"
    code_verifier = "bar"
    rv = client.authorize_redirect(
        request,
        "https://client.test/callback",
        state=state,
        code_verifier=code_verifier,
    )
    assert rv.status_code == 302
    url = rv.get("Location")
    assert "state=" in url
    assert "code_challenge=" in url

    with mock.patch("requests.sessions.Session.send") as send:
        send.return_value = mock_send_value(get_bearer_token())

        request2 = factory.get(f"/authorize?state={state}&code=foo")
        request2.session = request.session

        token = client.authorize_access_token(request2)
        assert token["access_token"] == "a"


def test_openid_authorize(factory):
    request = factory.get("/login")
    request.session = factory.session
    secret_key = jwk.import_key(HMAC_SECRET, "oct")

    oauth = OAuth()
    client = oauth.register(
        "dev",
        client_id="dev",
        jwks={"keys": [secret_key.as_dict()]},
        id_token_signing_alg_values_supported=["HS256"],
        api_base_url="https://resource.test/api",
        access_token_url="https://provider.test/token",
        authorize_url="https://provider.test/authorize",
        client_kwargs={"scope": "openid profile"},
    )

    resp = client.authorize_redirect(request, "https://client.test/callback")
    assert resp.status_code == 302
    url = resp.get("Location")
    assert "nonce=" in url
    query_data = dict(url_decode(urlparse.urlparse(url).query))

    token = get_bearer_token()
    now = int(time.time())
    claims = {
        "sub": "123",
        "iss": "https://provider.test",
        "aud": "dev",
        "iat": now,
        "auth_time": now,
        "exp": now + 3600,
        "nonce": query_data["nonce"],
        "at_hash": create_half_hash(token["access_token"], "HS256").decode("utf-8"),
    }
    id_token = jwt.encode({"alg": "HS256"}, claims, secret_key)
    token["id_token"] = id_token
    state = query_data["state"]
    with mock.patch("requests.sessions.Session.send") as send:
        send.return_value = mock_send_value(token)

        request2 = factory.get(f"/authorize?state={state}&code=foo")
        request2.session = request.session

        token = client.authorize_access_token(request2)
        assert token["access_token"] == "a"
        assert "userinfo" in token
        assert token["userinfo"]["sub"] == "123"


def test_oauth2_access_token_with_post(factory):
    oauth = OAuth()
    client = oauth.register(
        "dev",
        client_id="dev",
        client_secret="dev",
        api_base_url="https://resource.test/api",
        access_token_url="https://provider.test/token",
        authorize_url="https://provider.test/authorize",
    )
    payload = {"code": "a", "state": "b"}

    with mock.patch("requests.sessions.Session.send") as send:
        send.return_value = mock_send_value(get_bearer_token())
        request = factory.post("/token", data=payload)
        request.session = factory.session
        request.session["_state_dev_b"] = {"data": {"flow": "authorize"}}
        token = client.authorize_access_token(request)
        assert token["access_token"] == "a"


def test_oauth2_authorize_session_states(factory):
    """Expired states are refused, and the oldest pending states are removed."""
    oauth = OAuth()
    client = oauth.register(
        "dev",
        client_id="dev",
        client_secret="dev",
        access_token_url="https://provider.test/token",
        authorize_url="https://provider.test/authorize",
    )
    request = factory.get("/login")
    request.session = factory.session
    for i in range(12):
        client.authorize_redirect(
            request, "https://client.test/callback", state=f"s{i}"
        )

    assert set(request.session.keys()) == {f"_state_dev_s{i}" for i in range(2, 12)}

    callback = factory.get("/authorize?code=a&state=s11")
    callback.session = request.session
    callback.session["_state_dev_s11"]["exp"] = time.time() - 1
    with pytest.raises(OAuthError, match="mismatching_state"):
        client.authorize_access_token(callback)


def test_with_fetch_token_in_oauth(factory):
    def fetch_token(name, request):
        return {"access_token": name, "token_type": "bearer"}

    oauth = OAuth(fetch_token=fetch_token)
    client = oauth.register(
        "dev",
        client_id="dev",
        client_secret="dev",
        api_base_url="https://resource.test/api",
        access_token_url="https://provider.test/token",
        authorize_url="https://provider.test/authorize",
    )

    def fake_send(sess, req, **kwargs):
        assert sess.token["access_token"] == "dev"
        return mock_send_value(get_bearer_token())

    with mock.patch("requests.sessions.Session.send", fake_send):
        request = factory.get("/login")
        client.get("/user", request=request)


def test_with_fetch_token_in_register(factory):
    def fetch_token(request):
        return {"access_token": "dev", "token_type": "bearer"}

    oauth = OAuth()
    client = oauth.register(
        "dev",
        client_id="dev",
        client_secret="dev",
        api_base_url="https://resource.test/api",
        access_token_url="https://provider.test/token",
        authorize_url="https://provider.test/authorize",
        fetch_token=fetch_token,
    )

    def fake_send(sess, req, **kwargs):
        assert sess.token["access_token"] == "dev"
        return mock_send_value(get_bearer_token())

    with mock.patch("requests.sessions.Session.send", fake_send):
        request = factory.get("/login")
        client.get("/user", request=request)


def test_request_without_token():
    oauth = OAuth()
    client = oauth.register(
        "dev",
        client_id="dev",
        client_secret="dev",
        api_base_url="https://resource.test/api",
        access_token_url="https://provider.test/token",
        authorize_url="https://provider.test/authorize",
    )

    def fake_send(sess, req, **kwargs):
        auth = req.headers.get("Authorization")
        assert auth is None
        resp = mock.MagicMock()
        resp.text = "hi"
        resp.status_code = 200
        return resp

    with mock.patch("requests.sessions.Session.send", fake_send):
        resp = client.get("/api/user", withhold_token=True)
        assert resp.text == "hi"
        with pytest.raises(OAuthError):
            client.get("https://resource.test/api/user")


def test_logout_redirect(factory):
    """Test logout_redirect generates correct URL with state stored in session."""
    request = factory.get("/logout")
    request.session = factory.session

    oauth = OAuth()
    client = oauth.register(
        "dev",
        client_id="dev",
        client_secret="dev",
        server_metadata_url="https://provider.test/.well-known/openid-configuration",
    )

    metadata = {
        "issuer": "https://provider.test",
        "end_session_endpoint": "https://provider.test/logout",
    }

    with mock.patch("requests.sessions.Session.send") as send:
        send.return_value = mock_send_value(metadata)

        resp = client.logout_redirect(
            request,
            post_logout_redirect_uri="https://client.test/logged-out",
            id_token_hint="fake.id.token",
        )
        assert resp.status_code == 302
        url = resp.get("Location")
        assert "https://provider.test/logout" in url
        assert "id_token_hint=fake.id.token" in url
        assert "post_logout_redirect_uri" in url
        assert "state=" in url

        # Verify state is stored in session
        params = dict(url_decode(urlparse.urlparse(url).query))
        state = params["state"]
        assert f"_state_dev_{state}" in request.session


def test_logout_redirect_without_redirect_uri(factory):
    """Test logout_redirect omits state when no post_logout_redirect_uri is provided."""
    request = factory.get("/logout")
    request.session = factory.session

    oauth = OAuth()
    client = oauth.register(
        "dev",
        client_id="dev",
        client_secret="dev",
        server_metadata_url="https://provider.test/.well-known/openid-configuration",
    )

    metadata = {
        "issuer": "https://provider.test",
        "end_session_endpoint": "https://provider.test/logout",
    }

    with mock.patch("requests.sessions.Session.send") as send:
        send.return_value = mock_send_value(metadata)

        resp = client.logout_redirect(request, id_token_hint="fake.id.token")
        assert resp.status_code == 302
        url = resp.get("Location")
        assert "id_token_hint=fake.id.token" in url
        assert "state" not in url


def test_logout_redirect_missing_endpoint(factory):
    """Test logout_redirect raises RuntimeError when end_session_endpoint is missing."""
    request = factory.get("/logout")
    request.session = factory.session

    oauth = OAuth()
    client = oauth.register(
        "dev",
        client_id="dev",
        client_secret="dev",
        server_metadata_url="https://provider.test/.well-known/openid-configuration",
    )

    metadata = {
        "issuer": "https://provider.test",
        "authorization_endpoint": "https://provider.test/authorize",
    }

    with mock.patch("requests.sessions.Session.send") as send:
        send.return_value = mock_send_value(metadata)

        with pytest.raises(RuntimeError, match='Missing "end_session_endpoint"'):
            client.logout_redirect(request)


def test_validate_logout_response(factory):
    """Test validate_logout_response verifies state and returns stored data."""
    request = factory.get("/logout")
    request.session = factory.session

    oauth = OAuth()
    client = oauth.register(
        "dev",
        client_id="dev",
        client_secret="dev",
        server_metadata_url="https://provider.test/.well-known/openid-configuration",
    )

    metadata = {
        "issuer": "https://provider.test",
        "end_session_endpoint": "https://provider.test/logout",
    }

    with mock.patch("requests.sessions.Session.send") as send:
        send.return_value = mock_send_value(metadata)

        resp = client.logout_redirect(
            request,
            post_logout_redirect_uri="https://client.test/logged-out",
        )
        url = resp.get("Location")
        params = dict(url_decode(urlparse.urlparse(url).query))
        state = params["state"]

        request2 = factory.get(f"/logged-out?state={state}")
        request2.session = request.session
        state_data = client.validate_logout_response(request2)
        assert (
            state_data["post_logout_redirect_uri"] == "https://client.test/logged-out"
        )
        # State should be cleared from session
        assert f"_state_dev_{state}" not in request2.session


def test_validate_logout_response_missing_state(factory):
    """Test validate_logout_response raises OAuthError when state is missing."""
    oauth = OAuth()
    client = oauth.register(
        "dev",
        client_id="dev",
        client_secret="dev",
        server_metadata_url="https://provider.test/.well-known/openid-configuration",
    )

    request = factory.get("/logged-out")
    request.session = factory.session
    with pytest.raises(OAuthError, match='Missing "state" parameter'):
        client.validate_logout_response(request)


def test_validate_logout_response_invalid_state(factory):
    """Test validate_logout_response raises OAuthError when state is invalid."""
    oauth = OAuth()
    client = oauth.register(
        "dev",
        client_id="dev",
        client_secret="dev",
        server_metadata_url="https://provider.test/.well-known/openid-configuration",
    )

    request = factory.get("/logged-out?state=invalid-state")
    request.session = factory.session
    with pytest.raises(OAuthError, match='Invalid "state" parameter'):
        client.validate_logout_response(request)


def test_authorize_access_token_rejects_logout_state(factory):
    """The authorization callback refuses the state of a logout request."""
    oauth = OAuth()
    client = oauth.register(
        "dev",
        client_id="dev",
        client_secret="dev",
        access_token_url="https://provider.test/token",
        authorize_url="https://provider.test/authorize",
        end_session_endpoint="https://provider.test/logout",
    )

    request = factory.get("/logout")
    request.session = factory.session
    resp = client.logout_redirect(
        request, post_logout_redirect_uri="https://client.test/logged-out"
    )
    url = resp.get("Location")
    state = dict(url_decode(urlparse.urlparse(url).query))["state"]

    request2 = factory.get(f"/callback?code=a&state={state}")
    request2.session = request.session
    with pytest.raises(OAuthError, match="mismatching_state"):
        client.authorize_access_token(request2)
    assert f"_state_dev_{state}" in request2.session


def test_validate_logout_response_rejects_authorization_state(factory):
    """The logout callback refuses the state of an authorization request."""
    oauth = OAuth()
    client = oauth.register(
        "dev",
        client_id="dev",
        client_secret="dev",
        access_token_url="https://provider.test/token",
        authorize_url="https://provider.test/authorize",
        end_session_endpoint="https://provider.test/logout",
    )

    request = factory.get("/login")
    request.session = factory.session
    resp = client.authorize_redirect(request, "https://client.test/callback")
    url = resp.get("Location")
    state = dict(url_decode(urlparse.urlparse(url).query))["state"]

    request2 = factory.get(f"/logged-out?state={state}")
    request2.session = request.session
    with pytest.raises(OAuthError, match='Invalid "state" parameter'):
        client.validate_logout_response(request2)
    assert f"_state_dev_{state}" in request2.session


def test_userinfo_sub_mismatch_with_fetched_token(factory):
    """The sub is checked against the token that fetch_token returns, when no
    token is passed.
    """
    oauth = OAuth()
    client = oauth.register(
        "dev",
        client_id="dev",
        client_secret="dev",
        fetch_token=lambda request: get_bearer_token_with_claims(),
        userinfo_endpoint="https://provider.test/userinfo",
    )

    request = factory.get("/profile")
    request.session = factory.session
    with mock.patch("requests.sessions.Session.send") as send:
        send.return_value = mock_send_value({"sub": "456"})
        send.return_value.headers = {"Content-Type": "application/json"}
        with pytest.raises(OAuthError, match="sub"):
            client.userinfo(request=request)


@pytest.mark.parametrize("verify_nonce", [True, False])
def test_openid_authorize_verify_nonce(factory, verify_nonce):
    """Nonce verification can be skipped via register in Django."""
    request = factory.get("/login")
    request.session = factory.session
    secret_key = jwk.import_key(HMAC_SECRET, "oct")

    oauth = OAuth()
    client = oauth.register(
        "dev",
        client_id="dev",
        jwks={"keys": [secret_key.as_dict()]},
        id_token_signing_alg_values_supported=["HS256"],
        access_token_url="https://provider.test/token",
        authorize_url="https://provider.test/authorize",
        client_kwargs={"scope": "openid profile"},
        verify_nonce=verify_nonce,
    )

    resp = client.authorize_redirect(request, "https://client.test/callback")
    state = dict(url_decode(urlparse.urlparse(resp.get("Location")).query))["state"]

    token = get_bearer_token()
    now = int(time.time())
    claims = {
        "sub": "123",
        "iss": "https://provider.test",
        "aud": "dev",
        "iat": now,
        "auth_time": now,
        "exp": now + 3600,
        "at_hash": create_half_hash(token["access_token"], "HS256").decode("utf-8"),
    }
    token["id_token"] = jwt.encode({"alg": "HS256"}, claims, secret_key)

    with mock.patch("requests.sessions.Session.send") as send:
        send.return_value = mock_send_value(token)
        request2 = factory.get(f"/authorize?state={state}&code=foo")
        request2.session = request.session

        if verify_nonce:
            with pytest.raises(InvalidIDTokenError, match="nonce"):
                client.authorize_access_token(request2)
        else:
            auth_token = client.authorize_access_token(request2)
            assert auth_token["userinfo"]["sub"] == "123"
