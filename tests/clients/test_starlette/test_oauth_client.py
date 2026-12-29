import base64
import json
import time
from itertools import cycle

import httpx2
import pytest
from httpx2 import ASGITransport
from joserfc import jwk
from joserfc import jwt
from starlette.config import Config
from starlette.datastructures import URL
from starlette.middleware.sessions import SessionMiddleware
from starlette.requests import Request

from authlib.common.urls import url_decode
from authlib.common.urls import urlparse
from authlib.integrations.base_client import InvalidIDTokenError
from authlib.integrations.base_client import MismatchingIssuerError
from authlib.integrations.starlette_client import OAuth
from authlib.integrations.starlette_client import OAuthError
from authlib.oidc.core.grants.util import create_half_hash
from tests.util import HMAC_SECRET

from ..asgi_helper import AsyncMockDispatch
from ..asgi_helper import AsyncPathMapDispatch
from ..util import get_bearer_token


class AsyncDummyCache:
    """Simple async cache for testing."""

    def __init__(self):
        self._data = {}

    async def get(self, key):
        return self._data.get(key)

    async def set(self, key, value, expires_in=None):
        self._data[key] = value

    async def delete(self, key):
        self._data.pop(key, None)


def test_register_remote_app():
    oauth = OAuth()
    with pytest.raises(AttributeError):
        assert oauth.dev.name == "dev"

    oauth.register(
        "dev",
        client_id="dev",
        client_secret="dev",
    )
    assert oauth.dev.name == "dev"
    assert oauth.dev.client_id == "dev"


def test_register_with_config():
    config = Config(environ={"DEV_CLIENT_ID": "dev"})
    oauth = OAuth(config)
    oauth.register("dev")
    assert oauth.dev.name == "dev"
    assert oauth.dev.client_id == "dev"


class DictConfig:
    """A configuration object that is not a Starlette Config."""

    def __init__(self, values):
        self.values = values

    def get(self, key, default=None):
        return self.values.get(key, default)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "value,credentials",
    [
        ("true", b"dev:s%2B%2F%3D"),
        ("False", b"dev:s+/="),
        ("0", b"dev:s+/="),
        (False, b"dev:s+/="),
    ],
)
async def test_register_with_config_encode_client_credentials(value, credentials):
    """The encoding of the client credentials can be disabled in the
    configuration.
    """
    expected = "Basic " + base64.b64encode(credentials).decode()

    async def assert_func(request):
        assert request.headers["authorization"] == expected

    config = {
        "DEV_CLIENT_ID": "dev",
        "DEV_CLIENT_SECRET": "s+/=",
        "DEV_ENCODE_CLIENT_CREDENTIALS": value,
    }
    oauth = OAuth(DictConfig(config))
    transport = ASGITransport(
        AsyncMockDispatch(get_bearer_token(), assert_func=assert_func)
    )
    client = oauth.register(
        "dev",
        access_token_url="https://provider.test/token",
        client_kwargs={"transport": transport},
    )
    token = await client.fetch_access_token(code="a")
    assert token["access_token"] == "a"


def test_register_with_invalid_encode_client_credentials():
    """A configuration value that is not a boolean is rejected."""
    oauth = OAuth(DictConfig({"DEV_ENCODE_CLIENT_CREDENTIALS": "yes"}))
    with pytest.raises(ValueError, match="Not a valid bool"):
        oauth.register("dev", access_token_url="https://provider.test/token")


def test_register_with_overwrite():
    config = Config(environ={"DEV_CLIENT_ID": "dev"})
    oauth = OAuth(config)
    oauth.register("dev", client_id="not-dev", overwrite=True)
    assert oauth.dev.name == "dev"
    assert oauth.dev.client_id == "dev"


@pytest.mark.asyncio
async def test_oauth1_authorize():
    oauth = OAuth()
    transport = ASGITransport(
        AsyncPathMapDispatch(
            {
                "/request-token": {"body": "oauth_token=foo&oauth_verifier=baz"},
                "/token": {"body": "oauth_token=a&oauth_token_secret=b"},
            }
        )
    )
    client = oauth.register(
        "dev",
        client_id="dev",
        client_secret="dev",
        request_token_url="https://provider.test/request-token",
        api_base_url="https://resource.test/api",
        access_token_url="https://provider.test/token",
        authorize_url="https://provider.test/authorize",
        client_kwargs={
            "transport": transport,
        },
    )

    req_scope = {"type": "http", "session": {}}
    req = Request(req_scope)
    resp = await client.authorize_redirect(req, "https://client.test/callback")
    assert resp.status_code == 302
    url = resp.headers.get("Location")
    assert "oauth_token=foo" in url
    assert "_state_dev_foo" in req.session
    req.scope["query_string"] = "oauth_token=foo&oauth_verifier=baz"
    token = await client.authorize_access_token(req)
    assert token["oauth_token"] == "a"


@pytest.mark.asyncio
async def test_oauth2_authorize():
    oauth = OAuth()
    transport = ASGITransport(
        AsyncPathMapDispatch({"/token": {"body": get_bearer_token()}})
    )
    client = oauth.register(
        "dev",
        client_id="dev",
        client_secret="dev",
        api_base_url="https://resource.test/api",
        access_token_url="https://provider.test/token",
        authorize_url="https://provider.test/authorize",
        client_kwargs={
            "transport": transport,
        },
    )

    req_scope = {"type": "http", "session": {}}
    req = Request(req_scope)
    resp = await client.authorize_redirect(req, "https://client.test/callback")
    assert resp.status_code == 302
    url = resp.headers.get("Location")
    assert "state=" in url
    state = dict(url_decode(urlparse.urlparse(url).query))["state"]

    assert f"_state_dev_{state}" in req.session

    req_scope.update(
        {
            "path": "/",
            "query_string": f"code=a&state={state}",
            "session": req.session,
        }
    )
    req = Request(req_scope)
    token = await client.authorize_access_token(req)
    assert token["access_token"] == "a"


class _FakeAsyncCache:
    """Minimal async cache implementing the authlib framework cache protocol."""

    def __init__(self):
        self.store = {}

    async def get(self, key):
        return self.store.get(key)

    async def set(self, key, value, expires=None):
        self.store[key] = value

    async def delete(self, key):
        self.store.pop(key, None)


@pytest.mark.asyncio
async def test_oauth2_authorize_csrf_with_cache():
    """When a cache is configured, the state must still be bound to the
    session that initiated the flow. Otherwise an attacker can start an
    authorization request, stop before the callback, and trick a victim into
    completing the flow — logging the victim into the attacker's account
    (RFC 6749 §10.12)."""
    transport = ASGITransport(
        AsyncPathMapDispatch({"/token": {"body": get_bearer_token()}})
    )
    oauth = OAuth(cache=_FakeAsyncCache())
    client = oauth.register(
        "dev",
        client_id="dev",
        client_secret="dev",
        api_base_url="https://resource.test/api",
        access_token_url="https://provider.test/token",
        authorize_url="https://provider.test/authorize",
        client_kwargs={
            "transport": transport,
        },
    )

    # Attacker initiates an auth flow from their own session.
    attacker_req = Request({"type": "http", "session": {}})
    resp = await client.authorize_redirect(attacker_req, "https://client.test/callback")
    assert resp.status_code == 302
    url = resp.headers.get("Location")
    state = dict(url_decode(urlparse.urlparse(url).query))["state"]

    # Victim is tricked into hitting the callback URL. The victim's browser
    # carries a *different* session — they never initiated this flow.
    victim_req = Request(
        {
            "type": "http",
            "path": "/",
            "query_string": f"code=a&state={state}".encode(),
            "session": {},
        }
    )
    with pytest.raises(OAuthError):
        await client.authorize_access_token(victim_req)


class _StrictAsyncCache(_FakeAsyncCache):
    async def delete(self, key):
        raise ValueError(f"Invalid cache key: {key!r}")


@pytest.mark.asyncio
@pytest.mark.parametrize("with_cache", [False, True])
async def test_oauth2_authorize_expired_state(with_cache):
    """A callback is refused once the state saved in the session has expired."""
    oauth = OAuth(cache=AsyncDummyCache() if with_cache else None)
    client = oauth.register(
        "dev",
        client_id="dev",
        client_secret="dev",
        access_token_url="https://provider.test/token",
        authorize_url="https://provider.test/authorize",
    )
    request = Request({"type": "http", "session": {}})
    await client.authorize_redirect(
        request, "https://client.test/callback", state="foo"
    )
    request.session["_state_dev_foo"]["exp"] = time.time() - 1

    callback = Request(
        {
            "type": "http",
            "method": "GET",
            "query_string": b"code=a&state=foo",
            "session": request.session,
        }
    )
    with pytest.raises(OAuthError, match="mismatching_state"):
        await client.authorize_access_token(callback)


@pytest.mark.asyncio
@pytest.mark.parametrize(("with_cache", "limit"), [(False, 5), (True, 10)])
async def test_oauth2_authorize_limits_pending_states(with_cache, limit):
    """The session keeps the most recent logins of all the clients, and the data
    of the application.
    """
    oauth = OAuth(cache=AsyncDummyCache() if with_cache else None)
    clients = [
        oauth.register(
            name,
            client_id="dev",
            client_secret="dev",
            access_token_url="https://provider.test/token",
            authorize_url="https://provider.test/authorize",
        )
        for name in ("dev", "dev_work")
    ]
    app_data = {"_state_app": "data", "_state_user": {"client": "acme", "exp": 0}}
    logins = [("dev", "dev_work")[i % 2] + f"_s{i}" for i in range(14)]
    expected = {f"_state_{login}" for login in logins[-limit:]} | set(app_data)

    request = Request({"type": "http", "session": dict(app_data)})
    for i in range(14):
        await clients[i % 2].authorize_redirect(
            request, "https://client.test/callback", state=f"s{i}"
        )

    assert set(request.session) == expected


@pytest.mark.asyncio
@pytest.mark.parametrize("with_cache", [False, True])
async def test_oauth2_authorize_simultaneous_logins(with_cache):
    """Logins started in several tabs can all finish, in any order."""
    oauth = OAuth(cache=AsyncDummyCache() if with_cache else None)
    transport = ASGITransport(
        AsyncPathMapDispatch({"/token": {"body": get_bearer_token()}})
    )
    client = oauth.register(
        "dev",
        client_id="dev",
        client_secret="dev",
        access_token_url="https://provider.test/token",
        authorize_url="https://provider.test/authorize",
        client_kwargs={"transport": transport},
    )
    session = {}
    for state in ("first", "second"):
        await client.authorize_redirect(
            Request({"type": "http", "session": session}),
            "https://client.test/callback",
            state=state,
        )

    for state in ("first", "second"):
        callback = Request(
            {
                "type": "http",
                "method": "GET",
                "query_string": f"code=a&state={state}".encode(),
                "session": session,
            }
        )
        token = await client.authorize_access_token(callback)
        assert token["access_token"] == "a"

    assert session == {}


@pytest.mark.asyncio
async def test_oauth2_authorize_removes_expired_states():
    """A new login removes the expired states of the same client."""
    oauth = OAuth()
    client = oauth.register(
        "dev",
        client_id="dev",
        client_secret="dev",
        access_token_url="https://provider.test/token",
        authorize_url="https://provider.test/authorize",
    )
    request = Request({"type": "http", "session": {}})
    await client.authorize_redirect(
        request, "https://client.test/callback", state="old"
    )
    request.session["_state_dev_old"]["exp"] = time.time() - 1
    await client.authorize_redirect(
        request, "https://client.test/callback", state="new"
    )
    assert set(request.session) == {"_state_dev_new"}


@pytest.mark.asyncio
async def test_oauth2_authorize_session_cookie_size():
    """Abandoned logins fit in a session cookie, which browsers limit to 4096
    bytes.
    """
    sent = []

    async def login(scope, receive, send):
        request = Request(scope, receive)
        client = next(clients)
        response = await client.authorize_redirect(
            request, "https://www.client.test/auth/provider/callback"
        )
        await response(scope, receive, send)

    async def send(message):
        sent.append(message)

    oauth = OAuth()
    clients = cycle(
        [
            oauth.register(
                name,
                client_id="a" * 72,
                client_secret="dev",
                access_token_url="https://provider.test/token",
                authorize_url="https://provider.test/authorize",
                client_kwargs={
                    "scope": "openid email profile",
                    "code_challenge_method": "S256",
                },
            )
            for name in ("provider1", "provider2", "provider3")
        ]
    )
    app = SessionMiddleware(login, secret_key="secret")
    cookie = b""
    for _ in range(15):
        headers = [(b"cookie", cookie)]
        await app({"type": "http", "headers": headers}, None, send)
        start = [m for m in sent if m["type"] == "http.response.start"][-1]
        cookie = dict(start["headers"])[b"set-cookie"].split(b";")[0]

    assert len(cookie) < 2500


@pytest.mark.asyncio
async def test_oauth2_authorize_unknown_state_with_cache():
    """An unknown state is refused, and never reaches the cache."""
    oauth = OAuth(cache=_StrictAsyncCache())
    client = oauth.register(
        "dev",
        client_id="dev",
        client_secret="dev",
        access_token_url="https://provider.test/token",
        authorize_url="https://provider.test/authorize",
    )
    req = Request(
        {
            "type": "http",
            "path": "/",
            "query_string": b"code=a&state=a%20b",
            "session": {},
        }
    )

    with pytest.raises(OAuthError, match="mismatching_state"):
        await client.authorize_access_token(req)


@pytest.mark.asyncio
async def test_oauth2_authorize_access_denied():
    oauth = OAuth()
    transport = ASGITransport(
        AsyncPathMapDispatch({"/token": {"body": get_bearer_token()}})
    )
    client = oauth.register(
        "dev",
        client_id="dev",
        client_secret="dev",
        api_base_url="https://resource.test/api",
        access_token_url="https://provider.test/token",
        authorize_url="https://provider.test/authorize",
        client_kwargs={
            "transport": transport,
        },
    )

    req = Request(
        {
            "type": "http",
            "session": {},
            "path": "/",
            "query_string": "error=access_denied&error_description=Not+Allowed",
        }
    )
    with pytest.raises(OAuthError):
        await client.authorize_access_token(req)


@pytest.mark.asyncio
async def test_oauth2_authorize_code_challenge():
    transport = ASGITransport(
        AsyncPathMapDispatch({"/token": {"body": get_bearer_token()}})
    )
    oauth = OAuth()
    client = oauth.register(
        "dev",
        client_id="dev",
        api_base_url="https://resource.test/api",
        access_token_url="https://provider.test/token",
        authorize_url="https://provider.test/authorize",
        client_kwargs={
            "code_challenge_method": "S256",
            "transport": transport,
        },
    )

    req_scope = {"type": "http", "session": {}}
    req = Request(req_scope)

    resp = await client.authorize_redirect(
        req, redirect_uri="https://client.test/callback"
    )
    assert resp.status_code == 302

    url = resp.headers.get("Location")
    assert "code_challenge=" in url
    assert "code_challenge_method=S256" in url

    state = dict(url_decode(urlparse.urlparse(url).query))["state"]
    state_data = req.session[f"_state_dev_{state}"]["data"]

    verifier = state_data["code_verifier"]
    assert verifier is not None

    req_scope.update(
        {
            "path": "/",
            "query_string": f"code=a&state={state}".encode(),
            "session": req.session,
        }
    )
    req = Request(req_scope)

    token = await client.authorize_access_token(req)
    assert token["access_token"] == "a"


@pytest.mark.asyncio
async def test_with_fetch_token_in_register():
    async def fetch_token(request):
        return {"access_token": "dev", "token_type": "bearer"}

    transport = ASGITransport(AsyncPathMapDispatch({"/user": {"body": {"sub": "123"}}}))
    oauth = OAuth()
    client = oauth.register(
        "dev",
        client_id="dev",
        client_secret="dev",
        api_base_url="https://resource.test/api",
        access_token_url="https://provider.test/token",
        authorize_url="https://provider.test/authorize",
        fetch_token=fetch_token,
        client_kwargs={
            "transport": transport,
        },
    )

    req_scope = {"type": "http", "session": {}}
    req = Request(req_scope)
    resp = await client.get("/user", request=req)
    assert resp.json()["sub"] == "123"


@pytest.mark.asyncio
async def test_with_fetch_token_in_oauth():
    async def fetch_token(name, request):
        return {"access_token": "dev", "token_type": "bearer"}

    transport = ASGITransport(AsyncPathMapDispatch({"/user": {"body": {"sub": "123"}}}))
    oauth = OAuth(fetch_token=fetch_token)
    client = oauth.register(
        "dev",
        client_id="dev",
        client_secret="dev",
        api_base_url="https://resource.test/api",
        access_token_url="https://provider.test/token",
        authorize_url="https://provider.test/authorize",
        client_kwargs={
            "transport": transport,
        },
    )

    req_scope = {"type": "http", "session": {}}
    req = Request(req_scope)
    resp = await client.get("/user", request=req)
    assert resp.json()["sub"] == "123"


@pytest.mark.asyncio
async def test_request_withhold_token():
    oauth = OAuth()
    transport = ASGITransport(AsyncPathMapDispatch({"/user": {"body": {"sub": "123"}}}))
    client = oauth.register(
        "dev",
        client_id="dev",
        client_secret="dev",
        api_base_url="https://resource.test/api",
        access_token_url="https://provider.test/token",
        authorize_url="https://provider.test/authorize",
        client_kwargs={
            "transport": transport,
        },
    )
    req_scope = {"type": "http", "session": {}}
    req = Request(req_scope)
    resp = await client.get("/user", request=req, withhold_token=True)
    assert resp.json()["sub"] == "123"


@pytest.mark.asyncio
async def test_request_with_expired_token_sends_access_token_params():
    """A new token fetched on expiry is requested with access_token_params."""
    bodies = []

    async def assert_func(request):
        bodies.append((await request.body()).decode())

    transport = ASGITransport(
        AsyncMockDispatch(get_bearer_token(), assert_func=assert_func)
    )
    oauth = OAuth()
    client = oauth.register(
        "dev",
        client_id="dev",
        client_secret="dev",
        api_base_url="https://resource.test/api",
        access_token_url="https://provider.test/token",
        access_token_params={"audience": "api"},
        client_kwargs={"transport": transport, "grant_type": "client_credentials"},
    )
    expired_token = {
        "token_type": "Bearer",
        "access_token": "expired",
        "expires_at": 1566465749,
    }

    await client.get("/user", token=expired_token)

    assert "audience=api" in bodies[0]


@pytest.mark.asyncio
async def test_oauth2_authorize_no_url():
    oauth = OAuth()
    client = oauth.register(
        "dev",
        client_id="dev",
        client_secret="dev",
        api_base_url="https://resource.test/api",
        access_token_url="https://provider.test/token",
    )
    req_scope = {"type": "http", "session": {}}
    req = Request(req_scope)
    with pytest.raises(RuntimeError):
        await client.create_authorization_url(req)


@pytest.mark.asyncio
async def test_oauth2_fetch_metadata():
    def assert_headers(req):
        assert "Authlib/" in req.headers.get("user-agent", "")

    oauth = OAuth()
    transport = ASGITransport(
        AsyncPathMapDispatch(
            path_maps={
                "/.well-known/openid-configuration": {
                    "body": {
                        "issuer": "https://provider.test",
                        "authorization_endpoint": "https://provider.test/authorize",
                        "jwks_uri": "https://provider.test/.well-known/keys",
                    }
                },
                "/.well-known/keys": {"body": {"keys": []}},
            },
            side_effects={
                "/.well-known/openid-configuration": assert_headers,
                "/.well-known/keys": assert_headers,
            },
        )
    )
    client = oauth.register(
        "dev",
        client_id="dev",
        client_secret="dev",
        api_base_url="https://resource.test/api",
        access_token_url="https://provider.test/token",
        server_metadata_url="https://provider.test/.well-known/openid-configuration",
        client_kwargs={
            "transport": transport,
        },
    )
    await client.fetch_jwk_set()


@pytest.mark.asyncio
async def test_oauth2_metadata_issuer_mismatch():
    """The server metadata is refused when its issuer does not match the
    metadata URL."""
    oauth = OAuth()
    transport = ASGITransport(
        AsyncPathMapDispatch(
            {
                "/.well-known/openid-configuration": {
                    "body": {"issuer": "https://attacker.test"}
                }
            }
        )
    )
    client = oauth.register(
        "dev",
        client_id="dev",
        server_metadata_url="https://provider.test/.well-known/openid-configuration",
        client_kwargs={"transport": transport},
    )
    with pytest.raises(MismatchingIssuerError):
        await client.load_server_metadata()

    assert "_loaded_at" not in client.server_metadata


@pytest.mark.asyncio
async def test_oauth2_authorize_with_metadata():
    oauth = OAuth()
    transport = ASGITransport(
        AsyncPathMapDispatch(
            {
                "/.well-known/openid-configuration": {
                    "body": {
                        "issuer": "https://provider.test",
                        "authorization_endpoint": "https://provider.test/authorize",
                    }
                }
            }
        )
    )
    client = oauth.register(
        "dev",
        client_id="dev",
        client_secret="dev",
        api_base_url="https://resource.test/api",
        access_token_url="https://provider.test/token",
        server_metadata_url="https://provider.test/.well-known/openid-configuration",
        client_kwargs={
            "transport": transport,
        },
    )
    req_scope = {"type": "http", "session": {}}
    req = Request(req_scope)
    resp = await client.authorize_redirect(req, "https://client.test/callback")
    assert resp.status_code == 302


@pytest.mark.asyncio
async def test_oauth2_metadata_does_not_configure_client():
    """The fetched server metadata does not change the client settings."""
    oauth = OAuth()
    transport = ASGITransport(
        AsyncPathMapDispatch(
            {
                "/.well-known/openid-configuration": {
                    "body": {
                        "issuer": "https://provider.test",
                        "authorization_endpoint": "https://provider.test/authorize",
                        "client_id": "other",
                        "scope": "admin",
                        "base_url": "https://other.test/",
                        "event_hooks": {"request": [None]},
                    }
                },
                "/api/user": {"body": {"sub": "123"}},
            }
        )
    )
    client = oauth.register(
        "dev",
        client_id="dev",
        client_secret="dev",
        api_base_url="https://resource.test/api/",
        server_metadata_url="https://provider.test/.well-known/openid-configuration",
        client_kwargs={"scope": "openid", "transport": transport},
    )
    rv = await client.create_authorization_url("https://client.test/callback")
    resp = await client.get("user", token=get_bearer_token())

    params = dict(url_decode(urlparse.urlparse(rv["url"]).query))
    assert params["client_id"] == "dev"
    assert params["scope"] == "openid"
    assert resp.json() == {"sub": "123"}


@pytest.mark.asyncio
async def test_oauth2_refresh_token_with_metadata_token_endpoint():
    """An expired token is refreshed at the token endpoint of the metadata."""
    paths = []

    def record_path(req):
        paths.append(req.url.path)

    oauth = OAuth()
    transport = ASGITransport(
        AsyncPathMapDispatch(
            path_maps={
                "/.well-known/openid-configuration": {
                    "body": {
                        "issuer": "https://provider.test",
                        "token_endpoint": "https://provider.test/token",
                    }
                },
                "/token": {"body": get_bearer_token()},
                "/api/user": {"body": {"sub": "123"}},
            },
            side_effects={"/token": record_path},
        )
    )
    client = oauth.register(
        "dev",
        client_id="dev",
        client_secret="dev",
        api_base_url="https://resource.test/api/",
        server_metadata_url="https://provider.test/.well-known/openid-configuration",
        client_kwargs={"transport": transport},
    )
    expired_token = {
        "token_type": "Bearer",
        "access_token": "expired-a",
        "refresh_token": "expired-b",
        "expires_at": 1566465749,
    }
    resp = await client.get("user", token=expired_token)

    assert resp.json() == {"sub": "123"}
    assert paths == ["/token"]


@pytest.mark.asyncio
async def test_oauth2_authorize_with_client_kwargs_redirect_uri():
    """The redirect_uri of client_kwargs is used when none is given."""
    oauth = OAuth()
    client = oauth.register(
        "dev",
        client_id="dev",
        client_secret="dev",
        authorize_url="https://provider.test/authorize",
        client_kwargs={"redirect_uri": "https://client.test/callback"},
    )
    rv = await client.create_authorization_url()

    params = dict(url_decode(urlparse.urlparse(rv["url"]).query))
    assert params["redirect_uri"] == "https://client.test/callback"


@pytest.mark.asyncio
async def test_oauth2_authorize_form_post_callback():
    """Test that POST callbacks (form_post response mode) work properly."""
    oauth = OAuth()
    transport = ASGITransport(
        AsyncPathMapDispatch({"/token": {"body": get_bearer_token()}})
    )
    client = oauth.register(
        "dev",
        client_id="dev",
        client_secret="dev",
        api_base_url="https://resource.test/api",
        access_token_url="https://provider.test/token",
        authorize_url="https://provider.test/authorize",
        client_kwargs={
            "transport": transport,
        },
    )

    req = Request({"type": "http", "session": {}})
    resp = await client.authorize_redirect(req, "https://client.test/callback")
    url = resp.headers.get("Location")
    state = dict(url_decode(urlparse.urlparse(url).query))["state"]

    req_scope_post = {
        "type": "http",
        "method": "POST",
        "path": "/callback",
        "query_string": b"",
        "headers": [(b"content-type", b"application/x-www-form-urlencoded")],
        "session": req.session,
    }

    async def receive():
        return {
            "type": "http.request",
            "body": f"code=test_code&state={state}".encode(),
        }

    req_post = Request(req_scope_post, receive=receive)

    token = await client.authorize_access_token(req_post)
    assert token["access_token"] == "a"


@pytest.mark.asyncio
async def test_oauth2_access_denied_with_post():
    """An error response sent with form_post raises an OAuthError."""
    requests = []

    def handler(request):
        requests.append(request)
        return httpx2.Response(200, json=get_bearer_token())

    oauth = OAuth()
    client = oauth.register(
        "dev",
        client_id="dev",
        client_secret="dev",
        access_token_url="https://provider.test/token",
        authorize_url="https://provider.test/authorize",
        client_kwargs={"transport": httpx2.MockTransport(handler)},
    )
    scope = {
        "type": "http",
        "method": "POST",
        "path": "/callback",
        "query_string": b"",
        "headers": [(b"content-type", b"application/x-www-form-urlencoded")],
        "session": {},
    }

    async def receive():
        return {
            "type": "http.request",
            "body": b"error=access_denied&error_description=Not+Allowed",
        }

    with pytest.raises(OAuthError) as exc_info:
        await client.authorize_access_token(Request(scope, receive=receive))

    assert exc_info.value.error == "access_denied"
    assert exc_info.value.description == "Not Allowed"
    assert requests == []


@pytest.mark.asyncio
async def test_logout_redirect():
    """Test logout_redirect generates correct URL with state stored in session."""
    oauth = OAuth()
    transport = ASGITransport(
        AsyncPathMapDispatch(
            {
                "/.well-known/openid-configuration": {
                    "body": {
                        "issuer": "https://provider.test",
                        "end_session_endpoint": "https://provider.test/logout",
                    }
                }
            }
        )
    )
    client = oauth.register(
        "dev",
        client_id="dev",
        client_secret="dev",
        server_metadata_url="https://provider.test/.well-known/openid-configuration",
        client_kwargs={
            "transport": transport,
        },
    )

    req_scope = {"type": "http", "session": {}}
    req = Request(req_scope)
    resp = await client.logout_redirect(
        req,
        post_logout_redirect_uri="https://client.test/logged-out",
        id_token_hint="fake.id.token",
    )
    assert resp.status_code == 302
    url = resp.headers.get("Location")
    assert "https://provider.test/logout" in url
    assert "id_token_hint=fake.id.token" in url
    assert "post_logout_redirect_uri" in url
    assert "state=" in url

    # Verify state is stored in session
    params = dict(url_decode(urlparse.urlparse(url).query))
    state = params["state"]
    assert f"_state_dev_{state}" in req.session


@pytest.mark.asyncio
async def test_logout_redirect_without_redirect_uri():
    """Test logout_redirect omits state when no post_logout_redirect_uri is provided."""
    oauth = OAuth()
    transport = ASGITransport(
        AsyncPathMapDispatch(
            {
                "/.well-known/openid-configuration": {
                    "body": {
                        "issuer": "https://provider.test",
                        "end_session_endpoint": "https://provider.test/logout",
                    }
                }
            }
        )
    )
    client = oauth.register(
        "dev",
        client_id="dev",
        client_secret="dev",
        server_metadata_url="https://provider.test/.well-known/openid-configuration",
        client_kwargs={
            "transport": transport,
        },
    )

    req_scope = {"type": "http", "session": {}}
    req = Request(req_scope)
    resp = await client.logout_redirect(req, id_token_hint="fake.id.token")
    assert resp.status_code == 302
    url = resp.headers.get("Location")
    assert "id_token_hint=fake.id.token" in url
    assert "state" not in url


@pytest.mark.asyncio
async def test_logout_redirect_missing_endpoint():
    """Test logout_redirect raises RuntimeError when end_session_endpoint is missing."""
    oauth = OAuth()
    transport = ASGITransport(
        AsyncPathMapDispatch(
            {
                "/.well-known/openid-configuration": {
                    "body": {
                        "issuer": "https://provider.test",
                        "authorization_endpoint": "https://provider.test/authorize",
                    }
                }
            }
        )
    )
    client = oauth.register(
        "dev",
        client_id="dev",
        client_secret="dev",
        server_metadata_url="https://provider.test/.well-known/openid-configuration",
        client_kwargs={
            "transport": transport,
        },
    )

    req_scope = {"type": "http", "session": {}}
    req = Request(req_scope)
    with pytest.raises(RuntimeError, match='Missing "end_session_endpoint"'):
        await client.logout_redirect(req)


@pytest.mark.asyncio
async def test_validate_logout_response():
    """Test validate_logout_response verifies state and returns stored data."""
    oauth = OAuth()
    transport = ASGITransport(
        AsyncPathMapDispatch(
            {
                "/.well-known/openid-configuration": {
                    "body": {
                        "issuer": "https://provider.test",
                        "end_session_endpoint": "https://provider.test/logout",
                    }
                }
            }
        )
    )
    client = oauth.register(
        "dev",
        client_id="dev",
        client_secret="dev",
        server_metadata_url="https://provider.test/.well-known/openid-configuration",
        client_kwargs={
            "transport": transport,
        },
    )

    req_scope = {"type": "http", "session": {}}
    req = Request(req_scope)
    resp = await client.logout_redirect(
        req,
        post_logout_redirect_uri="https://client.test/logged-out",
    )
    url = resp.headers.get("Location")
    params = dict(url_decode(urlparse.urlparse(url).query))
    state = params["state"]

    req_scope2 = {
        "type": "http",
        "session": req.session,
        "query_string": f"state={state}",
    }
    req2 = Request(req_scope2)
    state_data = await client.validate_logout_response(req2)
    assert state_data["post_logout_redirect_uri"] == "https://client.test/logged-out"
    # State should be cleared from session
    assert f"_state_dev_{state}" not in req2.session


@pytest.mark.asyncio
async def test_validate_logout_response_missing_state():
    """Test validate_logout_response raises OAuthError when state is missing."""
    oauth = OAuth()
    client = oauth.register(
        "dev",
        client_id="dev",
        client_secret="dev",
        server_metadata_url="https://provider.test/.well-known/openid-configuration",
    )

    req = Request({"type": "http", "session": {}, "query_string": ""})
    with pytest.raises(OAuthError, match='Missing "state" parameter'):
        await client.validate_logout_response(req)


@pytest.mark.asyncio
async def test_validate_logout_response_invalid_state():
    """Test validate_logout_response raises OAuthError when state is invalid."""
    oauth = OAuth()
    client = oauth.register(
        "dev",
        client_id="dev",
        client_secret="dev",
        server_metadata_url="https://provider.test/.well-known/openid-configuration",
    )

    req = Request(
        {"type": "http", "session": {}, "query_string": "state=invalid-state"}
    )
    with pytest.raises(OAuthError, match='Invalid "state" parameter'):
        await client.validate_logout_response(req)


@pytest.mark.asyncio
async def test_authorize_access_token_rejects_logout_state():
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

    req = Request({"type": "http", "session": {}})
    resp = await client.logout_redirect(
        req, post_logout_redirect_uri="https://client.test/logged-out"
    )
    url = resp.headers.get("Location")
    state = dict(url_decode(urlparse.urlparse(url).query))["state"]

    req2 = Request(
        {
            "type": "http",
            "session": req.session,
            "query_string": f"code=a&state={state}",
        }
    )
    with pytest.raises(OAuthError, match="mismatching_state"):
        await client.authorize_access_token(req2)
    assert f"_state_dev_{state}" in req2.session


@pytest.mark.asyncio
async def test_validate_logout_response_rejects_authorization_state():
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

    req = Request({"type": "http", "session": {}})
    resp = await client.authorize_redirect(req, "https://client.test/callback")
    url = resp.headers.get("Location")
    state = dict(url_decode(urlparse.urlparse(url).query))["state"]

    req2 = Request(
        {"type": "http", "session": req.session, "query_string": f"state={state}"}
    )
    with pytest.raises(OAuthError, match='Invalid "state" parameter'):
        await client.validate_logout_response(req2)
    assert f"_state_dev_{state}" in req2.session


@pytest.mark.asyncio
async def test_logout_redirect_with_cache():
    """Test logout_redirect stores state in cache instead of session."""
    cache = AsyncDummyCache()
    oauth = OAuth(cache=cache)
    transport = ASGITransport(
        AsyncPathMapDispatch(
            {
                "/.well-known/openid-configuration": {
                    "body": {
                        "issuer": "https://provider.test",
                        "end_session_endpoint": "https://provider.test/logout",
                    }
                }
            }
        )
    )
    client = oauth.register(
        "dev",
        client_id="dev",
        client_secret="dev",
        server_metadata_url="https://provider.test/.well-known/openid-configuration",
        client_kwargs={
            "transport": transport,
        },
    )

    req_scope = {"type": "http", "session": {}}
    req = Request(req_scope)
    resp = await client.logout_redirect(
        req,
        post_logout_redirect_uri="https://client.test/logged-out",
    )
    assert resp.status_code == 302
    url = resp.headers.get("Location")
    params = dict(url_decode(urlparse.urlparse(url).query))
    state = params["state"]

    # With cache, data is in cache, not in session
    cache_key = f"_state_dev_{state}"
    cached_data = await cache.get(cache_key)
    assert cached_data is not None
    assert (
        json.loads(cached_data)["data"]["post_logout_redirect_uri"]
        == "https://client.test/logged-out"
    )


@pytest.mark.asyncio
async def test_logout_redirect_with_url_object():
    """Test logout_redirect handles URL objects for post_logout_redirect_uri."""
    oauth = OAuth()
    transport = ASGITransport(
        AsyncPathMapDispatch(
            {
                "/.well-known/openid-configuration": {
                    "body": {
                        "issuer": "https://provider.test",
                        "end_session_endpoint": "https://provider.test/logout",
                    }
                }
            }
        )
    )
    client = oauth.register(
        "dev",
        client_id="dev",
        client_secret="dev",
        server_metadata_url="https://provider.test/.well-known/openid-configuration",
        client_kwargs={
            "transport": transport,
        },
    )

    req_scope = {"type": "http", "session": {}}
    req = Request(req_scope)
    # Pass URL object instead of string
    redirect_uri = URL("https://client.test/logged-out")
    resp = await client.logout_redirect(
        req,
        post_logout_redirect_uri=redirect_uri,
    )
    assert resp.status_code == 302
    url = resp.headers.get("Location")
    assert "post_logout_redirect_uri=https%3A%2F%2Fclient.test%2Flogged-out" in url


@pytest.mark.asyncio
async def test_validate_logout_response_with_cache():
    """Test validate_logout_response retrieves state from cache."""
    cache = AsyncDummyCache()
    oauth = OAuth(cache=cache)
    transport = ASGITransport(
        AsyncPathMapDispatch(
            {
                "/.well-known/openid-configuration": {
                    "body": {
                        "issuer": "https://provider.test",
                        "end_session_endpoint": "https://provider.test/logout",
                    }
                }
            }
        )
    )
    client = oauth.register(
        "dev",
        client_id="dev",
        client_secret="dev",
        server_metadata_url="https://provider.test/.well-known/openid-configuration",
        client_kwargs={
            "transport": transport,
        },
    )

    req_scope = {"type": "http", "session": {}}
    req = Request(req_scope)
    resp = await client.logout_redirect(
        req,
        post_logout_redirect_uri="https://client.test/logged-out",
    )
    url = resp.headers.get("Location")
    params = dict(url_decode(urlparse.urlparse(url).query))
    state = params["state"]

    # Validate the response — use the same session to prove continuity
    req2 = Request(
        {"type": "http", "session": req.session, "query_string": f"state={state}"}
    )
    state_data = await client.validate_logout_response(req2)
    assert state_data["post_logout_redirect_uri"] == "https://client.test/logged-out"

    # Cache should be cleared
    cache_key = f"_state_dev_{state}"
    assert await cache.get(cache_key) is None


@pytest.mark.asyncio
async def test_logout_redirect_with_extra_params():
    """Test logout_redirect includes optional params: client_id, logout_hint, ui_locales."""
    oauth = OAuth()
    transport = ASGITransport(
        AsyncPathMapDispatch(
            {
                "/.well-known/openid-configuration": {
                    "body": {
                        "issuer": "https://provider.test",
                        "end_session_endpoint": "https://provider.test/logout",
                    }
                }
            }
        )
    )
    client = oauth.register(
        "dev",
        client_id="dev",
        client_secret="dev",
        server_metadata_url="https://provider.test/.well-known/openid-configuration",
        client_kwargs={
            "transport": transport,
        },
    )

    req_scope = {"type": "http", "session": {}}
    req = Request(req_scope)
    resp = await client.logout_redirect(
        req,
        post_logout_redirect_uri="https://client.test/logged-out",
        client_id="dev",
        logout_hint="user@example.com",
        ui_locales="fr",
    )
    assert resp.status_code == 302
    url = resp.headers.get("Location")
    assert "client_id=dev" in url
    assert "logout_hint=user%40example.com" in url
    assert "ui_locales=fr" in url


@pytest.mark.parametrize(
    "environ,kwargs,should_succeed",
    [
        ({}, {}, False),
        ({}, {"verify_nonce": False}, True),
        ({"DEV_VERIFY_NONCE": "false"}, {}, True),
        ({"DEV_VERIFY_NONCE": "0"}, {}, True),
    ],
    ids=["default", "register", "config-false", "config-zero"],
)
@pytest.mark.asyncio
async def test_openid_authorize_verify_nonce(environ, kwargs, should_succeed):
    """Nonce verification can be skipped via register or Starlette config."""
    config = Config(environ={"DEV_CLIENT_ID": "dev", **environ})
    oauth = OAuth(config)
    key = jwk.import_key(HMAC_SECRET, "oct")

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
    token["id_token"] = jwt.encode({"alg": "HS256"}, claims, key)

    transport = ASGITransport(AsyncPathMapDispatch({"/token": {"body": token}}))
    client = oauth.register(
        "dev",
        access_token_url="https://provider.test/token",
        authorize_url="https://provider.test/authorize",
        jwks={"keys": [key.as_dict()]},
        id_token_signing_alg_values_supported=["HS256"],
        client_kwargs={"scope": "openid profile", "transport": transport},
        **kwargs,
    )

    req = Request({"type": "http", "session": {}})
    resp = await client.authorize_redirect(req, "https://client.test/callback")
    state = dict(url_decode(urlparse.urlparse(resp.headers["Location"]).query))["state"]

    req2 = Request(
        {
            "type": "http",
            "session": req.session,
            "query_string": f"code=a&state={state}",
        }
    )
    if should_succeed:
        auth_token = await client.authorize_access_token(req2)
        assert auth_token["userinfo"]["sub"] == "123"
    else:
        with pytest.raises(InvalidIDTokenError, match="nonce"):
            await client.authorize_access_token(req2)


def test_register_with_invalid_verify_nonce():
    config = Config(environ={"DEV_VERIFY_NONCE": "invalid"})
    oauth = OAuth(config)
    with pytest.raises(ValueError, match="Not a valid bool"):
        oauth.register("dev", client_id="dev")
