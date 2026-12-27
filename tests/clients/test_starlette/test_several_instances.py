"""Several instances of an application, behind a load balancer, share the
logins with their session cookie and their cache."""

import base64
import json

import httpx2
import pytest
from httpx2 import ASGITransport
from starlette.applications import Starlette
from starlette.middleware import Middleware
from starlette.middleware.sessions import SessionMiddleware
from starlette.responses import JSONResponse

from authlib.common.urls import url_decode
from authlib.common.urls import urlparse
from authlib.integrations.starlette_client import OAuth
from authlib.integrations.starlette_client import OAuthError

from ..asgi_helper import AsyncPathMapDispatch
from ..util import get_bearer_token


class SharedCache:
    def __init__(self):
        self.values = {}

    async def get(self, key):
        return self.values.get(key)

    async def set(self, key, value, expires_in):
        self.values[key] = value

    async def delete(self, key):
        self.values.pop(key, None)


def create_instance(cache, secret_key="secret-key"):
    """Create an instance of the application, with its own registry."""
    oauth = OAuth(cache=cache)
    transport = ASGITransport(
        AsyncPathMapDispatch({"/token": {"body": get_bearer_token()}})
    )
    oauth.register(
        "dev",
        client_id="dev",
        client_secret="dev",
        access_token_url="https://provider.test/token",
        authorize_url="https://provider.test/authorize",
        client_kwargs={"transport": transport, "code_challenge_method": "S256"},
    )

    async def login(request):
        return await oauth.dev.authorize_redirect(
            request, "https://client.test/callback", **request.query_params
        )

    async def callback(request):
        token = await oauth.dev.authorize_access_token(request)
        if request.method == "POST":
            state = (await request.form())["state"]
        else:
            state = request.query_params["state"]
        return JSONResponse({"token": token["access_token"], "state": state})

    app = Starlette(middleware=[Middleware(SessionMiddleware, secret_key=secret_key)])
    app.add_route("/login", login)
    app.add_route("/callback", callback, methods=["GET", "POST"])
    return app


def open_browser(app, cookies=None):
    # The TestClient of the oldest supported Starlette does not work with the
    # current versions of httpx.
    return httpx2.AsyncClient(
        transport=ASGITransport(app), base_url="https://client.test", cookies=cookies
    )


async def start_login(app, **params):
    """Start a login, and return its state and the cookies of the browser."""
    async with open_browser(app) as browser:
        response = await browser.get("/login", params=params)

    location = urlparse.urlparse(response.headers["location"])
    return dict(url_decode(location.query))["state"], response.cookies


def read_session(cookies):
    return json.loads(base64.b64decode(cookies["session"].split(".")[0]))


@pytest.mark.asyncio
@pytest.mark.parametrize("method", ["GET", "POST"])
@pytest.mark.parametrize("with_cache", [True, False])
async def test_login_finished_by_another_instance(with_cache, method):
    """The client of the tests ignores SameSite. A browser sends the cookie with
    a cross-site POST only if the session uses ``same_site="none"``."""
    cache = SharedCache() if with_cache else None
    state, cookies = await start_login(create_instance(cache))

    params = {"code": "a", "state": state}
    async with open_browser(create_instance(cache), cookies) as browser:
        if method == "GET":
            response = await browser.get("/callback", params=params)
        else:
            response = await browser.post("/callback", data=params)

    assert response.json() == {"token": "a", "state": state}
    if with_cache:
        assert cache.values == {}


@pytest.mark.asyncio
async def test_cancelled_login_stays_in_cache():
    """The data of a cancelled login is not deleted, so the cache must expire it."""
    cache = SharedCache()
    state, cookies = await start_login(create_instance(cache))

    params = {"error": "access_denied", "state": state}
    async with open_browser(create_instance(cache), cookies) as browser:
        with pytest.raises(OAuthError, match="access_denied"):
            await browser.get("/callback", params=params)

    assert list(cache.values) == [f"_state_dev_{state}"]


@pytest.mark.asyncio
async def test_session_cookie_has_no_secret_with_cache():
    """With a cache, the cookie only has a marker. The user can read it."""
    state, cookies = await start_login(create_instance(SharedCache()))
    assert set(read_session(cookies)[f"_state_dev_{state}"]) == {"exp", "client"}

    state, cookies = await start_login(create_instance(None))
    data = read_session(cookies)[f"_state_dev_{state}"]["data"]
    assert "code_verifier" in data


@pytest.mark.asyncio
@pytest.mark.parametrize("difference", ["cache", "secret_key", "browser"])
async def test_login_refused_by_another_instance(difference):
    """The instances must share the cache and the secret key, and the same
    browser must finish the login."""
    cache = SharedCache()
    state, cookies = await start_login(create_instance(cache))

    app = create_instance(
        SharedCache() if difference == "cache" else cache,
        "other-key" if difference == "secret_key" else "secret-key",
    )
    cookies = None if difference == "browser" else cookies
    async with open_browser(app, cookies) as browser:
        with pytest.raises(OAuthError, match="mismatching_state"):
            await browser.get("/callback", params={"code": "a", "state": state})


@pytest.mark.asyncio
async def test_extra_arguments_not_saved():
    """The extra arguments of authorize_redirect go to the provider only."""
    cache = SharedCache()
    await start_login(create_instance(cache), plan="gold")
    [value] = cache.values.values()
    assert "gold" not in value
