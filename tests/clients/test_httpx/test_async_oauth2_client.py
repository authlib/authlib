import asyncio
import base64
import time
from copy import deepcopy
from unittest import mock

import httpx2
import pytest
from httpx2 import ASGITransport
from httpx2 import AsyncClient

from authlib.common.security import generate_token
from authlib.common.urls import url_decode
from authlib.common.urls import url_encode
from authlib.integrations.httpx_client import AsyncOAuth2Client
from authlib.integrations.httpx_client import OAuthError
from authlib.oauth2.rfc6749 import MissingCodeException

from ..asgi_helper import AsyncMockDispatch

default_token = {
    "token_type": "Bearer",
    "access_token": "a",
    "refresh_token": "b",
    "expires_in": "3600",
    "expires_at": int(time.time()) + 3600,
}


@pytest.mark.asyncio
async def assert_token_in_header(request):
    token = "Bearer " + default_token["access_token"]
    auth_header = request.headers.get("authorization")
    assert auth_header == token


@pytest.mark.asyncio
async def assert_token_in_body(request):
    content = await request.body()
    assert default_token["access_token"] in content.decode()


@pytest.mark.asyncio
async def assert_token_in_uri(request):
    assert default_token["access_token"] in str(request.url)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "assert_func, token_placement",
    [
        (assert_token_in_header, "header"),
        (assert_token_in_body, "body"),
        (assert_token_in_uri, "uri"),
    ],
)
async def test_add_token_get_request(assert_func, token_placement):
    transport = ASGITransport(AsyncMockDispatch({"a": "a"}, assert_func=assert_func))
    async with AsyncOAuth2Client(
        "foo", token=default_token, token_placement=token_placement, transport=transport
    ) as client:
        resp = await client.get("https://provider.test")

    data = resp.json()
    assert data["a"] == "a"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "assert_func, token_placement",
    [
        (assert_token_in_header, "header"),
        (assert_token_in_body, "body"),
        (assert_token_in_uri, "uri"),
    ],
)
async def test_add_token_to_streaming_request(assert_func, token_placement):
    transport = ASGITransport(AsyncMockDispatch({"a": "a"}, assert_func=assert_func))
    async with AsyncOAuth2Client(
        "foo", token=default_token, token_placement=token_placement, transport=transport
    ) as client:
        async with client.stream("GET", "https://provider.test") as stream:
            await stream.aread()
            data = stream.json()

    assert data["a"] == "a"


@pytest.mark.parametrize(
    "client",
    [
        AsyncOAuth2Client(
            "foo",
            token=default_token,
            token_placement="header",
            transport=ASGITransport(
                AsyncMockDispatch({"a": "a"}, assert_func=assert_token_in_header)
            ),
        ),
        AsyncClient(transport=ASGITransport(AsyncMockDispatch({"a": "a"}))),
    ],
)
async def test_httpx_client_stream_match(client):
    async with client as client_entered:
        async with client_entered.stream("GET", "https://provider.test") as stream:
            assert stream.status_code == 200


def test_create_authorization_url():
    url = "https://provider.test/authorize?foo=bar"

    sess = AsyncOAuth2Client(client_id="foo")
    auth_url, state = sess.create_authorization_url(url)
    assert state in auth_url
    assert "client_id=foo" in auth_url
    assert "response_type=code" in auth_url

    sess = AsyncOAuth2Client(client_id="foo", prompt="none")
    auth_url, state = sess.create_authorization_url(
        url, state="foo", redirect_uri="https://provider.test", scope="profile"
    )
    assert state == "foo"
    assert "provider.test" in auth_url
    assert "profile" in auth_url
    assert "prompt=none" in auth_url


def test_code_challenge():
    sess = AsyncOAuth2Client("foo", code_challenge_method="S256")

    url = "https://provider.test/authorize"
    auth_url, _ = sess.create_authorization_url(url, code_verifier=generate_token(48))
    assert "code_challenge=" in auth_url
    assert "code_challenge_method=S256" in auth_url


def test_token_from_fragment():
    sess = AsyncOAuth2Client("foo")
    response_url = "https://provider.test/callback#" + url_encode(default_token.items())
    assert sess.token_from_fragment(response_url) == default_token
    token = sess.fetch_token(authorization_response=response_url)
    assert token == default_token


def test_fetch_token_from_fragment_is_expired():
    """The token of an implicit response is an OAuth2Token, like the token of
    the token endpoint."""
    sess = AsyncOAuth2Client("foo")
    token = sess.fetch_token(
        authorization_response="https://provider.test/callback"
        "#access_token=a&token_type=bearer&expires_at=100"
    )
    assert token.is_expired()


@pytest.mark.asyncio
async def test_fetch_token_post():
    url = "https://provider.test/token"

    async def assert_func(request):
        content = await request.body()
        content = content.decode()
        assert "code=v" in content
        assert "client_id=" in content
        assert "grant_type=authorization_code" in content

    transport = ASGITransport(AsyncMockDispatch(default_token, assert_func=assert_func))
    async with AsyncOAuth2Client("foo", transport=transport) as client:
        token = await client.fetch_token(
            url, authorization_response="https://provider.test/?code=v"
        )
        assert token == default_token

    async with AsyncOAuth2Client(
        "foo", token_endpoint_auth_method="none", transport=transport
    ) as client:
        token = await client.fetch_token(url, code="v")
        assert token == default_token

    transport = ASGITransport(AsyncMockDispatch({"error": "invalid_request"}))
    async with AsyncOAuth2Client("foo", transport=transport) as client:
        with pytest.raises(OAuthError):
            await client.fetch_token(url)


@pytest.mark.asyncio
async def test_fetch_token_get():
    url = "https://provider.test/token"

    async def assert_func(request):
        url = str(request.url)
        assert "code=v" in url
        assert "client_id=" in url
        assert "grant_type=authorization_code" in url

    transport = ASGITransport(AsyncMockDispatch(default_token, assert_func=assert_func))
    async with AsyncOAuth2Client("foo", transport=transport) as client:
        authorization_response = "https://provider.test/?code=v"
        token = await client.fetch_token(
            url, authorization_response=authorization_response, method="GET"
        )
        assert token == default_token

    async with AsyncOAuth2Client(
        "foo", token_endpoint_auth_method="none", transport=transport
    ) as client:
        token = await client.fetch_token(url, code="v", method="GET")
        assert token == default_token

        token = await client.fetch_token(url + "?q=a", code="v", method="GET")
        assert token == default_token


@pytest.mark.asyncio
async def test_token_auth_method_client_secret_post():
    url = "https://provider.test/token"

    async def assert_func(request):
        content = await request.body()
        content = content.decode()
        assert "code=v" in content
        assert "client_id=" in content
        assert "client_secret=bar" in content
        assert "grant_type=authorization_code" in content

    transport = ASGITransport(AsyncMockDispatch(default_token, assert_func=assert_func))
    async with AsyncOAuth2Client(
        "foo",
        "bar",
        token_endpoint_auth_method="client_secret_post",
        transport=transport,
    ) as client:
        token = await client.fetch_token(url, code="v")

    assert token == default_token


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "encode_client_credentials,credentials",
    [
        (True, "demo%3Afoo:s%2B%2F%3D"),
        (False, "demo:foo:s+/="),
    ],
    ids=["encoded", "not-encoded"],
)
async def test_token_auth_method_client_secret_basic(
    encode_client_credentials, credentials
):
    """Per RFC 6749 §2.3.1, the credentials are encoded before they are
    sent, unless the encoding is disabled.
    """
    url = "https://provider.test/token"
    expected = "Basic " + base64.b64encode(credentials.encode()).decode()

    async def assert_func(request):
        assert request.headers["authorization"] == expected

    transport = ASGITransport(AsyncMockDispatch(default_token, assert_func=assert_func))
    async with AsyncOAuth2Client(
        "demo:foo",
        "s+/=",
        encode_client_credentials=encode_client_credentials,
        transport=transport,
    ) as client:
        token = await client.fetch_token(url, code="v")

    assert token == default_token


@pytest.mark.asyncio
async def test_access_token_response_hook():
    url = "https://provider.test/token"

    def _access_token_response_hook(resp):
        assert resp.json() == default_token
        return resp

    access_token_response_hook = mock.Mock(side_effect=_access_token_response_hook)
    transport = ASGITransport(AsyncMockDispatch(default_token))
    async with AsyncOAuth2Client(
        "foo", token=default_token, transport=transport
    ) as sess:
        sess.register_compliance_hook(
            "access_token_response", access_token_response_hook
        )
        assert await sess.fetch_token(url) == default_token
        assert access_token_response_hook.called is True


@pytest.mark.asyncio
async def test_password_grant_type():
    url = "https://provider.test/token"

    async def assert_func(request):
        content = await request.body()
        content = content.decode()
        assert "username=v" in content
        assert "scope=profile" in content
        assert "grant_type=password" in content

    transport = ASGITransport(AsyncMockDispatch(default_token, assert_func=assert_func))
    async with AsyncOAuth2Client("foo", scope="profile", transport=transport) as sess:
        token = await sess.fetch_token(url, username="v", password="v")
        assert token == default_token

        token = await sess.fetch_token(
            url, username="v", password="v", grant_type="password"
        )
        assert token == default_token


@pytest.mark.asyncio
async def test_client_credentials_type():
    url = "https://provider.test/token"

    async def assert_func(request):
        content = await request.body()
        content = content.decode()
        assert "scope=profile" in content
        assert "grant_type=client_credentials" in content

    transport = ASGITransport(AsyncMockDispatch(default_token, assert_func=assert_func))
    async with AsyncOAuth2Client("foo", scope="profile", transport=transport) as sess:
        token = await sess.fetch_token(url)
        assert token == default_token

        token = await sess.fetch_token(url, grant_type="client_credentials")
        assert token == default_token


@pytest.mark.asyncio
async def test_cleans_previous_token_before_fetching_new_one():
    now = int(time.time())
    new_token = deepcopy(default_token)
    past = now - 7200
    default_token["expires_at"] = past
    new_token["expires_at"] = now + 3600
    url = "https://provider.test/token"

    transport = ASGITransport(AsyncMockDispatch(new_token))
    with mock.patch("time.time", lambda: now):
        async with AsyncOAuth2Client(
            "foo", token=default_token, transport=transport
        ) as sess:
            assert await sess.fetch_token(url) == new_token


def test_token_status():
    token = dict(access_token="a", token_type="bearer", expires_at=100)
    sess = AsyncOAuth2Client("foo", token=token)
    assert sess.token.is_expired() is True


@pytest.mark.asyncio
async def test_auto_refresh_token():
    async def _update_token(token, refresh_token=None, access_token=None):
        assert refresh_token == "b"
        assert token == default_token

    update_token = mock.Mock(side_effect=_update_token)

    old_token = dict(
        access_token="a", refresh_token="b", token_type="bearer", expires_at=100
    )

    transport = ASGITransport(AsyncMockDispatch(default_token))
    async with AsyncOAuth2Client(
        "foo",
        token=old_token,
        token_endpoint="https://provider.test/token",
        update_token=update_token,
        transport=transport,
    ) as sess:
        await sess.get("https://resource.test/user")
        assert update_token.called is True

    old_token = dict(access_token="a", token_type="bearer", expires_at=100)
    async with AsyncOAuth2Client(
        "foo",
        token=old_token,
        token_endpoint="https://provider.test/token",
        update_token=update_token,
        transport=transport,
    ) as sess:
        with pytest.raises(OAuthError):
            await sess.get("https://resource.test/user")


@pytest.mark.asyncio
async def test_auto_refresh_token2():
    async def _update_token(token, refresh_token=None, access_token=None):
        assert access_token == "a"
        assert token == default_token

    update_token = mock.Mock(side_effect=_update_token)

    old_token = dict(access_token="a", token_type="bearer", expires_at=100)

    transport = ASGITransport(AsyncMockDispatch(default_token))

    async with AsyncOAuth2Client(
        "foo",
        token=old_token,
        token_endpoint="https://provider.test/token",
        grant_type="client_credentials",
        transport=transport,
    ) as client:
        await client.get("https://resource.test/user")
        assert update_token.called is False

    async with AsyncOAuth2Client(
        "foo",
        token=old_token,
        token_endpoint="https://provider.test/token",
        update_token=update_token,
        grant_type="client_credentials",
        transport=transport,
    ) as client:
        await client.get("https://resource.test/user")
        assert update_token.called is True


@pytest.mark.asyncio
async def test_auto_refresh_token_after_explicit_client_credentials():
    transport = ASGITransport(AsyncMockDispatch(default_token))

    async with AsyncOAuth2Client(
        "foo",
        token_endpoint="https://provider.test/token",
        transport=transport,
    ) as client:
        await client.fetch_token(grant_type="client_credentials")

        client.token = dict(access_token="a", token_type="bearer", expires_at=100)
        await client.get("https://resource.test/user")
        assert client.token["access_token"] == default_token["access_token"]


@pytest.mark.asyncio
async def test_auto_refresh_token_with_fetch_token_url():
    """Without a token_endpoint, a new token is fetched from the fetch_token URL."""
    urls = []

    async def assert_func(request):
        urls.append(str(request.url))

    transport = ASGITransport(AsyncMockDispatch(default_token, assert_func=assert_func))

    async with AsyncOAuth2Client("foo", transport=transport) as client:
        await client.fetch_token("https://provider.test/token")

        client.token = dict(access_token="a", token_type="bearer", expires_at=100)
        await client.get("https://resource.test/user")

    assert urls == [
        "https://provider.test/token",
        "https://provider.test/token",
        "https://resource.test/user",
    ]


@pytest.mark.asyncio
async def test_auto_refresh_token_sends_access_token_params():
    """A new token fetched on expiry is requested with access_token_params."""
    bodies = []

    async def assert_func(request):
        bodies.append((await request.body()).decode())

    transport = ASGITransport(AsyncMockDispatch(default_token, assert_func=assert_func))

    async with AsyncOAuth2Client(
        "foo",
        token=dict(access_token="a", token_type="bearer", expires_at=100),
        token_endpoint="https://provider.test/token",
        grant_type="client_credentials",
        access_token_params={"audience": "api"},
        transport=transport,
    ) as client:
        await client.get("https://resource.test/user")

    assert "audience=api" in bodies[0]


@pytest.mark.asyncio
async def test_auto_refresh_token3():
    async def _update_token(token, refresh_token=None, access_token=None):
        assert access_token == "a"
        assert token == default_token

    update_token = mock.Mock(side_effect=_update_token)

    old_token = dict(access_token="a", token_type="bearer", expires_at=100)

    transport = ASGITransport(AsyncMockDispatch(default_token))

    async with AsyncOAuth2Client(
        "foo",
        token=old_token,
        token_endpoint="https://provider.test/token",
        update_token=update_token,
        grant_type="client_credentials",
        transport=transport,
    ) as client:
        await client.post("https://resource.test/user", json={"foo": "bar"})
        assert update_token.called is True


@pytest.mark.asyncio
async def test_ensure_active_token_uses_live_token_after_lock():
    refresh_bodies = []

    async def assert_func(request):
        content = (await request.body()).decode()
        if "grant_type=refresh_token" in content:
            refresh_bodies.append(content)

    live = dict(
        access_token="live",
        refresh_token="live-rt",
        token_type="bearer",
        expires_at=100,
    )
    stale = dict(
        access_token="stale",
        refresh_token="stale-rt",
        token_type="bearer",
        expires_at=100,
    )
    transport = ASGITransport(AsyncMockDispatch(default_token, assert_func=assert_func))
    async with AsyncOAuth2Client(
        "foo",
        token=live,
        token_endpoint="https://provider.test/token",
        transport=transport,
    ) as client:
        await client.ensure_active_token(stale)

    assert refresh_bodies, "expected a refresh_token grant"
    assert any("refresh_token=live-rt" in body for body in refresh_bodies), (
        refresh_bodies
    )
    assert all("stale-rt" not in body for body in refresh_bodies), refresh_bodies


@pytest.mark.asyncio
async def test_ensure_active_token_accepts_token_none():
    refresh_bodies = []

    async def assert_func(request):
        content = (await request.body()).decode()
        if "grant_type=refresh_token" in content:
            refresh_bodies.append(content)

    live = dict(
        access_token="live",
        refresh_token="live-rt",
        token_type="bearer",
        expires_at=100,
    )
    transport = ASGITransport(AsyncMockDispatch(default_token, assert_func=assert_func))
    async with AsyncOAuth2Client(
        "foo",
        token=live,
        token_endpoint="https://provider.test/token",
        transport=transport,
    ) as client:
        await client.ensure_active_token()

    assert refresh_bodies, "expected a refresh_token grant"
    assert any("refresh_token=live-rt" in body for body in refresh_bodies), (
        refresh_bodies
    )


@pytest.mark.asyncio
async def test_auto_refresh_token4():
    async def _update_token(token, refresh_token=None, access_token=None):
        # This test only makes sense if the expired token is refreshed
        token["expires_at"] = int(time.time()) + 3600
        # artificial sleep to force other coroutines to wake
        await asyncio.sleep(0.1)

    update_token = mock.Mock(side_effect=_update_token)

    old_token = dict(access_token="old", token_type="bearer", expires_at=100)

    transport = ASGITransport(AsyncMockDispatch(default_token))

    async with AsyncOAuth2Client(
        "foo",
        token=old_token,
        token_endpoint="https://provider.test/token",
        update_token=update_token,
        grant_type="client_credentials",
        transport=transport,
    ) as client:
        coroutines = [client.get("https://resource.test/user") for x in range(10)]
        await asyncio.gather(*coroutines)
        update_token.assert_called_once()


@pytest.mark.asyncio
async def test_revoke_token():
    answer = {"status": "ok"}
    transport = ASGITransport(AsyncMockDispatch(answer))

    async with AsyncOAuth2Client("a", transport=transport) as sess:
        resp = await sess.revoke_token("https://provider.test/token", "hi")
        assert resp.json() == answer

        resp = await sess.revoke_token(
            "https://provider.test/token", "hi", token_type_hint="access_token"
        )
        assert resp.json() == answer


@pytest.mark.asyncio
async def test_request_without_token():
    transport = ASGITransport(AsyncMockDispatch())
    async with AsyncOAuth2Client("a", transport=transport) as client:
        with pytest.raises(OAuthError):
            await client.get("https://provider.test/token")


@pytest.mark.asyncio
async def test_concurrent_initial_token_fetch_once():
    """Concurrent first requests must fetch the token only once."""
    token_requests = 0

    async def mock_handler(request):
        nonlocal token_requests
        if request.url.path == "/oauth/token":
            token_requests += 1
            # Allow other requests to run while the token is fetched.
            await asyncio.sleep(0.01)
            return httpx2.Response(
                200,
                json={
                    "access_token": "concurrent-token",
                    "token_type": "Bearer",
                    "expires_in": 3600,
                },
            )
        if request.url.path == "/api/data":
            assert request.headers.get("Authorization") == "Bearer concurrent-token"
            return httpx2.Response(
                200,
                json={"message": "Success"},
            )
        return httpx2.Response(404)

    transport = httpx2.MockTransport(mock_handler)
    async with AsyncOAuth2Client(
        client_id="test-client",
        client_secret="test-secret",
        token_endpoint="https://example.com/oauth/token",
        grant_type="client_credentials",
        transport=transport,
    ) as client:
        responses = await asyncio.gather(
            *[client.get("https://example.com/api/data") for _ in range(5)]
        )
    assert all(response.status_code == 200 for response in responses)
    assert token_requests == 1


@pytest.mark.asyncio
async def test_async_automatic_initial_token_fetch():
    """Async client should fetch an initial token."""
    requests_received = []

    def mock_handler(request):
        requests_received.append(str(request.url))
        if request.url.path == "/oauth/token":
            return httpx2.Response(
                200,
                json={
                    "access_token": "async-token",
                    "token_type": "Bearer",
                    "expires_in": 3600,
                },
            )
        if request.url.path == "/api/data":
            auth_header = request.headers.get("Authorization")
            if auth_header == "Bearer async-token":
                return httpx2.Response(
                    200,
                    json={"message": "Async success"},
                )
            return httpx2.Response(401)
        return httpx2.Response(404)

    transport = httpx2.MockTransport(mock_handler)
    async with AsyncOAuth2Client(
        client_id="test-client",
        client_secret="test-secret",
        token_endpoint="https://example.com/oauth/token",
        grant_type="client_credentials",
        transport=transport,
    ) as client:
        response = await client.get("https://example.com/api/data")
        assert response.status_code == 200
        assert response.json()["message"] == "Async success"
    assert requests_received == [
        "https://example.com/oauth/token",
        "https://example.com/api/data",
    ]


@pytest.mark.asyncio
async def test_async_stream_automatically_fetches_initial_token():
    """Async streaming should fetch an initial access token."""
    requests_received = []

    def mock_handler(request):
        requests_received.append(str(request.url))
        if request.url.path == "/oauth/token":
            return httpx2.Response(
                200,
                json={
                    "access_token": "async-stream-token",
                    "token_type": "Bearer",
                    "expires_in": 3600,
                },
            )
        if request.url.path == "/api/data":
            auth_header = request.headers.get("Authorization")
            if auth_header == "Bearer async-stream-token":
                return httpx2.Response(
                    200,
                    json={"message": "Async stream success"},
                )
            return httpx2.Response(401)
        return httpx2.Response(404)

    transport = httpx2.MockTransport(mock_handler)
    async with AsyncOAuth2Client(
        client_id="test-client",
        client_secret="test-secret",
        token_endpoint="https://example.com/oauth/token",
        grant_type="client_credentials",
        transport=transport,
    ) as client:
        async with client.stream("GET", "https://example.com/api/data") as response:
            assert response.status_code == 200
            assert (await response.aread()) is not None
    assert requests_received == [
        "https://example.com/oauth/token",
        "https://example.com/api/data",
    ]


@pytest.mark.asyncio
async def test_repeated_body_parameters():
    """The RFC 8707 resource and RFC 8693 audience parameters keep all their values."""
    bodies = []

    async def mock_handler(request):
        bodies.append((await request.aread()).decode())
        return httpx2.Response(200, json=default_token)

    url = "https://provider.test/token"
    body = (
        "resource=https%3A%2F%2Fa.test%2F&resource=https%3A%2F%2Fb.test%2F"
        "&audience=c&audience=d"
    )
    transport = httpx2.MockTransport(mock_handler)
    async with AsyncOAuth2Client(
        "foo", "bar", token=default_token, transport=transport
    ) as client:
        await client.fetch_token(url, body=body, grant_type="client_credentials")
        await client.refresh_token(url, refresh_token="b", body=body)
        await client.revoke_token(url, "hi", body=body)
        await client.introspect_token(url, "hi", body=body)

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


default_device_authorization = {
    "device_code": "GmRhmhcxhwAzkoEqiMEg_DnyEysNkuNhszIySk9eS",
    "user_code": "WDJB-MJHT",
    "verification_uri": "https://provider.test/device",
    "verification_uri_complete": "https://provider.test/device?user_code=WDJB-MJHT",
    "expires_in": 1800,
    "interval": 5,
}


@pytest.mark.asyncio
async def test_fetch_device_authorization():
    url = "https://provider.test/device_authorization"

    async def assert_func(request):
        content = await request.body()
        content = content.decode()
        assert "client_id=foo" in content
        assert "scope=read+write" in content or "scope=read%20write" in content

    transport = ASGITransport(
        AsyncMockDispatch(default_device_authorization, assert_func=assert_func)
    )
    async with AsyncOAuth2Client(
        "foo", scope="read write", transport=transport
    ) as client:
        data = await client.fetch_device_authorization(url)
        assert data == default_device_authorization


@pytest.mark.asyncio
async def test_fetch_device_authorization_error():
    url = "https://provider.test/device_authorization"
    transport = ASGITransport(
        AsyncMockDispatch({"error": "invalid_request"}, status_code=400)
    )
    async with AsyncOAuth2Client("foo", transport=transport) as client:
        with pytest.raises(OAuthError, match="invalid_request"):
            await client.fetch_device_authorization(url)


@pytest.mark.asyncio
async def test_poll_device_token_pending_then_success():
    import json

    url = "https://provider.test/token"
    dispatch = AsyncMockDispatch({"error": "authorization_pending"}, status_code=400)
    calls = 0

    async def assert_func(request):
        nonlocal calls
        calls += 1
        if calls >= 2:
            dispatch.body = json.dumps(default_token).encode()
            dispatch.status_code = 200

    dispatch.assert_func = assert_func
    transport = ASGITransport(dispatch)
    async with AsyncOAuth2Client("foo", transport=transport) as client:
        token = await client.poll_device_token("dev-code", url, interval=0.01)
    assert token == default_token
    assert calls == 2


@pytest.mark.asyncio
async def test_poll_device_token_slow_down():
    import json

    url = "https://provider.test/token"
    dispatch = AsyncMockDispatch({"error": "slow_down"}, status_code=400)
    calls = 0

    async def assert_func(request):
        nonlocal calls
        calls += 1
        if calls >= 2:
            dispatch.body = json.dumps(default_token).encode()
            dispatch.status_code = 200

    dispatch.assert_func = assert_func
    transport = ASGITransport(dispatch)
    async with AsyncOAuth2Client("foo", transport=transport) as client:
        token = await client.poll_device_token("dev-code", url, interval=0.01)
    assert token == default_token
    assert calls == 2


@pytest.mark.asyncio
async def test_poll_device_token_access_denied():
    transport = ASGITransport(
        AsyncMockDispatch({"error": "access_denied"}, status_code=400)
    )
    async with AsyncOAuth2Client("foo", transport=transport) as client:
        with pytest.raises(OAuthError, match="access_denied"):
            await client.poll_device_token(
                "dev-code", "https://provider.test/token", interval=0.01
            )


@pytest.mark.asyncio
async def test_fetch_device_authorization_from_metadata():
    url = "https://provider.test/device_authorization"
    transport = ASGITransport(AsyncMockDispatch(default_device_authorization))
    async with AsyncOAuth2Client(
        "foo", device_authorization_endpoint=url, transport=transport
    ) as client:
        data = await client.fetch_device_authorization()
        assert data["device_code"] == default_device_authorization["device_code"]


@pytest.mark.asyncio
async def test_fetch_device_authorization_missing_endpoint():
    async with AsyncOAuth2Client("foo") as client:
        with pytest.raises(ValueError, match="device authorization endpoint"):
            await client.fetch_device_authorization()


@pytest.mark.asyncio
async def test_poll_device_token_from_metadata():
    url = "https://provider.test/token"
    transport = ASGITransport(AsyncMockDispatch(default_token))
    async with AsyncOAuth2Client(
        "foo", token_endpoint=url, transport=transport
    ) as client:
        token = await client.poll_device_token("dev-code", interval=0.01)
        assert token == default_token


@pytest.mark.asyncio
async def test_poll_device_token_missing_endpoint():
    async with AsyncOAuth2Client("foo") as client:
        with pytest.raises(ValueError, match="token endpoint"):
            await client.poll_device_token("dev-code", interval=0.01)


@pytest.mark.asyncio
async def test_poll_device_token_timeout():
    transport = ASGITransport(
        AsyncMockDispatch({"error": "authorization_pending"}, status_code=400)
    )
    async with AsyncOAuth2Client("foo", transport=transport) as client:
        with pytest.raises(TimeoutError):
            await client.poll_device_token(
                "dev-code", "https://provider.test/token", interval=0.01, timeout=0.05
            )


CALLBACKS_WITHOUT_CODE = [
    "https://client.test/cb?x=1",
    "https://client.test/cb?state=other",
    "https://client.test/cb?error=access_denied&state=saved",
]


@pytest.mark.asyncio
@pytest.mark.parametrize("authorization_response", CALLBACKS_WITHOUT_CODE)
async def test_fetch_token_authorization_response_without_code(
    authorization_response,
):
    """A callback without code never falls back to another grant."""

    async def assert_func(request):
        raise AssertionError("The token endpoint must not be called.")

    transport = ASGITransport(AsyncMockDispatch(default_token, assert_func=assert_func))
    async with AsyncOAuth2Client("foo", "secret", transport=transport) as client:
        with pytest.raises(MissingCodeException):
            await client.fetch_token(
                "https://provider.test/token",
                authorization_response=authorization_response,
                state="saved",
            )
