"""Annotated uses of the HTTP clients, as an application would write them.

ty checks this module, pytest does not run it.
"""

from typing import Any
from typing import assert_type

import httpx2
import requests
from starlette.datastructures import URL as StarletteURL

from authlib.integrations.httpx_client import AssertionClient
from authlib.integrations.httpx_client import AsyncAssertionClient
from authlib.integrations.httpx_client import AsyncOAuth1Client
from authlib.integrations.httpx_client import AsyncOAuth2Client
from authlib.integrations.httpx_client import OAuth1Client
from authlib.integrations.httpx_client import OAuth2Client
from authlib.integrations.requests_client import AssertionSession
from authlib.integrations.requests_client import OAuth1Session
from authlib.integrations.requests_client import OAuth2Session
from authlib.oauth2.rfc6749 import OAuth2Token
from authlib.oauth2.rfc7523 import ClientSecretJWT

URL = "https://provider.test/token"


def use_requests(token: dict[str, Any]) -> None:
    client = OAuth2Session(
        "client-id",
        "client-secret",
        scope=["openid", "profile"],
        token=token,
        token_endpoint_auth_method="client_secret_jwt",
        update_token=print,
    )
    client.register_client_auth_method(ClientSecretJWT(URL))
    assert_type(client.create_authorization_url(URL), tuple[str, str])
    assert_type(client.fetch_token(URL, code="code"), OAuth2Token)
    assert_type(client.refresh_token(URL), OAuth2Token)
    assert_type(client.revoke_token(URL), requests.Response)
    assert_type(client.get(URL), requests.Response)
    assert_type(client.token, OAuth2Token | None)
    client.token = token


def use_httpx(token: dict[str, Any]) -> None:
    with OAuth2Client("client-id", "client-secret", token=token) as client:
        assert_type(client.fetch_token(URL), OAuth2Token)
        assert_type(client.introspect_token(URL), httpx2.Response)
        assert_type(client.get(URL), httpx2.Response)
        with client.stream("GET", URL) as response:
            assert_type(response, httpx2.Response)


async def use_async_httpx(token: dict[str, Any]) -> None:
    async def update_token(token: OAuth2Token, **kwargs: Any) -> None:
        pass

    async with AsyncOAuth2Client(
        "client-id", "client-secret", token=token, update_token=update_token
    ) as client:
        assert_type(await client.fetch_token(URL), OAuth2Token)
        assert_type(await client.refresh_token(URL), OAuth2Token)
        assert_type(await client.revoke_token(URL), httpx2.Response)
        assert_type(await client.get(URL), httpx2.Response)
        async with client.stream("GET", URL) as response:
            assert_type(response, httpx2.Response)


async def use_oauth1() -> None:
    session = OAuth1Session("client-id", "client-secret")
    assert_type(session.fetch_request_token(URL), dict[str, Any])
    client = OAuth1Client("client-id", "client-secret")
    assert_type(client.fetch_access_token(URL, "verifier"), dict[str, Any])
    async_client = AsyncOAuth1Client("client-id", "client-secret")
    assert_type(await async_client.fetch_request_token(URL), dict[str, Any])


async def use_assertions() -> None:
    session = AssertionSession(URL, issuer="issuer", subject="user", key="secret")
    assert_type(session.refresh_token(), OAuth2Token)
    client = AssertionClient(URL, issuer="issuer", subject="user", key="secret")
    assert_type(client.refresh_token(), OAuth2Token)
    async_client = AsyncAssertionClient(
        URL, issuer="issuer", subject="user", key="secret"
    )
    assert_type(await async_client.refresh_token(), OAuth2Token)


def use_url_objects(callback: StarletteURL) -> None:
    client = OAuth2Session("client-id", redirect_uri=callback)
    client.redirect_uri = httpx2.URL("https://client.test/callback")
    assert_type(client.redirect_uri, str | None)
    client.create_authorization_url(httpx2.URL(URL))
    client.fetch_token(httpx2.URL(URL), authorization_response=callback)
    oauth1_client = OAuth1Client("client-id", redirect_uri=callback)
    oauth1_client.parse_authorization_response(callback)


def check_assertion_grant_types() -> None:
    assert_type(AssertionSession.DEFAULT_GRANT_TYPE, str)
    assert_type(AssertionClient.JWT_BEARER_GRANT_TYPE, str)
