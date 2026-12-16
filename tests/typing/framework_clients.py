"""Annotated uses of the Flask, Django and Starlette clients, as an
application would write them.

ty checks this module, pytest does not run it.
"""

from typing import Any
from typing import assert_type

import httpx2
import requests
from django.http import HttpRequest
from django.http import HttpResponseRedirect
from flask import Flask
from starlette.requests import Request
from starlette.responses import RedirectResponse
from werkzeug.wrappers import Response as WerkzeugResponse

from authlib.integrations.django_client import DjangoOAuth2App
from authlib.integrations.django_client import OAuth as DjangoOAuth
from authlib.integrations.flask_client import FlaskOAuth1App
from authlib.integrations.flask_client import FlaskOAuth2App
from authlib.integrations.flask_client import OAuth as FlaskOAuth
from authlib.integrations.starlette_client import OAuth as StarletteOAuth
from authlib.integrations.starlette_client import StarletteOAuth2App
from authlib.oauth2.rfc6749 import OAuth2Token
from authlib.oidc.core import CodeIDToken
from authlib.oidc.core import UserInfo

METADATA_URL = "https://provider.test/.well-known/openid-configuration"
CALLBACK = "https://client.test/callback"


class CustomApp(FlaskOAuth2App):
    OAUTH_APP_CONFIG = {"api_base_url": "https://provider.test/api/"}

    def fetch_profile(self) -> UserInfo:
        return self.userinfo()


class CustomOAuth(FlaskOAuth[CustomApp]):
    oauth2_client_cls = CustomApp


class CustomIDToken(CodeIDToken):
    pass


def fetch_token(name: str) -> dict[str, Any] | None:
    return None


def use_registry(app: Flask) -> None:
    oauth = FlaskOAuth(fetch_token=fetch_token)
    oauth.init_app(app)
    google = oauth.register(
        "google",
        client_id="client-id",
        client_secret="client-secret",
        server_metadata_url=METADATA_URL,
        client_kwargs={"scope": "openid profile"},
    )
    assert_type(google, FlaskOAuth2App | Any)
    assert_type(oauth.google, FlaskOAuth2App | Any)
    assert_type(oauth.create_client("google"), FlaskOAuth2App | Any)

    twitter = oauth.register(
        "twitter",
        client_id="client-id",
        request_token_url="https://provider.test/request-token",
    )
    assert_type(twitter, FlaskOAuth1App)

    custom = oauth.register("custom", client_cls=CustomApp, client_id="client-id")
    assert_type(custom, CustomApp)
    assert_type(custom.fetch_profile(), UserInfo)

    custom_oauth = CustomOAuth(app)
    assert_type(custom_oauth.custom, CustomApp | Any)
    custom_oauth.custom.fetch_profile()

    # A wrong attribute of an application is reported.
    _ = oauth.google.unknown  # ty: ignore[missing-union-attribute]


def use_flask(client: FlaskOAuth2App, twitter: FlaskOAuth1App) -> None:
    assert_type(client.authorize_redirect(CALLBACK, prompt="login"), WerkzeugResponse)
    token = client.authorize_access_token(claims_cls=CustomIDToken, leeway=30)
    assert_type(token, OAuth2Token)
    assert_type(client.get("user", token=token), requests.Response)
    assert_type(client.request("GET", "user"), requests.Response)
    assert_type(client.userinfo(token=token), UserInfo)
    assert_type(client.parse_id_token(token, nonce="nonce"), UserInfo | None)
    assert_type(client.logout_redirect(CALLBACK), WerkzeugResponse)
    assert_type(client.validate_logout_response(), dict[str, Any])
    client.token = token

    assert_type(twitter.authorize_access_token(), dict[str, Any])
    assert_type(twitter.post("statuses", json={}), requests.Response)


def use_django(request: HttpRequest) -> HttpResponseRedirect:
    oauth = DjangoOAuth()
    assert_type(oauth.google, DjangoOAuth2App | Any)
    client: DjangoOAuth2App = oauth.google
    token = client.authorize_access_token(request)
    assert_type(token, OAuth2Token)
    assert_type(client.get("user", request=request), requests.Response)
    assert_type(client.logout_redirect(request, CALLBACK), HttpResponseRedirect)
    return oauth.google.authorize_redirect(request, CALLBACK)


async def use_starlette(request: Request) -> RedirectResponse:
    oauth = StarletteOAuth()
    assert_type(oauth.google, StarletteOAuth2App | Any)
    client: StarletteOAuth2App = oauth.google
    token = await client.authorize_access_token(request)
    assert_type(token, OAuth2Token)
    assert_type(await client.get("user", token=token), httpx2.Response)
    assert_type(await client.request("GET", "user"), httpx2.Response)
    assert_type(await client.userinfo(token=token), UserInfo)
    assert_type(
        await client.logout_redirect(request, request.url_for("home")),
        RedirectResponse,
    )
    return await oauth.google.authorize_redirect(request, request.url_for("callback"))
