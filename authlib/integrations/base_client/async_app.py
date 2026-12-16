import logging
import sys
from collections.abc import Callable
from collections.abc import Mapping
from typing import Any
from typing import Generic
from typing import Protocol

from authlib.common._typing import URLObject
from authlib.common.urls import urlparse
from authlib.oauth2.rfc6749 import OAuth2Token

from .errors import MissingRequestTokenError
from .errors import MissingTokenError
from .sync_app import OAuth1Base
from .sync_app import OAuth2Base

if sys.version_info >= (3, 13):
    from typing import TypeVar
else:
    from typing_extensions import TypeVar

log = logging.getLogger(__name__)

__all__ = ["AsyncOAuth1Mixin", "AsyncOAuth2Mixin"]

#: The response that the coroutines of an asynchronous application return.
ResponseT = TypeVar("ResponseT", default=Any)


class _TokenFetcher(Protocol):
    """An application that gets its tokens with ``fetch_token``."""

    _fetch_token: Callable[..., Any] | None


class AsyncOAuth1Mixin(OAuth1Base, Generic[ResponseT]):
    async def request(
        self,
        method: str,
        url: str,
        token: Mapping[str, Any] | None = None,
        **kwargs: Any,
    ) -> ResponseT:
        async with self._get_oauth_client() as session:
            return await _http_request(self, session, method, url, token, kwargs)

    async def create_authorization_url(
        self, redirect_uri: str | URLObject | None = None, **kwargs: Any
    ) -> dict[str, Any]:
        """Generate the authorization url and state for HTTP redirect.

        :param redirect_uri: Callback or redirect URI for authorization.
        :param kwargs: Extra parameters to include.
        :return: dict
        """
        if not self.authorize_url:
            raise RuntimeError('Missing "authorize_url" value')

        if self.authorize_params:
            kwargs.update(self.authorize_params)

        async with self._get_oauth_client() as client:
            client.redirect_uri = redirect_uri
            params: dict[str, Any] = {}
            if self.request_token_params:
                params.update(self.request_token_params)
            request_token = await client.fetch_request_token(
                self.request_token_url, **params
            )
            log.debug(f"Fetch request token: {request_token!r}")
            url = client.create_authorization_url(self.authorize_url, **kwargs)
            state = request_token["oauth_token"]
        return {"url": url, "request_token": request_token, "state": state}

    async def fetch_access_token(
        self, request_token: Mapping[str, Any] | None = None, **kwargs: Any
    ) -> dict[str, Any]:
        """Fetch access token in one step.

        :param request_token: A previous request token for OAuth 1.
        :param kwargs: Extra parameters to fetch access token.
        :return: A token dict.
        """
        async with self._get_oauth_client() as client:
            if request_token is None:
                raise MissingRequestTokenError()
            # merge request token with verifier
            token: dict[str, Any] = {}
            token.update(request_token)
            token.update(kwargs)
            client.token = token
            params = self.access_token_params or {}
            token = await client.fetch_access_token(self.access_token_url, **params)
        return token


class AsyncOAuth2Mixin(OAuth2Base, Generic[ResponseT]):
    async def _on_update_token(
        self,
        token: OAuth2Token,
        refresh_token: str | None = None,
        access_token: str | None = None,
    ) -> None:
        if self._update_token:
            await self._update_token(
                token,
                refresh_token=refresh_token,
                access_token=access_token,
            )

    async def load_server_metadata(self) -> dict[str, Any]:
        if self._server_metadata_url and "_loaded_at" not in self.server_metadata:
            async with self._get_session() as client:
                resp = await client.request(
                    "GET", self._server_metadata_url, withhold_token=True
                )
                resp.raise_for_status()
                metadata = resp.json()

            self._update_server_metadata(metadata)

        return self.server_metadata

    async def request(
        self,
        method: str,
        url: str,
        token: Mapping[str, Any] | None = None,
        **kwargs: Any,
    ) -> ResponseT:
        await self.load_server_metadata()
        async with self._get_oauth_client() as session:
            return await _http_request(self, session, method, url, token, kwargs)

    async def create_authorization_url(
        self, redirect_uri: str | URLObject | None = None, **kwargs: Any
    ) -> dict[str, Any]:
        """Generate the authorization url and state for HTTP redirect.

        :param redirect_uri: Callback or redirect URI for authorization.
        :param kwargs: Extra parameters to include.
        :return: dict
        """
        metadata = await self.load_server_metadata()
        authorization_endpoint = self.authorize_url or metadata.get(
            "authorization_endpoint"
        )
        if not authorization_endpoint:
            raise RuntimeError('Missing "authorize_url" value')

        if self.authorize_params:
            kwargs.update(self.authorize_params)

        async with self._get_oauth_client() as client:
            if redirect_uri is not None:
                client.redirect_uri = redirect_uri
            return self._create_oauth2_authorization_url(
                client, authorization_endpoint, **kwargs
            )

    async def fetch_access_token(
        self, redirect_uri: str | URLObject | None = None, **kwargs: Any
    ) -> OAuth2Token:
        """Fetch access token in the final step.

        :param redirect_uri: Callback or Redirect URI that is used in
                             previous :meth:`authorize_redirect`.
        :param kwargs: Extra parameters to fetch access token.
        :return: A token dict.
        """
        metadata = await self.load_server_metadata()
        token_endpoint = self.access_token_url or metadata.get("token_endpoint")
        async with self._get_oauth_client() as client:
            if redirect_uri is not None:
                client.redirect_uri = redirect_uri
            return await client.fetch_token(token_endpoint, **kwargs)


async def _get_requested_token(ctx: _TokenFetcher, request: Any) -> Any:
    """Return the token that fetch_token gives for the request."""
    if ctx._fetch_token and request:
        return await ctx._fetch_token(request)


async def _http_request(
    ctx: OAuth1Base | OAuth2Base,
    session: Any,
    method: str,
    url: str,
    token: Mapping[str, Any] | None,
    kwargs: dict[str, Any],
) -> Any:
    request = kwargs.pop("request", None)
    withhold_token = kwargs.get("withhold_token")
    if ctx.api_base_url and not url.startswith(("https://", "http://")):
        url = urlparse.urljoin(ctx.api_base_url, url)

    if withhold_token:
        return await session.request(method, url, **kwargs)

    if token is None:
        token = await _get_requested_token(ctx, request)

    if token is None:
        raise MissingTokenError()

    session.token = token
    return await session.request(method, url, **kwargs)
