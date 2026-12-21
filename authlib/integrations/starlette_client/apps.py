from collections.abc import Coroutine
from collections.abc import Mapping
from typing import TYPE_CHECKING
from typing import Any

from starlette.datastructures import URL
from starlette.requests import Request
from starlette.responses import RedirectResponse

from authlib.common._typing import URLObject
from authlib.oauth2.rfc6749 import OAuth2Token

from ..base_client import BaseApp
from ..base_client import FrameworkIntegration
from ..base_client import OAuthError
from ..base_client.async_app import AsyncOAuth1Mixin
from ..base_client.async_app import AsyncOAuth2Mixin
from ..base_client.async_openid import AsyncOpenIDMixin
from ..httpx_client import AsyncOAuth1Client
from ..httpx_client import AsyncOAuth2Client
from ..httpx_client._compat import httpx2


class StarletteAppMixin:
    if TYPE_CHECKING:
        # The OAuth mixins provide them.
        name: str | None
        framework: FrameworkIntegration

        async def create_authorization_url(
            self, redirect_uri: str | URLObject | None = None, **kwargs: Any
        ) -> dict[str, Any]: ...

    async def save_authorize_data(self, request: Request, **kwargs: Any) -> None:
        state = kwargs.pop("state", None)
        if state:
            kwargs.pop("url", None)
            kwargs["flow"] = "authorize"
            await self.framework.set_state_data(request.session, state, kwargs)
        else:
            raise RuntimeError("Missing state value")

    async def authorize_redirect(
        self, request: Request, redirect_uri: str | URL | None = None, **kwargs: Any
    ) -> RedirectResponse:
        """Create a HTTP Redirect for Authorization Endpoint.

        :param request: HTTP request instance from Starlette view.
        :param redirect_uri: Callback or redirect URI for authorization.
        :param kwargs: Extra parameters to include.
        :return: A HTTP redirect response.
        """
        # Handle Starlette >= 0.26.0 where redirect_uri may now be a URL and not a string
        if isinstance(redirect_uri, URL):
            redirect_uri = str(redirect_uri)
        rv = await self.create_authorization_url(redirect_uri, **kwargs)
        await self.save_authorize_data(request, redirect_uri=redirect_uri, **rv)
        return RedirectResponse(rv["url"], status_code=302)


class StarletteOAuth1App(
    StarletteAppMixin,
    AsyncOAuth1Mixin[httpx2.Response],
    BaseApp[Coroutine[Any, Any, httpx2.Response]],
):
    client_cls = AsyncOAuth1Client

    async def authorize_access_token(
        self, request: Request, **kwargs: Any
    ) -> dict[str, Any]:
        params = dict(request.query_params)
        state = params.get("oauth_token")
        if not state:
            raise OAuthError(description='Missing "oauth_token" parameter')

        data = await self.framework.get_state_data(request.session, state)
        if not data:
            raise OAuthError(description='Missing "request_token" in temporary data')

        params["request_token"] = data["request_token"]
        params.update(kwargs)
        await self.framework.clear_state_data(request.session, state)
        return await self.fetch_access_token(**params)


class StarletteOAuth2App(
    StarletteAppMixin,
    AsyncOAuth2Mixin[httpx2.Response],
    AsyncOpenIDMixin,
    BaseApp[Coroutine[Any, Any, httpx2.Response]],
):
    client_cls = AsyncOAuth2Client

    async def logout_redirect(
        self,
        request: Request,
        post_logout_redirect_uri: str | URL | None = None,
        id_token_hint: str | None = None,
        **kwargs: Any,
    ) -> RedirectResponse:
        """Create a HTTP Redirect for End Session Endpoint (RP-Initiated Logout).

        :param request: HTTP request instance from Starlette view.
        :param post_logout_redirect_uri: URI to redirect after logout.
        :param id_token_hint: ID Token previously issued to the RP.
        :param kwargs: Extra parameters (state, client_id, logout_hint, ui_locales).
        :return: A HTTP redirect response.
        """
        if isinstance(post_logout_redirect_uri, URL):
            post_logout_redirect_uri = str(post_logout_redirect_uri)
        result = await self.create_logout_url(
            post_logout_redirect_uri=post_logout_redirect_uri,
            id_token_hint=id_token_hint,
            **kwargs,
        )
        if result.get("state"):
            await self.framework.set_state_data(
                request.session,
                result["state"],
                {
                    "flow": "logout",
                    "post_logout_redirect_uri": post_logout_redirect_uri,
                },
            )
        return RedirectResponse(result["url"], status_code=302)

    async def validate_logout_response(self, request: Request) -> dict[str, Any]:
        """Validate the state parameter from the logout callback.

        :param request: HTTP request instance from Starlette view.
        :return: The state data dict.
        :raises OAuthError: If state is missing or invalid.
        """
        state = request.query_params.get("state")
        if not state:
            raise OAuthError(description='Missing "state" parameter')

        state_data = await self.framework.get_state_data(request.session, state)
        if not state_data or state_data.get("flow") != "logout":
            raise OAuthError(description='Invalid "state" parameter')

        await self.framework.clear_state_data(request.session, state)
        state_data.pop("flow")
        return state_data

    async def authorize_access_token(
        self, request: Request, **kwargs: Any
    ) -> OAuth2Token:
        data: Mapping[str, Any]
        if request.scope.get("method", "GET") == "GET":
            data = request.query_params
        else:
            async with request.form() as form:
                data = dict(form)

        error = data.get("error")
        if error:
            description = data.get("error_description")
            uri = data.get("error_uri")
            raise OAuthError(error=error, description=description, uri=uri)

        params = {"code": data.get("code"), "state": data.get("state")}

        state_data = await self.framework.get_state_data(
            request.session, params.get("state")
        )
        params = self._format_state_params(state_data, params)
        await self.framework.clear_state_data(request.session, params.get("state"))

        claims_options = kwargs.pop("claims_options", None)
        claims_cls = kwargs.pop("claims_cls", None)
        leeway = kwargs.pop("leeway", 120)
        token = await self.fetch_access_token(**params, **kwargs)

        if "id_token" in token and "nonce" in state_data:
            userinfo = await self.parse_id_token(
                token,
                nonce=state_data["nonce"],
                claims_options=claims_options,
                claims_cls=claims_cls,
                leeway=leeway,
            )
            token["userinfo"] = userinfo
        return token
