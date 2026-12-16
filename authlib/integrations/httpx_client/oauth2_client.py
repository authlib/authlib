# ruff: noqa: I001
# The import order below is intentional: httpx compatibility must be loaded
# before anyio so import errors refer to httpx.
import inspect
from collections.abc import AsyncGenerator
from collections.abc import Awaitable
from collections.abc import Callable
from collections.abc import Coroutine
from collections.abc import Generator
from collections.abc import Iterable
from collections.abc import MutableMapping
from collections.abc import Mapping
from contextlib import AbstractContextManager
from contextlib import asynccontextmanager
from typing import Any
from typing import ClassVar
from typing import cast
from typing import NoReturn

from ._compat import httpx2
from anyio import Lock  # Import after httpx so import errors refer to httpx

from authlib.common._typing import URLObject
from authlib.common.errors import AuthlibBaseError
from authlib.oauth2.auth import ClientAuth
from authlib.oauth2.auth import TokenAuth
from authlib.oauth2.client import OAuth2Client as _OAuth2Client
from authlib.oauth2.client import _AuthMethod
from authlib.oauth2.client import _form_data
from authlib.oauth2.client import _Scope
from authlib.oauth2.rfc6749 import OAuth2Token

from ..base_client import InvalidTokenError
from ..base_client import MissingTokenError
from ..base_client import OAuthError
from ..base_client import UnsupportedTokenTypeError
from .utils import HTTPX_CLIENT_KWARGS
from .utils import build_request

USE_CLIENT_DEFAULT = httpx2.USE_CLIENT_DEFAULT
Auth = httpx2.Auth
Request = httpx2.Request
Response = httpx2.Response

__all__ = [
    "OAuth2Auth",
    "OAuth2ClientAuth",
    "AsyncOAuth2Client",
    "OAuth2Client",
]


class OAuth2Auth(Auth, TokenAuth):
    """Sign requests for OAuth 2.0, currently only bearer token is supported."""

    requires_request_body = True

    def auth_flow(self, request: Request) -> Generator[Request, Response, None]:
        try:
            url, headers, body = self.prepare(
                str(request.url), request.headers, request.content
            )
            headers["Content-Length"] = str(len(body))
            yield build_request(
                url=url, headers=headers, body=body, initial_request=request
            )
        except KeyError as error:
            description = f"Unsupported token_type: {str(error)}"
            raise UnsupportedTokenTypeError(description=description) from error


class OAuth2ClientAuth(Auth, ClientAuth):
    requires_request_body = True

    def auth_flow(self, request: Request) -> Generator[Request, Response, None]:
        url, headers, body = self.prepare(
            request.method, str(request.url), request.headers, request.content
        )
        headers["Content-Length"] = str(len(body))
        yield build_request(
            url=url, headers=headers, body=body, initial_request=request
        )


class AsyncOAuth2Client(
    _OAuth2Client[Coroutine[Any, Any, OAuth2Token], Coroutine[Any, Any, Response]],
    httpx2.AsyncClient,
):
    SESSION_REQUEST_PARAMS: ClassVar[Iterable[str]] = HTTPX_CLIENT_KWARGS

    client_auth_class: ClassVar[type[ClientAuth]] = OAuth2ClientAuth
    token_auth_class: ClassVar[type[TokenAuth]] = OAuth2Auth
    oauth_error_class: ClassVar[type[AuthlibBaseError]] = OAuthError

    def __init__(
        self,
        client_id: str | None = None,
        client_secret: Any = None,
        token_endpoint_auth_method: _AuthMethod | None = None,
        revocation_endpoint_auth_method: _AuthMethod | None = None,
        scope: _Scope | None = None,
        redirect_uri: str | URLObject | None = None,
        token: Mapping[str, Any] | None = None,
        token_placement: str = "header",
        update_token: Callable[..., Awaitable[object]] | None = None,
        leeway: int = 60,
        *,
        state: str | None = None,
        code_challenge_method: str | None = None,
        access_token_params: Mapping[str, Any] | None = None,
        encode_client_credentials: bool = True,
        **kwargs: Any,
    ):
        # extract httpx2.Client kwargs
        client_kwargs = self._extract_session_request_params(kwargs)
        super(_OAuth2Client, self).__init__(**client_kwargs)

        # We use a Lock to synchronize coroutines to prevent
        # multiple concurrent attempts to refresh the same token
        self._token_refresh_lock = Lock()

        _OAuth2Client.__init__(
            self,
            session=None,
            client_id=client_id,
            client_secret=client_secret,
            token_endpoint_auth_method=token_endpoint_auth_method,
            revocation_endpoint_auth_method=revocation_endpoint_auth_method,
            scope=scope,
            redirect_uri=redirect_uri,
            token=token,
            token_placement=token_placement,
            update_token=update_token,
            leeway=leeway,
            state=state,
            code_challenge_method=code_challenge_method,
            access_token_params=access_token_params,
            encode_client_credentials=encode_client_credentials,
            **kwargs,
        )

    async def _ensure_initial_token(self) -> None:
        """Fetch a missing client-credentials token, once per client."""
        if self.token:
            return
        token_endpoint = self.metadata.get("token_endpoint")
        if (
            self.metadata.get("grant_type") != "client_credentials"
            or not token_endpoint
        ):
            raise MissingTokenError()
        async with self._token_refresh_lock:
            if not self.token:
                await self.fetch_token(token_endpoint, grant_type="client_credentials")

    async def request(
        self,
        method: str,
        url: httpx2.URL | str,
        withhold_token: bool = False,
        auth: Any = USE_CLIENT_DEFAULT,
        **kwargs: Any,
    ) -> Response:
        if not withhold_token and auth is USE_CLIENT_DEFAULT:
            await self._ensure_initial_token()
            await self.ensure_active_token(self.token)
            auth = cast(Any, self.token_auth)

        return await super().request(method, url, auth=auth, **kwargs)

    @asynccontextmanager
    async def stream(
        self,
        method: str,
        url: httpx2.URL | str,
        withhold_token: bool = False,
        auth: Any = USE_CLIENT_DEFAULT,
        **kwargs: Any,
    ) -> AsyncGenerator[Response]:
        if not withhold_token and auth is USE_CLIENT_DEFAULT:
            await self._ensure_initial_token()
            await self.ensure_active_token(self.token)
            auth = cast(Any, self.token_auth)

        async with super().stream(method, url, auth=auth, **kwargs) as resp:
            yield resp

    async def ensure_active_token(self, token: OAuth2Token | None = None) -> bool:
        async with self._token_refresh_lock:
            token = self.token or token
            if not token:
                raise MissingTokenError()

            if not token.is_expired(leeway=self.leeway):
                return True

            refresh_token = token.get("refresh_token")
            url = self.metadata.get("token_endpoint")
            if refresh_token and url:
                await self.refresh_token(url, refresh_token=refresh_token)
                return True

            if self.metadata.get("grant_type") != "client_credentials":
                raise InvalidTokenError()

            access_token = token["access_token"]
            new_token = await self.fetch_token(url, grant_type="client_credentials")
            if self.update_token:
                await self.update_token(new_token, access_token=access_token)

            return True

    async def fetch_token(
        self,
        url: str | URLObject | None = None,
        body: str = "",
        method: str = "POST",
        headers: MutableMapping[str, str] | None = None,
        auth: Any = None,
        grant_type: str | None = None,
        state: str | None = None,
        **kwargs: Any,
    ) -> OAuth2Token:
        """Fetch an access token, as :meth:`OAuth2Client.fetch_token` does.

        :param url: Token endpoint URL.
        :param body: Optional application/x-www-form-urlencoded body.
        :param method: The HTTP method used to make the request.
        :param headers: Dict to default request headers with.
        :param auth: An auth tuple or method as accepted by httpx.
        :param grant_type: Use specified grant_type to fetch token.
        :param state: The state of the authorization request.
        :param kwargs: Extra parameters to include in the token request.
        """
        token = cast(
            OAuth2Token | Coroutine[Any, Any, OAuth2Token],
            super().fetch_token(
                url, body, method, headers, auth, grant_type, state, **kwargs
            ),
        )
        if inspect.isawaitable(token):
            token = await token

        return token

    async def _fetch_token(
        self,
        url: str,
        body: str = "",
        headers: MutableMapping[str, str] | None = None,
        auth: Any = USE_CLIENT_DEFAULT,
        method: str = "POST",
        **kwargs: Any,
    ) -> OAuth2Token:
        if method.upper() == "POST":
            resp = await self.post(
                url, data=_form_data(body), headers=headers, auth=auth, **kwargs
            )
        else:
            if "?" in url:
                url = "&".join([url, body])
            else:
                url = "?".join([url, body])
            resp = await self.get(url, headers=headers, auth=auth, **kwargs)

        for hook in self.compliance_hook["access_token_response"]:
            resp = hook(resp)

        return self.parse_response_token(resp)

    async def _refresh_token(
        self,
        url: str,
        refresh_token: str | None = None,
        body: str = "",
        headers: MutableMapping[str, str] | None = None,
        auth: Any = USE_CLIENT_DEFAULT,
        **kwargs: Any,
    ) -> OAuth2Token:
        resp = await self.post(
            url, data=_form_data(body), headers=headers, auth=auth, **kwargs
        )

        for hook in self.compliance_hook["refresh_token_response"]:
            resp = hook(resp)

        token = self.parse_response_token(resp)
        if "refresh_token" not in token:
            cast(OAuth2Token, self.token)["refresh_token"] = refresh_token

        if self.update_token:
            await self.update_token(self.token, refresh_token=refresh_token)

        return cast(OAuth2Token, self.token)

    def _http_post(
        self,
        url: str,
        body: str = "",
        auth: Any = USE_CLIENT_DEFAULT,
        headers: MutableMapping[str, str] | None = None,
        **kwargs: Any,
    ) -> Coroutine[Any, Any, Response]:
        return self.post(
            url, data=_form_data(body), headers=headers, auth=auth, **kwargs
        )


class OAuth2Client(_OAuth2Client[OAuth2Token, Response], httpx2.Client):
    SESSION_REQUEST_PARAMS: ClassVar[Iterable[str]] = HTTPX_CLIENT_KWARGS

    client_auth_class: ClassVar[type[ClientAuth]] = OAuth2ClientAuth
    token_auth_class: ClassVar[type[TokenAuth]] = OAuth2Auth
    oauth_error_class: ClassVar[type[AuthlibBaseError]] = OAuthError

    def __init__(
        self,
        client_id: str | None = None,
        client_secret: Any = None,
        token_endpoint_auth_method: _AuthMethod | None = None,
        revocation_endpoint_auth_method: _AuthMethod | None = None,
        scope: _Scope | None = None,
        redirect_uri: str | URLObject | None = None,
        token: Mapping[str, Any] | None = None,
        token_placement: str = "header",
        update_token: Callable[..., object] | None = None,
        *,
        leeway: int = 60,
        state: str | None = None,
        code_challenge_method: str | None = None,
        access_token_params: Mapping[str, Any] | None = None,
        encode_client_credentials: bool = True,
        **kwargs: Any,
    ):
        # extract httpx2.Client kwargs
        client_kwargs = self._extract_session_request_params(kwargs)
        super(_OAuth2Client, self).__init__(**client_kwargs)

        _OAuth2Client.__init__(
            self,
            session=self,
            client_id=client_id,
            client_secret=client_secret,
            token_endpoint_auth_method=token_endpoint_auth_method,
            revocation_endpoint_auth_method=revocation_endpoint_auth_method,
            scope=scope,
            redirect_uri=redirect_uri,
            token=token,
            token_placement=token_placement,
            update_token=update_token,
            leeway=leeway,
            state=state,
            code_challenge_method=code_challenge_method,
            access_token_params=access_token_params,
            encode_client_credentials=encode_client_credentials,
            **kwargs,
        )

    @staticmethod
    def handle_error(error_type: str, error_description: str) -> NoReturn:
        raise OAuthError(error_type, error_description)

    def _ensure_initial_token(self) -> None:
        """Fetch a missing token for a configured client-credentials grant."""
        if self.token:
            return
        token_endpoint = self.metadata.get("token_endpoint")
        if (
            self.metadata.get("grant_type") != "client_credentials"
            or not token_endpoint
        ):
            raise MissingTokenError()
        self.fetch_token(token_endpoint, grant_type="client_credentials")

    def request(
        self,
        method: str,
        url: httpx2.URL | str,
        withhold_token: bool = False,
        auth: Any = USE_CLIENT_DEFAULT,
        **kwargs: Any,
    ) -> Response:
        if not withhold_token and auth is USE_CLIENT_DEFAULT:
            self._ensure_initial_token()
            if not self.ensure_active_token(self.token):
                raise InvalidTokenError()
            auth = cast(Any, self.token_auth)

        return super().request(method, url, auth=auth, **kwargs)

    def stream(  # ty: ignore[incompatible-method-override]
        self,
        method: str,
        url: httpx2.URL | str,
        withhold_token: bool = False,
        auth: Any = USE_CLIENT_DEFAULT,
        **kwargs: Any,
    ) -> AbstractContextManager[Response]:
        if not withhold_token and auth is USE_CLIENT_DEFAULT:
            self._ensure_initial_token()
            if not self.ensure_active_token(self.token):
                raise InvalidTokenError()
            auth = cast(Any, self.token_auth)

        return super().stream(method, url, auth=auth, **kwargs)
