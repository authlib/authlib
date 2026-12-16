from collections.abc import Callable
from collections.abc import Coroutine
from collections.abc import Mapping
from typing import Any
from typing import ClassVar
from typing import cast

from authlib.common.errors import AuthlibBaseError
from authlib.oauth2.auth import TokenAuth
from authlib.oauth2.rfc6749 import OAuth2Token
from authlib.oauth2.rfc7521 import AssertionClient as _AssertionClient
from authlib.oauth2.rfc7523 import JWTBearerGrant

from ..base_client import OAuthError
from ._compat import httpx2
from .oauth2_client import OAuth2Auth
from .utils import extract_client_kwargs

USE_CLIENT_DEFAULT = httpx2.USE_CLIENT_DEFAULT
Response = httpx2.Response

__all__ = ["AsyncAssertionClient"]


class AsyncAssertionClient(
    _AssertionClient[Coroutine[Any, Any, OAuth2Token]], httpx2.AsyncClient
):
    token_auth_class: ClassVar[type[TokenAuth] | None] = OAuth2Auth
    oauth_error_class: ClassVar[type[AuthlibBaseError]] = OAuthError
    JWT_BEARER_GRANT_TYPE: ClassVar[str | None] = JWTBearerGrant.GRANT_TYPE
    ASSERTION_METHODS: ClassVar[dict[Any, Callable[..., str | bytes]]] = {
        JWT_BEARER_GRANT_TYPE: JWTBearerGrant.sign,
    }
    DEFAULT_GRANT_TYPE: ClassVar[str | None] = JWT_BEARER_GRANT_TYPE

    def __init__(
        self,
        token_endpoint: str,
        issuer: str,
        subject: str | None,
        audience: str | list[str] | None = None,
        grant_type: str | None = None,
        claims: dict[str, Any] | None = None,
        token_placement: str = "header",
        scope: str | None = None,
        client_id: str | None = None,
        access_token_params: Mapping[str, Any] | None = None,
        **kwargs: Any,
    ):
        client_kwargs = extract_client_kwargs(kwargs)
        super(_AssertionClient, self).__init__(**client_kwargs)

        _AssertionClient.__init__(
            self,
            session=None,
            token_endpoint=token_endpoint,
            issuer=issuer,
            subject=subject,
            audience=audience,
            grant_type=grant_type,
            claims=claims,
            token_placement=token_placement,
            scope=scope,
            client_id=client_id,
            access_token_params=access_token_params,
            **kwargs,
        )

    async def request(
        self,
        method: str,
        url: httpx2.URL | str,
        withhold_token: bool = False,
        auth: Any = USE_CLIENT_DEFAULT,
        **kwargs: Any,
    ) -> Response:
        """Send request with auto refresh token feature."""
        if not withhold_token and auth is USE_CLIENT_DEFAULT:
            if not self.token or self.token.is_expired():
                await self.refresh_token()

            auth = cast(Any, self.token_auth)
        return await super().request(method, url, auth=auth, **kwargs)

    async def _refresh_token(self, data: dict[str, Any]) -> OAuth2Token:
        resp = await self.request(
            "POST", self.token_endpoint, data=data, withhold_token=True
        )

        return self.parse_response_token(resp)


class AssertionClient(_AssertionClient[OAuth2Token], httpx2.Client):
    token_auth_class: ClassVar[type[TokenAuth] | None] = OAuth2Auth
    oauth_error_class: ClassVar[type[AuthlibBaseError]] = OAuthError
    JWT_BEARER_GRANT_TYPE: ClassVar[str | None] = JWTBearerGrant.GRANT_TYPE
    ASSERTION_METHODS: ClassVar[dict[Any, Callable[..., str | bytes]]] = {
        JWT_BEARER_GRANT_TYPE: JWTBearerGrant.sign,
    }
    DEFAULT_GRANT_TYPE: ClassVar[str | None] = JWT_BEARER_GRANT_TYPE

    def __init__(
        self,
        token_endpoint: str,
        issuer: str,
        subject: str | None,
        audience: str | list[str] | None = None,
        grant_type: str | None = None,
        claims: dict[str, Any] | None = None,
        token_placement: str = "header",
        scope: str | None = None,
        client_id: str | None = None,
        access_token_params: Mapping[str, Any] | None = None,
        **kwargs: Any,
    ):
        client_kwargs = extract_client_kwargs(kwargs)
        super(_AssertionClient, self).__init__(**client_kwargs)

        _AssertionClient.__init__(
            self,
            session=self,
            token_endpoint=token_endpoint,
            issuer=issuer,
            subject=subject,
            audience=audience,
            grant_type=grant_type,
            claims=claims,
            token_placement=token_placement,
            scope=scope,
            client_id=client_id,
            access_token_params=access_token_params,
            **kwargs,
        )

    def request(
        self,
        method: str,
        url: httpx2.URL | str,
        withhold_token: bool = False,
        auth: Any = USE_CLIENT_DEFAULT,
        **kwargs: Any,
    ) -> Response:
        """Send request with auto refresh token feature."""
        if not withhold_token and auth is USE_CLIENT_DEFAULT:
            if not self.token or self.token.is_expired():
                self.refresh_token()

            auth = cast(Any, self.token_auth)
        return super().request(method, url, auth=auth, **kwargs)
