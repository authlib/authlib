from collections.abc import Callable
from typing import Any
from typing import Generic

from authlib.deprecate import call_with_accepted_arguments
from authlib.deprecate import deprecate_missing_arguments

from ..rfc6749._typevars import ClientT
from ..rfc6749._typevars import UserT
from ..rfc6749.errors import InvalidScopeError
from ..rfc6749.models import ClientMixin
from ..rfc6749.requests import OAuth2Request
from ..rfc6749.util import list_to_scope
from ..rfc6749.util import scope_to_list

_ExpiresGenerator = Callable[[Any, str], int] | int


class BearerTokenGenerator(Generic[ClientT, UserT]):
    """Bearer token generator which can create the payload for token response
    by OAuth 2 server. A typical token response would be:

    .. code-block:: http

        HTTP/1.1 200 OK
        Content-Type: application/json;charset=UTF-8
        Cache-Control: no-store
        Pragma: no-cache

        {
            "access_token":"mF_9.B5f-4.1JqM",
            "token_type":"Bearer",
            "expires_in":3600,
            "refresh_token":"tGzv3JOkF0XG5Qx2TlKWIA"
        }

    :param access_token_generator: a function that returns the access token.
        It receives ``client``, ``grant_type``, ``user``, ``scope``,
        ``expires_in``, the lifetime of the token in seconds, and ``request``,
        the current request.
    :param refresh_token_generator: a function that returns the refresh token.
        It receives ``client``, ``grant_type``, ``user``, ``scope`` and
        ``request``.
    :param expires_generator: the lifetime of the access tokens, as a number of
        seconds or a function that receives ``client`` and ``grant_type``.
    """

    TOKEN_TYPE = "Bearer"
    #: default expires_in value
    DEFAULT_EXPIRES_IN: int = 3600
    #: default expires_in value differentiate by grant_type
    GRANT_TYPES_EXPIRES_IN: dict[str, int] = {
        "authorization_code": 864000,
        "implicit": 3600,
        "password": 864000,
        "client_credentials": 864000,
    }

    def __init__(
        self,
        access_token_generator: Callable[..., str],
        refresh_token_generator: Callable[..., str] | None = None,
        expires_generator: _ExpiresGenerator | None = None,
    ):
        self.access_token_generator = access_token_generator
        self.refresh_token_generator = refresh_token_generator
        self.expires_generator = expires_generator
        deprecate_missing_arguments(
            "access token generator", access_token_generator, ["expires_in", "request"]
        )
        deprecate_missing_arguments(
            "refresh token generator", refresh_token_generator, ["request"]
        )
        deprecate_missing_arguments("method", self.generate, ["request"])

    def _get_expires_in(self, client: ClientT, grant_type: str) -> int:
        if self.expires_generator is None:
            expires_in = self.GRANT_TYPES_EXPIRES_IN.get(
                grant_type, self.DEFAULT_EXPIRES_IN
            )
        elif isinstance(self.expires_generator, int):
            expires_in = self.expires_generator
        elif callable(self.expires_generator):
            expires_in = self.expires_generator(client, grant_type)
        else:
            expires_in = self.DEFAULT_EXPIRES_IN
        return expires_in

    @staticmethod
    def get_allowed_scope(client: ClientMixin, scope: str | None) -> str | None:
        """Remove the scopes that the client may not use.

        The scopes that ``client.get_allowed_scope()`` does not return are
        removed. No scope is added. The grant gives the default scope of a
        request without scope, per :rfc:`6749#section-3.3`. An empty scope stays
        empty.

        :param client: the client making the request
        :param scope: the scope resolved by the grant
        :return: the allowed scope string
        :raises InvalidScopeError: if client.get_allowed_scope returns None
        """
        if scope is None:
            return None

        scopes = scope_to_list(scope)
        if not scopes:
            return ""

        allowed = client.get_allowed_scope(scope)
        if allowed is None:
            raise InvalidScopeError()

        allowed = scope_to_list(allowed)
        return list_to_scope([s for s in scopes if s in allowed])

    def generate(
        self,
        grant_type: str,
        client: ClientT,
        user: UserT | None = None,
        scope: str | None = None,
        expires_in: int | None = None,
        include_refresh_token: bool = True,
        request: OAuth2Request[ClientT, UserT] | None = None,
    ) -> dict[str, Any]:
        """Generate a bearer token for OAuth 2.0 authorization token endpoint.

        :param client: the client that making the request.
        :param grant_type: current requested grant_type.
        :param user: current authorized user.
        :param expires_in: if provided, use this value as expires_in.
        :param scope: granted scope, already resolved by the grant.
        :param include_refresh_token: should refresh_token be included.
        :param request: the current request.
        :return: Token dict
        """
        scope = self.get_allowed_scope(client, scope)
        if expires_in is None:
            expires_in = self._get_expires_in(client, grant_type)

        access_token = call_with_accepted_arguments(
            self.access_token_generator,
            ["expires_in", "request"],
            client=client,
            grant_type=grant_type,
            user=user,
            scope=scope,
            expires_in=expires_in,
            request=request,
        )
        token: dict[str, Any] = {
            "token_type": self.TOKEN_TYPE,
            "access_token": access_token,
        }
        if expires_in:
            token["expires_in"] = expires_in
        if include_refresh_token and self.refresh_token_generator:
            token["refresh_token"] = call_with_accepted_arguments(
                self.refresh_token_generator,
                ["request"],
                client=client,
                grant_type=grant_type,
                user=user,
                scope=scope,
                request=request,
            )
        if scope:
            token["scope"] = scope
        return token

    def __call__(
        self,
        grant_type: str,
        client: ClientT,
        user: UserT | None = None,
        scope: str | None = None,
        expires_in: int | None = None,
        include_refresh_token: bool = True,
        request: OAuth2Request[ClientT, UserT] | None = None,
    ) -> dict[str, Any]:
        """Generate a bearer token. See :meth:`generate`."""
        return call_with_accepted_arguments(
            self.generate,
            ["request"],
            grant_type=grant_type,
            client=client,
            user=user,
            scope=scope,
            expires_in=expires_in,
            include_refresh_token=include_refresh_token,
            request=request,
        )
