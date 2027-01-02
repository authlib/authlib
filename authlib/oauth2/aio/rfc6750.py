"""Asynchronous Bearer token helpers (:rfc:`6750`)."""

from collections.abc import Callable
from collections.abc import Collection
from typing import Any
from typing import Generic

from authlib.oauth2.rfc6749._typevars import ClientT
from authlib.oauth2.rfc6749._typevars import TokenT
from authlib.oauth2.rfc6749._typevars import UserT
from authlib.oauth2.rfc6749.errors import InvalidScopeError
from authlib.oauth2.rfc6749.models import ClientMixin
from authlib.oauth2.rfc6749.requests import OAuth2Request
from authlib.oauth2.rfc6749.resource_protector import _ResourceRequest
from authlib.oauth2.rfc6749.util import list_to_scope
from authlib.oauth2.rfc6749.util import scope_to_list
from authlib.oauth2.rfc6750.errors import InsufficientScopeError
from authlib.oauth2.rfc6750.errors import InvalidTokenError
from authlib.oauth2.rfc6750.token import BearerTokenGenerator as _SyncGenerator

from ._utils import call_with_accepted_arguments
from ._utils import maybe_await
from .resource_protector import TokenValidator

_ExpiresGenerator = Callable[[Any, str], Any] | int


class BearerTokenValidator(TokenValidator[TokenT], Generic[TokenT]):
    TOKEN_TYPE = "bearer"

    async def validate_token(
        self,
        token: TokenT | None,
        scopes: Collection[str] | None,
        request: _ResourceRequest,
        **kwargs: Any,
    ) -> None:
        if not token:
            raise InvalidTokenError(
                realm=self.realm, extra_attributes=self.extra_attributes
            )
        if await maybe_await(token.is_expired()):
            raise InvalidTokenError(
                realm=self.realm, extra_attributes=self.extra_attributes
            )
        if await maybe_await(token.is_revoked()):
            raise InvalidTokenError(
                realm=self.realm, extra_attributes=self.extra_attributes
            )
        token_scope = await maybe_await(token.get_scope())
        if self.scope_insufficient(token_scope, scopes):
            raise InsufficientScopeError(
                realm=self.realm, extra_attributes=self.extra_attributes
            )


class BearerTokenGenerator(Generic[ClientT, UserT]):
    """Asynchronous Bearer token generator.

    Generator functions may be synchronous or coroutine functions.
    """

    DEFAULT_EXPIRES_IN = _SyncGenerator.DEFAULT_EXPIRES_IN
    GRANT_TYPES_EXPIRES_IN = dict(_SyncGenerator.GRANT_TYPES_EXPIRES_IN)

    def __init__(
        self,
        access_token_generator: Callable[..., Any],
        refresh_token_generator: Callable[..., Any] | None = None,
        expires_generator: _ExpiresGenerator | None = None,
    ):
        self.access_token_generator = access_token_generator
        self.refresh_token_generator = refresh_token_generator
        self.expires_generator = expires_generator

    async def _get_expires_in(self, client: ClientT, grant_type: str) -> int:
        if self.expires_generator is None:
            return self.GRANT_TYPES_EXPIRES_IN.get(grant_type, self.DEFAULT_EXPIRES_IN)
        if isinstance(self.expires_generator, int):
            return self.expires_generator
        if callable(self.expires_generator):
            return await maybe_await(self.expires_generator(client, grant_type))
        return self.DEFAULT_EXPIRES_IN

    @staticmethod
    async def get_allowed_scope(client: ClientMixin, scope: str | None) -> str | None:
        if scope is None:
            return None

        scopes = scope_to_list(scope)
        if not scopes:
            return ""

        allowed = await maybe_await(client.get_allowed_scope(scope))
        if allowed is None:
            raise InvalidScopeError()

        allowed_scopes = scope_to_list(allowed)
        return list_to_scope([s for s in scopes if s in allowed_scopes])

    async def generate(
        self,
        grant_type: str,
        client: ClientT,
        user: UserT | None = None,
        scope: str | None = None,
        expires_in: int | None = None,
        include_refresh_token: bool = True,
        request: OAuth2Request[ClientT, UserT] | None = None,
    ) -> dict[str, Any]:
        scope = await self.get_allowed_scope(client, scope)
        if expires_in is None:
            expires_in = await self._get_expires_in(client, grant_type)

        access_token = await call_with_accepted_arguments(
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
            "token_type": "Bearer",
            "access_token": access_token,
        }
        if expires_in:
            token["expires_in"] = expires_in
        if include_refresh_token and self.refresh_token_generator:
            token["refresh_token"] = await call_with_accepted_arguments(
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

    async def __call__(
        self,
        grant_type: str,
        client: ClientT,
        user: UserT | None = None,
        scope: str | None = None,
        expires_in: int | None = None,
        include_refresh_token: bool = True,
        request: OAuth2Request[ClientT, UserT] | None = None,
    ) -> dict[str, Any]:
        return await self.generate(
            grant_type=grant_type,
            client=client,
            user=user,
            scope=scope,
            expires_in=expires_in,
            include_refresh_token=include_refresh_token,
            request=request,
        )
