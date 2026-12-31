"""Asynchronous refresh token grant."""

import logging
from typing import Any
from typing import ClassVar
from typing import Generic

from authlib.oauth2.rfc6749._typevars import ClientT
from authlib.oauth2.rfc6749._typevars import TokenT
from authlib.oauth2.rfc6749._typevars import UserT
from authlib.oauth2.rfc6749.errors import InvalidGrantError
from authlib.oauth2.rfc6749.errors import InvalidRequestError
from authlib.oauth2.rfc6749.errors import InvalidScopeError
from authlib.oauth2.rfc6749.errors import UnauthorizedClientError
from authlib.oauth2.rfc6749.responses import JsonResponse
from authlib.oauth2.rfc6749.util import scope_to_list

from .._utils import maybe_await
from .base import BaseGrant
from .base import TokenEndpointMixin

log = logging.getLogger(__name__)


class RefreshTokenGrant(
    BaseGrant[ClientT, UserT],
    TokenEndpointMixin[ClientT, UserT],
    Generic[ClientT, UserT, TokenT],
):
    GRANT_TYPE: ClassVar[str] = "refresh_token"
    INCLUDE_NEW_REFRESH_TOKEN: bool = False

    async def _validate_request_client(self) -> ClientT:
        client = await self.authenticate_token_endpoint_client()
        log.debug("Validate token request of %r", client)

        if not await maybe_await(client.check_grant_type(self.GRANT_TYPE)):
            raise UnauthorizedClientError(
                f"The client is not authorized to use 'grant_type={self.GRANT_TYPE}'"
            )

        return client

    async def _validate_request_token(self, client: ClientT) -> TokenT:
        refresh_token = self.request.form.get("refresh_token")
        if refresh_token is None:
            raise InvalidRequestError("Missing 'refresh_token' in request.")

        token = await maybe_await(self.authenticate_refresh_token(refresh_token))
        if not token:
            await maybe_await(self.revoke_refresh_token_tokens(refresh_token, client))
            raise InvalidGrantError()

        if not await maybe_await(token.check_client(client)):
            raise InvalidGrantError()

        return token

    async def _validate_token_scope(self, token: TokenT) -> None:
        scope = self.request.payload.scope
        if not scope:
            return

        original_scope = await maybe_await(token.get_scope())
        if not original_scope:
            raise InvalidScopeError()

        original_scopes = set(scope_to_list(original_scope))
        if not original_scopes.issuperset(set(scope_to_list(scope))):
            raise InvalidScopeError()

    async def validate_token_request(self) -> None:
        client = await self._validate_request_client()
        self.request.client = client
        refresh_token = await self._validate_request_token(client)
        await self._validate_token_scope(refresh_token)
        self.request.refresh_token = refresh_token

    async def create_token_response(self) -> JsonResponse:
        refresh_token = self.request.refresh_token
        user = await maybe_await(self.authenticate_user(refresh_token))
        if not user:
            raise InvalidRequestError("There is no 'user' for this token.")

        client = self.request.client
        token = await self.issue_token(user, refresh_token)
        log.debug("Issue token %r to %r", token, client)

        self.request.user = user
        await self.save_token(token)
        try:
            await maybe_await(self.revoke_old_credential(refresh_token))
        except InvalidGrantError:
            await maybe_await(
                self.revoke_refresh_token_tokens(
                    self.request.form["refresh_token"], client
                )
            )
            raise
        return JsonResponse(token, headers=self.TOKEN_RESPONSE_HEADER)

    async def issue_token(self, user: UserT, refresh_token: TokenT) -> dict[str, Any]:
        scope = self.request.payload.scope
        if not scope:
            scope = await maybe_await(refresh_token.get_scope())

        return await self.generate_token(
            user=user,
            scope=scope,
            include_refresh_token=self.INCLUDE_NEW_REFRESH_TOKEN,
        )

    async def authenticate_refresh_token(self, refresh_token: str) -> TokenT | None:
        raise NotImplementedError()

    async def authenticate_user(self, refresh_token: TokenT) -> UserT | None:
        raise NotImplementedError()

    async def revoke_old_credential(self, refresh_token: TokenT) -> None:
        raise NotImplementedError()

    async def revoke_refresh_token_tokens(
        self, refresh_token: str, client: ClientT
    ) -> None:
        """Revoke tokens issued with a reused refresh token."""
