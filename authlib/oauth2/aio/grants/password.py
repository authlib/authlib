"""Asynchronous resource owner password credentials grant."""

import logging
from typing import ClassVar

from authlib.oauth2.rfc6749._typevars import ClientT
from authlib.oauth2.rfc6749._typevars import UserT
from authlib.oauth2.rfc6749.errors import InvalidGrantError
from authlib.oauth2.rfc6749.errors import InvalidRequestError
from authlib.oauth2.rfc6749.errors import UnauthorizedClientError
from authlib.oauth2.rfc6749.responses import JsonResponse

from .._utils import maybe_await
from .base import BaseGrant
from .base import TokenEndpointMixin

log = logging.getLogger(__name__)


class ResourceOwnerPasswordCredentialsGrant(
    BaseGrant[ClientT, UserT],
    TokenEndpointMixin[ClientT, UserT],
):
    GRANT_TYPE: ClassVar[str] = "password"

    async def validate_token_request(self) -> None:
        client = await self.authenticate_token_endpoint_client()
        log.debug("Validate token request of %r", client)

        if not await maybe_await(client.check_grant_type(self.GRANT_TYPE)):
            raise UnauthorizedClientError(
                f"The client is not authorized to use 'grant_type={self.GRANT_TYPE}'"
            )

        params = self.request.form
        if "username" not in params:
            raise InvalidRequestError("Missing 'username' in request.")
        if "password" not in params:
            raise InvalidRequestError("Missing 'password' in request.")

        log.debug("Authenticate user of %r", params["username"])
        user = await maybe_await(
            self.authenticate_user(params["username"], params["password"])
        )
        if not user:
            raise InvalidGrantError("Invalid 'username' or 'password' in request.")
        self.request.client = client
        self.request.user = user
        await self.validate_requested_scope()
        self.request.scope = await self.resolve_scope(self.request.payload.scope)

    async def create_token_response(self) -> JsonResponse:
        user = self.request.user
        client = self.client
        scope = self.request.scope
        token = await self.generate_token(
            user=user,
            scope=scope,
            include_refresh_token=bool(
                await maybe_await(client.check_grant_type("refresh_token"))
            ),
        )
        log.debug("Issue token %r to %r", token, client)
        await self.save_token(token)
        return JsonResponse(token, headers=self.TOKEN_RESPONSE_HEADER)

    async def authenticate_user(self, username: str, password: str) -> UserT | None:
        raise NotImplementedError()
