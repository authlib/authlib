"""Asynchronous client credentials grant."""

import logging
from typing import ClassVar

from authlib.oauth2.rfc6749._typevars import ClientT
from authlib.oauth2.rfc6749._typevars import UserT
from authlib.oauth2.rfc6749.errors import UnauthorizedClientError
from authlib.oauth2.rfc6749.responses import JsonResponse

from .._utils import maybe_await
from .base import BaseGrant
from .base import TokenEndpointMixin

log = logging.getLogger(__name__)


class ClientCredentialsGrant(
    BaseGrant[ClientT, UserT],
    TokenEndpointMixin[ClientT, UserT],
):
    GRANT_TYPE: ClassVar[str] = "client_credentials"

    async def validate_token_request(self) -> None:
        client = await self.authenticate_token_endpoint_client()
        log.debug("Validate token request of %r", client)

        if not await maybe_await(client.check_grant_type(self.GRANT_TYPE)):
            raise UnauthorizedClientError(
                f"The client is not authorized to use 'grant_type={self.GRANT_TYPE}'"
            )

        self.request.client = client
        await self.validate_requested_scope()
        self.request.scope = await self.resolve_scope(self.request.payload.scope)

    async def create_token_response(self) -> JsonResponse:
        token = await self.generate_token(
            scope=self.request.scope, include_refresh_token=False
        )
        log.debug("Issue token %r to %r", token, self.client)
        await self.save_token(token)
        return JsonResponse(token, headers=self.TOKEN_RESPONSE_HEADER)
