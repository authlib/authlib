"""Asynchronous implicit grant."""

import logging
from typing import ClassVar

from authlib.oauth2.rfc6749._typevars import ClientT
from authlib.oauth2.rfc6749._typevars import UserT
from authlib.oauth2.rfc6749.errors import AccessDeniedError
from authlib.oauth2.rfc6749.errors import OAuth2Error
from authlib.oauth2.rfc6749.errors import UnauthorizedClientError
from authlib.oauth2.rfc6749.responses import AuthorizationResponse

from .._utils import maybe_await
from .base import AuthorizationEndpointMixin
from .base import BaseGrant

log = logging.getLogger(__name__)


class ImplicitGrant(
    BaseGrant[ClientT, UserT],
    AuthorizationEndpointMixin[ClientT, UserT],
):
    TOKEN_ENDPOINT_AUTH_METHODS: list[str] = ["none"]
    RESPONSE_TYPES: ClassVar[set[str]] = {"token"}
    GRANT_TYPE: ClassVar[str] = "implicit"
    ERROR_RESPONSE_FRAGMENT: ClassVar[bool] = True
    RESPONSE_MODE: ClassVar[str] = "fragment"

    async def validate_authorization_request(self) -> str:
        client = await maybe_await(self.query_authorization_client())
        log.debug("Validate authorization request of %r", client)

        redirect_uri = self.validate_authorization_redirect_uri(self.request, client)

        response_type = self.request.payload.response_type
        assert response_type is not None
        if not await maybe_await(client.check_response_type(response_type)):
            raise UnauthorizedClientError(
                f"The client is not authorized to use 'response_type={response_type}'",
                redirect_uri=redirect_uri,
                redirect_fragment=True,
            )

        try:
            self.request.client = client
            await self.validate_requested_scope()
            self.request.scope = await self.resolve_scope(self.request.payload.scope)
        except OAuth2Error as error:
            error.redirect_uri = redirect_uri
            error.redirect_fragment = True
            raise error
        return redirect_uri

    async def create_authorization_response(
        self, redirect_uri: str, grant_user: UserT | None
    ) -> AuthorizationResponse:
        if not grant_user:
            raise AccessDeniedError(redirect_uri=redirect_uri, redirect_fragment=True)

        self.request.user = grant_user
        token = await self.generate_token(
            user=grant_user,
            scope=self.request.scope,
            include_refresh_token=False,
        )
        log.debug("Grant token %r to %r", token, self.request.client)

        await self.save_token(token)
        params = [(k, token[k]) for k in token]
        if self.request.payload.state:
            params.append(("state", self.request.payload.state))

        return AuthorizationResponse(
            redirect_uri, params, self.response_mode or self.RESPONSE_MODE
        )
