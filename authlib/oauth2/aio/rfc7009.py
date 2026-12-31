"""Asynchronous OAuth 2.0 token revocation endpoint (:rfc:`7009`)."""

from typing import Any
from typing import Generic
from typing import cast

from authlib.oauth2.rfc6749._typevars import ClientT
from authlib.oauth2.rfc6749._typevars import TokenT
from authlib.oauth2.rfc6749._typevars import UserT
from authlib.oauth2.rfc6749.errors import InvalidGrantError
from authlib.oauth2.rfc6749.errors import InvalidRequestError
from authlib.oauth2.rfc6749.errors import UnsupportedTokenTypeError
from authlib.oauth2.rfc6749.requests import OAuth2Request
from authlib.oauth2.rfc6749.responses import JsonResponse
from authlib.oauth2.rfc7009.revocation import RevocationTokenFormat

from ._utils import maybe_await
from .token_endpoint import TokenEndpoint


class RevocationEndpoint(
    TokenEndpoint[ClientT, UserT, TokenT],
    Generic[ClientT, UserT, TokenT],
):
    """Asynchronous revocation endpoint."""

    ENDPOINT_NAME = "revocation"
    CLIENT_AUTH_METHODS = [
        "client_secret_basic",
        "client_secret_post",
        "none",
    ]

    async def authenticate_token(
        self, request: OAuth2Request[ClientT, UserT], client: ClientT
    ) -> TokenT | Any | None:
        self.check_params(request, client)
        token = await maybe_await(self.search_token(request))
        if token is None:
            return None

        token_format = request.token_format
        if token_format is not None and not isinstance(
            token_format, RevocationTokenFormat
        ):
            raise UnsupportedTokenTypeError()

        if not await maybe_await(token.check_client(client)):
            raise InvalidGrantError()

        return token

    def check_params(
        self, request: OAuth2Request[ClientT, UserT], client: ClientT
    ) -> None:
        if "token" not in request.form:
            raise InvalidRequestError()

    async def create_endpoint_response(
        self, request: OAuth2Request[ClientT, UserT]
    ) -> JsonResponse:
        client = await self.authenticate_endpoint_client(request)
        token = await maybe_await(self.authenticate_token(request, client))

        if token is not None:
            if request.token_format is not None:
                token_format = cast(RevocationTokenFormat, request.token_format)
                await maybe_await(token_format.revoke_token(token, request))
            else:
                await maybe_await(self.revoke_token(token, request))

            await maybe_await(
                self.server.send_signal(
                    "after_revoke_token",
                    token=token,
                    client=client,
                )
            )
        return JsonResponse({})

    async def query_token(
        self, token_string: str, token_type_hint: str
    ) -> TokenT | None:
        raise NotImplementedError()

    async def revoke_token(
        self, token: TokenT, request: OAuth2Request[ClientT, UserT]
    ) -> None:
        raise NotImplementedError()
