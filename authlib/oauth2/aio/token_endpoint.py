"""Asynchronous token endpoints."""

from typing import Any
from typing import Generic

from authlib.oauth2.rfc6749._typevars import ClientT
from authlib.oauth2.rfc6749._typevars import TokenT
from authlib.oauth2.rfc6749._typevars import UserT
from authlib.oauth2.rfc6749.requests import OAuth2Request
from authlib.oauth2.rfc6749.token_endpoint import TokenFormat
from authlib.oauth2.rfc6749.util import bind_server

from ._utils import maybe_await
from .endpoint import Endpoint


class TokenEndpoint(Endpoint[ClientT, UserT], Generic[ClientT, UserT, TokenT]):
    SUPPORTED_TOKEN_TYPES: tuple[str, ...] = ("access_token", "refresh_token")
    CLIENT_AUTH_METHODS: list[str] = ["client_secret_basic"]

    def __init__(self, server: Any = None):
        super().__init__(server)
        self.token_formats: list[TokenFormat] = []

    def register_token_format(self, token_format: TokenFormat) -> None:
        bind_server(token_format, getattr(self, "server", None))
        self.token_formats.append(token_format)

    async def authenticate_endpoint_client(
        self, request: OAuth2Request[ClientT, UserT]
    ) -> ClientT:
        assert self.ENDPOINT_NAME is not None
        client = await maybe_await(
            self.server.authenticate_client(
                request, self.CLIENT_AUTH_METHODS, self.ENDPOINT_NAME
            )
        )
        request.client = client
        return client

    async def search_token(self, request: OAuth2Request[ClientT, UserT]) -> Any:
        token_string = request.form["token"]
        for token_type in self._get_search_order(request.form.get("token_type_hint")):
            token, token_format = await self._query_token_type(token_string, token_type)
            if token is None:
                continue

            if token_type == "refresh_token":
                request.refresh_token = token

            request.token_format = token_format
            return token

        return None

    def _get_search_order(self, hint: str | None) -> list[str]:
        token_types = list(self.SUPPORTED_TOKEN_TYPES)
        for token_format in self._get_token_formats():
            if token_format.TOKEN_TYPE not in token_types:
                token_types.append(token_format.TOKEN_TYPE)

        if hint in token_types:
            token_types.remove(hint)
            token_types.insert(0, hint)

        return token_types

    async def _query_token_type(
        self, token_string: str, token_type: str
    ) -> tuple[Any, TokenFormat | None]:
        for token_format in self._get_token_formats():
            if token_format.TOKEN_TYPE != token_type:
                continue

            bind_server(token_format, self.server)
            token = await maybe_await(token_format.query_token(token_string))
            if token is not None:
                return token, token_format

        if token_type in self.SUPPORTED_TOKEN_TYPES:
            return (
                await maybe_await(self.query_token(token_string, token_type)),
                None,
            )

        return None, None

    def _get_token_formats(self) -> list[TokenFormat]:
        return self.token_formats

    async def query_token(
        self, token_string: str, token_type_hint: str
    ) -> TokenT | None:
        raise NotImplementedError()

    async def authenticate_token(
        self, request: OAuth2Request[ClientT, UserT], client: ClientT
    ) -> TokenT | None:
        raise NotImplementedError()

    async def create_endpoint_response(
        self, request: OAuth2Request[ClientT, UserT]
    ) -> Any:
        raise NotImplementedError()
