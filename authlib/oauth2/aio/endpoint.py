"""Asynchronous OAuth 2.0 endpoint bases."""

from typing import Any
from typing import Generic

from authlib.oauth2.rfc6749._typevars import ClientT
from authlib.oauth2.rfc6749._typevars import UserT
from authlib.oauth2.rfc6749.endpoint import EndpointRequest

from ._utils import maybe_await


class Endpoint(Generic[ClientT, UserT]):
    ENDPOINT_NAME: str | None = None
    server: Any

    def __init__(self, server: Any = None):
        if server is not None:
            self.server = server

    async def create_endpoint_request(self, request: Any) -> Any:
        return await maybe_await(self.server.create_oauth2_request(request))

    async def validate_request(self, request: Any) -> EndpointRequest[ClientT, UserT]:
        raise NotImplementedError()

    async def create_response(
        self, validated_request: EndpointRequest[ClientT, UserT]
    ) -> Any:
        raise NotImplementedError()

    async def create_endpoint_response(self, request: Any) -> Any:
        validated = await maybe_await(self.validate_request(request))
        return await maybe_await(self.create_response(validated))

    async def __call__(self, request: Any) -> Any:
        return await self.create_endpoint_response(request)
