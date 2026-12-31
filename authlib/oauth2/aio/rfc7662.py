"""Asynchronous OAuth 2.0 token introspection endpoint (:rfc:`7662`)."""

from typing import Any
from typing import Generic
from typing import cast

from authlib.oauth2.rfc6749._typevars import ClientT
from authlib.oauth2.rfc6749._typevars import TokenT
from authlib.oauth2.rfc6749._typevars import UserT
from authlib.oauth2.rfc6749.errors import InvalidRequestError
from authlib.oauth2.rfc6749.requests import OAuth2Request
from authlib.oauth2.rfc6749.responses import JsonResponse
from authlib.oauth2.rfc7662.introspection import IntrospectionTokenFormat

from ._utils import maybe_await
from .token_endpoint import TokenEndpoint


class IntrospectionEndpoint(
    TokenEndpoint[ClientT, UserT, TokenT],
    Generic[ClientT, UserT, TokenT],
):
    """Asynchronous introspection endpoint."""

    ENDPOINT_NAME = "introspection"

    async def authenticate_token(
        self, request: OAuth2Request[ClientT, UserT], client: ClientT
    ) -> TokenT | Any | None:
        self.check_params(request, client)
        token = await maybe_await(self.search_token(request))
        if token is None:
            return None

        if token is request.refresh_token:
            allowed = await maybe_await(
                self.check_refresh_token_permission(token, client, request)
            )
        else:
            allowed = await maybe_await(self.check_permission(token, client, request))

        return token if allowed else None

    def _get_token_formats(self) -> list[Any]:
        return [
            token_format
            for token_format in self.token_formats
            if isinstance(token_format, IntrospectionTokenFormat)
        ]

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

        if token is None:
            body = {"active": False}
        elif request.token_format is not None:
            token_format = cast(IntrospectionTokenFormat, request.token_format)
            body = await maybe_await(token_format.introspect_token(token, request))
        elif token is request.refresh_token:
            body = await self._create_refresh_token_payload(token)
        else:
            body = await maybe_await(self.create_introspection_payload(token))

        return JsonResponse(body)

    async def create_introspection_payload(
        self, token: TokenT | None
    ) -> dict[str, Any]:
        if not token:
            return {"active": False}
        if await maybe_await(token.is_expired()) or await maybe_await(
            token.is_revoked()
        ):
            return {"active": False}
        payload = await maybe_await(self.introspect_token(token))
        if "active" not in payload:
            payload["active"] = True
        return payload

    async def _create_refresh_token_payload(self, token: TokenT) -> dict[str, Any]:
        if not await _is_refresh_token_active(token):
            return {"active": False}
        return {
            "active": True,
            **await maybe_await(self.introspect_refresh_token(token)),
        }

    async def check_permission(
        self,
        token: TokenT | Any,
        client: ClientT,
        request: OAuth2Request[ClientT, UserT],
    ) -> bool:
        raise NotImplementedError()

    async def check_refresh_token_permission(
        self,
        token: TokenT,
        client: ClientT,
        request: OAuth2Request[ClientT, UserT],
    ) -> bool:
        return bool(
            await maybe_await(token.check_client(client))
            and await maybe_await(self.check_permission(token, client, request))
        )

    async def query_token(
        self, token_string: str, token_type_hint: str
    ) -> TokenT | None:
        raise NotImplementedError()

    async def introspect_token(self, token: TokenT) -> dict[str, Any]:
        raise NotImplementedError()

    async def introspect_refresh_token(self, token: TokenT) -> dict[str, Any]:
        payload = await maybe_await(self.introspect_token(token))
        return {
            key: value
            for key, value in payload.items()
            if key not in ("exp", "token_type")
        }


async def _is_refresh_token_active(token: Any) -> bool:
    method = getattr(token, "is_refresh_token_active", None)
    if method is not None:
        try:
            return bool(await maybe_await(method()))
        except NotImplementedError:
            pass
    return not await maybe_await(token.is_expired()) and not await maybe_await(
        token.is_revoked()
    )
