"""Asynchronous client authentication for OAuth 2.0 endpoints."""

import logging
from collections.abc import Callable
from collections.abc import Collection
from typing import Any
from typing import Generic

from authlib.oauth2.rfc6749._typevars import ClientT
from authlib.oauth2.rfc6749.errors import InvalidClientError
from authlib.oauth2.rfc6749.requests import OAuth2Request

from ._utils import maybe_await

log = logging.getLogger(__name__)

__all__ = ["ClientAuthentication"]

_QueryClient = Callable[[str], Any]
_ClientAuthMethod = Callable[..., Any]


async def _validate_client(
    query_client: _QueryClient,
    client_id: str | None,
    status_code: int = 400,
) -> ClientT:
    if client_id is None:
        raise InvalidClientError(
            status_code=status_code,
            description="Missing 'client_id' parameter.",
        )

    client = await maybe_await(query_client(client_id))
    if not client:
        raise InvalidClientError(
            status_code=status_code,
            description="The client does not exist on this server.",
        )

    return client


async def authenticate_client_secret_basic(
    query_client: _QueryClient, request: OAuth2Request[ClientT, Any]
) -> ClientT | None:
    """Authenticate client by ``client_secret_basic`` method."""
    # Parsing the header is pure; reuse the synchronous parser to keep the
    # decoding rules identical.
    from authlib.oauth2.rfc6749.util import extract_basic_authorization

    client_id, client_secret = extract_basic_authorization(request.headers)
    if client_id and client_secret:
        client = await _validate_client(query_client, client_id, 401)
        if await maybe_await(client.check_client_secret(client_secret)):
            log.debug('Authenticate %r via "client_secret_basic" success', client_id)
            return client

    log.debug('Authenticate %r via "client_secret_basic" failed', client_id)
    return None


async def authenticate_client_secret_post(
    query_client: _QueryClient, request: OAuth2Request[ClientT, Any]
) -> ClientT | None:
    """Authenticate client by ``client_secret_post`` method."""
    data = request.form
    client_id = data.get("client_id")
    client_secret = data.get("client_secret")
    if client_id and client_secret:
        client = await _validate_client(query_client, client_id)
        if await maybe_await(client.check_client_secret(client_secret)):
            log.debug('Authenticate %r via "client_secret_post" success', client_id)
            return client

    log.debug('Authenticate %r via "client_secret_post" failed', client_id)
    return None


async def authenticate_none(
    query_client: _QueryClient, request: OAuth2Request[ClientT, Any]
) -> ClientT | None:
    """Authenticate public client by ``none`` method."""
    client_id = request.payload.client_id
    if client_id and not request.payload.data.get("client_secret"):
        client = await _validate_client(query_client, client_id)
        log.debug('Authenticate %r via "none" success', client_id)
        return client

    log.debug('Authenticate %r via "none" failed', client_id)
    return None


class ClientAuthentication(Generic[ClientT]):
    def __init__(self, query_client: _QueryClient):
        self.query_client = query_client
        self._methods: dict[str, _ClientAuthMethod] = {
            "none": authenticate_none,
            "client_secret_basic": authenticate_client_secret_basic,
            "client_secret_post": authenticate_client_secret_post,
        }

    def register(self, method: str, func: _ClientAuthMethod) -> None:
        self._methods[method] = func

    async def authenticate(
        self,
        request: OAuth2Request[ClientT, Any],
        methods: Collection[str],
        endpoint: str,
    ) -> ClientT:
        for method in methods:
            func = self._methods[method]
            client = await maybe_await(func(self.query_client, request))
            if not client:
                continue
            if not await maybe_await(
                client.check_endpoint_auth_method(method, endpoint)
            ):
                continue

            # RFC 6749 §3.2.1: confidential clients MUST authenticate.
            if method == "none" and not await maybe_await(
                client.check_endpoint_auth_method("none", "token")
            ):
                continue

            request.auth_method = method
            return client

        # RFC 6749 §5.2: a client that used the Authorization header gets a 401.
        if "client_secret_basic" in methods or request.headers.get("Authorization"):
            raise InvalidClientError(
                status_code=401,
                description=f"The client cannot authenticate with methods: {methods}",
            )
        raise InvalidClientError(
            description=f"The client cannot authenticate with methods: {methods}",
        )

    async def __call__(
        self,
        request: OAuth2Request[ClientT, Any],
        methods: Collection[str],
        endpoint: str = "token",
    ) -> ClientT:
        return await self.authenticate(request, methods, endpoint)
