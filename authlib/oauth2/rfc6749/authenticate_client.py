"""authlib.oauth2.rfc6749.authenticate_client.
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Registry of client authentication methods, with 3 built-in methods:

1. client_secret_basic
2. client_secret_post
3. none

The "client_secret_basic" method is used a lot in examples of :rfc:`6749`,
but the concept of naming are introduced in :rfc:`7591`.
"""

import logging
from collections.abc import Callable
from collections.abc import Collection
from typing import Any
from typing import Generic

from ._typevars import ClientT
from .errors import InvalidClientError
from .requests import OAuth2Request
from .util import extract_basic_authorization

log = logging.getLogger(__name__)

__all__ = ["ClientAuthentication"]

_QueryClient = Callable[[str], ClientT | None]
_ClientAuthMethod = Callable[
    [_QueryClient[ClientT], OAuth2Request[ClientT, Any]], ClientT | None
]


class ClientAuthentication(Generic[ClientT]):
    def __init__(self, query_client: _QueryClient[ClientT]):
        self.query_client = query_client
        self._methods: dict[str, _ClientAuthMethod[ClientT]] = {
            "none": authenticate_none,
            "client_secret_basic": authenticate_client_secret_basic,
            "client_secret_post": authenticate_client_secret_post,
        }

    def register(self, method: str, func: _ClientAuthMethod[ClientT]) -> None:
        self._methods[method] = func

    def has_method(self, method: str) -> bool:
        return method in self._methods

    def authenticate(
        self,
        request: OAuth2Request[ClientT, Any],
        methods: Collection[str],
        endpoint: str,
    ) -> ClientT:
        for method in methods:
            func = self._methods.get(method)
            if func is None:
                raise RuntimeError(
                    f"The client authentication method '{method}' is not registered. "
                    "Register it with 'register_client_auth_method'."
                )

            client = func(self.query_client, request)
            if not client or not client.check_endpoint_auth_method(method, endpoint):
                continue

            # RFC 6749 §3.2.1: confidential clients MUST authenticate.
            if method == "none" and not client.check_endpoint_auth_method(
                "none", "token"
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

    def __call__(
        self,
        request: OAuth2Request[ClientT, Any],
        methods: Collection[str],
        endpoint: str = "token",
    ) -> ClientT:
        return self.authenticate(request, methods, endpoint)


def authenticate_client_secret_basic(
    query_client: _QueryClient[ClientT], request: OAuth2Request[ClientT, Any]
) -> ClientT | None:
    """Authenticate client by ``client_secret_basic`` method. The client
    uses HTTP Basic for authentication.
    """
    client_id, client_secret = extract_basic_authorization(request.headers)
    if client_id and client_secret:
        client = _validate_client(query_client, client_id, 401)
        if client.check_client_secret(client_secret):
            log.debug('Authenticate %r via "client_secret_basic" success', client_id)
            return client

    log.debug('Authenticate %r via "client_secret_basic" failed', client_id)
    return None


def authenticate_client_secret_post(
    query_client: _QueryClient[ClientT], request: OAuth2Request[ClientT, Any]
) -> ClientT | None:
    """Authenticate client by ``client_secret_post`` method. The client
    uses POST parameters for authentication.
    """
    data = request.form
    client_id = data.get("client_id")
    client_secret = data.get("client_secret")
    if client_id and client_secret:
        client = _validate_client(query_client, client_id)
        if client.check_client_secret(client_secret):
            log.debug('Authenticate %r via "client_secret_post" success', client_id)
            return client

    log.debug('Authenticate %r via "client_secret_post" failed', client_id)
    return None


def authenticate_none(
    query_client: _QueryClient[ClientT], request: OAuth2Request[ClientT, Any]
) -> ClientT | None:
    """Authenticate public client by ``none`` method. The client
    does not have a client secret.
    """
    client_id = request.payload.client_id
    if client_id and not request.payload.data.get("client_secret"):
        client = _validate_client(query_client, client_id)
        log.debug('Authenticate %r via "none" success', client_id)
        return client

    log.debug('Authenticate %r via "none" failed', client_id)
    return None


def _validate_client(
    query_client: _QueryClient[ClientT], client_id: str | None, status_code: int = 400
) -> ClientT:
    if client_id is None:
        raise InvalidClientError(
            status_code=status_code,
            description="Missing 'client_id' parameter.",
        )

    client = query_client(client_id)
    if not client:
        raise InvalidClientError(
            status_code=status_code,
            description="The client does not exist on this server.",
        )

    return client
