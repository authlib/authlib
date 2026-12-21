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

from .errors import InvalidClientError
from .errors import InvalidRequestError
from .util import extract_basic_authorization

log = logging.getLogger(__name__)

__all__ = ["ClientAuthentication"]


class ClientAuthentication:
    def __init__(self, query_client):
        self.query_client = query_client
        self._methods = {
            "none": authenticate_none,
            "client_secret_basic": authenticate_client_secret_basic,
            "client_secret_post": authenticate_client_secret_post,
        }

    def register(self, method, func):
        self._methods[method] = func

    def authenticate(self, request, methods, endpoint):
        has_auth_header = bool(request.headers.get("Authorization"))
        # RFC 6749 §2.3: the client MUST NOT use more than one authentication
        # method in each request.
        if has_auth_header and _has_client_secret(request):
            raise InvalidRequestError(
                "The client must authenticate with only one method."
            )

        for method in methods:
            if has_auth_header and method in ("client_secret_post", "none"):
                continue

            func = self._methods[method]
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
        if "client_secret_basic" in methods or has_auth_header:
            raise InvalidClientError(
                status_code=401,
                description=f"The client cannot authenticate with methods: {methods}",
            )
        raise InvalidClientError(
            description=f"The client cannot authenticate with methods: {methods}",
        )

    def __call__(self, request, methods, endpoint="token"):
        return self.authenticate(request, methods, endpoint)


def authenticate_client_secret_basic(query_client, request):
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


def authenticate_client_secret_post(query_client, request):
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


def authenticate_none(query_client, request):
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


def _has_client_secret(request):
    # Per RFC 6749 §3.1, an empty parameter is treated as omitted.
    payload = getattr(request, "payload", None)
    if payload is not None and payload.data and payload.data.get("client_secret"):
        return True
    try:
        return bool(request.form.get("client_secret"))
    except (AttributeError, NotImplementedError):
        return False


def _validate_client(query_client, client_id, status_code=400):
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
