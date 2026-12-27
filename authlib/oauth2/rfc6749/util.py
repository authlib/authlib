import base64
import binascii
import logging
from collections.abc import Iterable
from typing import TYPE_CHECKING
from typing import Any
from typing import overload
from urllib.parse import unquote

from authlib.common.encoding import to_unicode

if TYPE_CHECKING:
    from authlib.common._typing import Headers

    from .authorization_server import AuthorizationServer

log = logging.getLogger(__name__)


def bind_server(obj: Any, server: "AuthorizationServer[Any, Any] | None") -> None:
    """Give the authorization server to an object registered on it, when the
    object has a ``server`` attribute that is not set."""
    if server is not None and getattr(obj, "server", False) is None:
        obj.server = server


class _DefaultMethods(list[str]):
    """The default methods of a grant, an endpoint or an extension. The
    server metadata replaces them. A plain list, set by a developer, wins
    over the metadata, like a default list that a developer changed."""

    def __init__(self, methods: Iterable[str]):
        super().__init__(methods)
        self._initial = list(self)

    @property
    def unchanged(self) -> bool:
        return self == self._initial


def resolve_supported_methods(
    server: "AuthorizationServer[Any, Any]", methods: list[str], metadata_key: str
) -> list[str]:
    """Return the methods that the server accepts: the ones set explicitly,
    then the ones of the server metadata, then the default ones.

    :param server: the authorization server
    :param methods: the class attribute that lists the methods
    :param metadata_key: the name of the server metadata value
    """
    published = (server.get_server_metadata() or {}).get(metadata_key)
    if published is None:
        return methods

    if isinstance(methods, _DefaultMethods) and methods.unchanged:
        return published

    unpublished = [method for method in methods if method not in published]
    if unpublished:
        log.warning(
            "The server accepts %s, but its '%s' metadata does not list them.",
            unpublished,
            metadata_key,
        )

    return methods


def resolve_client_auth_methods(
    server: "AuthorizationServer[Any, Any]",
    methods: list[str],
    endpoint: str,
    accept_public_clients: bool,
) -> list[str]:
    """Return the client authentication methods that an endpoint accepts.

    The server metadata applies to a whole endpoint. A published ``none`` is
    ignored by the grants and endpoints that need client authentication. The
    published methods that are not registered on the server are ignored too:
    the metadata of an introspection endpoint can list access token types,
    per :rfc:`8414#section-2`.
    """
    metadata_key = f"{endpoint}_endpoint_auth_methods_supported"
    published = resolve_supported_methods(server, methods, metadata_key)
    if published is methods:
        return methods

    supported = []
    for method in published:
        if method == "none" and not accept_public_clients:
            continue

        if not server.has_client_auth_method(method):
            log.warning(
                "Ignore '%s' of the '%s' metadata. Register it with "
                "'register_client_auth_method'.",
                method,
                metadata_key,
            )
            continue

        supported.append(method)

    return supported


_Scopes = (
    list[str]
    | list[bytes]
    | list[str | bytes]
    | tuple[str | bytes, ...]
    | set[str]
    | set[bytes]
    | set[str | bytes]
)


@overload
def list_to_scope(scope: None) -> None: ...


@overload
def list_to_scope(scope: str | bytes | _Scopes) -> str: ...


def list_to_scope(scope: str | bytes | _Scopes | None) -> str | None:
    """Convert a list of scopes to a space separated string."""
    if isinstance(scope, (set, tuple, list)):
        return " ".join([to_unicode(s) for s in scope])
    if scope is None:
        return scope
    return to_unicode(scope)


@overload
def scope_to_list(scope: None) -> None: ...


@overload
def scope_to_list(scope: str | _Scopes) -> list[str]: ...


def scope_to_list(scope: str | _Scopes | None) -> list[str] | None:
    """Convert a space separated string to a list of scopes."""
    if isinstance(scope, (tuple, list, set)):
        return [to_unicode(s) for s in scope]
    elif scope is None:
        return None
    return scope.strip().split()


@overload
def normalize_response_type(response_type: None) -> None: ...


@overload
def normalize_response_type(response_type: str) -> str: ...


def normalize_response_type(response_type: str | None) -> str | None:
    """Sort the values of a response type, so it can be compared as a string.

    Per RFC 6749 §3.1.1, the values are separated by spaces and their order
    does not matter. Repeated values are kept, so ``code code`` does not match
    ``code``.

    :param response_type: a space separated ``response_type`` value
    :return: the sorted values, or the input unchanged if it is empty
    """
    if not response_type:
        return response_type
    return " ".join(sorted(value for value in response_type.split(" ") if value))


def extract_basic_authorization(
    headers: "Headers",
) -> tuple[str | None, str | None]:
    auth = headers.get("Authorization")
    if not auth or " " not in auth:
        return None, None

    parts = auth.split(None, 1)
    if len(parts) != 2:
        return None, None
    auth_type, auth_token = parts
    if auth_type.lower() != "basic":
        return None, None

    try:
        query = to_unicode(base64.b64decode(auth_token))
    except (binascii.Error, TypeError, UnicodeDecodeError, ValueError):
        return None, None
    if ":" in query:
        username, password = query.split(":", 1)
        return unquote(username), unquote(password)
    return query, None
