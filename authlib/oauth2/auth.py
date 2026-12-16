import base64
from collections.abc import Callable
from collections.abc import Mapping
from collections.abc import MutableMapping
from typing import Any
from typing import ClassVar
from typing import cast
from urllib.parse import quote

from authlib.common.encoding import to_bytes
from authlib.common.encoding import to_native
from authlib.common.encoding import to_unicode
from authlib.common.urls import add_params_to_qs
from authlib.common.urls import add_params_to_uri

from .rfc6749 import OAuth2Token
from .rfc6750 import add_bearer_token

#: The URI, the headers and the body of a request.
_RequestParts = tuple[str, MutableMapping[str, str], Any]


def encode_client_secret_basic(
    client: "ClientAuth",
    method: str,
    uri: str,
    headers: MutableMapping[str, str],
    body: Any,
) -> _RequestParts:
    client_id = to_unicode(client.client_id) or ""
    client_secret = to_unicode(client.client_secret) or ""
    if client.encode_client_credentials:
        # Per RFC 6749 §2.3.1, the client identifier is encoded using the
        # "application/x-www-form-urlencoded" encoding algorithm per Appendix
        # B, and the encoded value is used as the username; the client
        # password is encoded using the same algorithm and used as the
        # password.
        client_id = quote(client_id, safe="")
        client_secret = quote(client_secret, safe="")

    text = f"{client_id}:{client_secret}"
    auth = to_native(base64.b64encode(to_bytes(text, "latin1")))
    headers["Authorization"] = f"Basic {auth}"
    return uri, headers, body


def encode_client_secret_post(
    client: "ClientAuth",
    method: str,
    uri: str,
    headers: MutableMapping[str, str],
    body: Any,
) -> _RequestParts:
    body = add_params_to_qs(
        body or "",
        [
            ("client_id", client.client_id),
            ("client_secret", client.client_secret or ""),
        ],
    )
    if "Content-Length" in headers:
        headers["Content-Length"] = str(len(body))
    return uri, headers, body


def encode_none(
    client: "ClientAuth",
    method: str,
    uri: str,
    headers: MutableMapping[str, str],
    body: Any,
) -> _RequestParts:
    if method == "GET":
        uri = add_params_to_uri(uri, [("client_id", client.client_id)])
        return uri, headers, body
    body = add_params_to_qs(body, [("client_id", client.client_id)])
    if "Content-Length" in headers:
        headers["Content-Length"] = str(len(body))
    return uri, headers, body


class ClientAuth:
    """Attaches OAuth Client Information to HTTP requests.

    :param client_id: Client ID, which you get from client registration.
    :param client_secret: Client Secret, which you get from registration.
    :param auth_method: Client auth method for token endpoint. The supported
        methods for now:

        * client_secret_basic (default)
        * client_secret_post
        * none

    :param encode_client_credentials: Encode the client ID and secret before
        they are sent with ``client_secret_basic``, as RFC 6749 §2.3.1
        requires. Set it to ``False`` for a server that does not decode them.
    """

    encode_client_credentials = True

    DEFAULT_AUTH_METHODS: ClassVar[dict[str, Callable[..., _RequestParts]]] = {
        "client_secret_basic": encode_client_secret_basic,
        "client_secret_post": encode_client_secret_post,
        "none": encode_none,
    }

    def __init__(
        self,
        client_id: str | None,
        client_secret: Any,
        auth_method: str | Callable[..., _RequestParts] | None = None,
        encode_client_credentials: bool = True,
    ):
        if auth_method is None:
            auth_method = "client_secret_basic"

        self.client_id = client_id
        self.client_secret = client_secret
        self.encode_client_credentials = encode_client_credentials

        if isinstance(auth_method, str) and auth_method in self.DEFAULT_AUTH_METHODS:
            auth_method = self.DEFAULT_AUTH_METHODS[auth_method]
        elif isinstance(auth_method, str):
            raise ValueError(
                f"Unsupported client authentication method {auth_method!r}. "
                "Register it with register_client_auth_method."
            )

        self.auth_method = auth_method

    def prepare(
        self, method: str, uri: str, headers: MutableMapping[str, str], body: Any
    ) -> _RequestParts:
        return self.auth_method(self, method, uri, headers, body)


class TokenAuth:
    """Attach token information to HTTP requests.

    :param token: A dict or OAuth2Token instance of an OAuth 2.0 token
    :param token_placement: The placement of the token, default is ``header``,
        available choices:

        * header (default)
        * body
        * uri
    """

    DEFAULT_TOKEN_TYPE: ClassVar[str] = "bearer"
    SIGN_METHODS: ClassVar[dict[str, Callable[..., Any]]] = {"bearer": add_bearer_token}

    def __init__(
        self,
        token: Mapping[str, Any] | None,
        token_placement: str = "header",
        client: Any = None,
    ):
        self.token: OAuth2Token | None = OAuth2Token.from_dict(token)
        self.token_placement = token_placement
        self.client = client
        self.hooks: set[Callable[..., _RequestParts]] = set()

    def set_token(self, token: Mapping[str, Any] | None) -> None:
        self.token = OAuth2Token.from_dict(token)

    def prepare(
        self, uri: str, headers: MutableMapping[str, str], body: Any
    ) -> _RequestParts:
        token = cast(OAuth2Token, self.token)
        token_type = token.get("token_type", self.DEFAULT_TOKEN_TYPE)
        sign = self.SIGN_METHODS[token_type.lower()]
        uri, headers, body = sign(
            token["access_token"], uri, headers, body, self.token_placement
        )

        for hook in self.hooks:
            uri, headers, body = hook(uri, headers, body)

        return uri, headers, body

    def __del__(self) -> None:
        del self.client
        del self.hooks
