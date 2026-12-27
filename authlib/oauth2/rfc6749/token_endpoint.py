from typing import TYPE_CHECKING
from typing import Any
from typing import ClassVar
from typing import Generic

from ._typevars import ClientT
from ._typevars import TokenT
from ._typevars import UserT
from .endpoint import Endpoint
from .requests import OAuth2Request
from .responses import OAuth2Response
from .util import _DefaultMethods
from .util import bind_server
from .util import resolve_client_auth_methods

if TYPE_CHECKING:
    from .authorization_server import AuthorizationServer


class TokenFormat:
    """Base class for a format of tokens, such as JWT access tokens.

    Register it on an endpoint with :meth:`TokenEndpoint.register_token_format`.
    The endpoint asks each format for the token before it calls its own
    :meth:`query_token` method. The endpoints also call the methods of their
    own specification, such as
    :meth:`~authlib.oauth2.rfc7662.IntrospectionTokenFormat.introspect_token`
    or :meth:`~authlib.oauth2.rfc7009.RevocationTokenFormat.revoke_token`.
    """

    #: The ``token_type_hint`` value of the tokens of this format
    TOKEN_TYPE = "access_token"

    def query_token(self, token_string: str) -> Any:
        """Return the token if it has this format, and ``None`` otherwise.

        :param token_string: The token sent in the request.
        """
        raise NotImplementedError()


class TokenEndpoint(Endpoint[ClientT, UserT], Generic[ClientT, UserT, TokenT]):
    """Base class for token-based endpoints (revocation, introspection).

    Subclasses must implement :meth:`authenticate_token` and
    :meth:`create_endpoint_response`.
    """

    #: Token types that :meth:`query_token` can find
    SUPPORTED_TOKEN_TYPES: tuple[str, ...] = ("access_token", "refresh_token")
    #: Allowed client authenticate methods
    CLIENT_AUTH_METHODS: list[str] = _DefaultMethods(["client_secret_basic"])
    #: Whether the endpoint follows a ``none`` method of the server metadata
    _ACCEPT_PUBLIC_CLIENTS: ClassVar[bool] = False
    #: The endpoint in the names of the server metadata, when a subclass
    #: changes ``ENDPOINT_NAME``
    _METADATA_NAME: ClassVar[str | None] = None

    def __init__(self, server: "AuthorizationServer[ClientT, UserT] | None" = None):
        super().__init__(server)
        self.token_formats: list[TokenFormat] = []

    def register_token_format(self, token_format: TokenFormat) -> None:
        """Handle the tokens of another format at this endpoint. The same
        format can be registered on several endpoints::

            jwt_access_tokens = MyJWTAccessTokens(issuer="https://auth.example.org")
            introspection_endpoint.register_token_format(jwt_access_tokens)
            revocation_endpoint.register_token_format(jwt_access_tokens)

        :param token_format: A :class:`~authlib.oauth2.rfc6749.TokenFormat`
            instance.
        """
        bind_server(token_format, getattr(self, "server", None))
        self.token_formats.append(token_format)

    def authenticate_endpoint_client(
        self, request: OAuth2Request[ClientT, UserT]
    ) -> ClientT:
        """Authenticate client for endpoint with ``CLIENT_AUTH_METHODS`` when
        a subclass sets it, or with the server metadata of the endpoint, such
        as ``revocation_endpoint_auth_methods_supported``."""
        assert self.ENDPOINT_NAME is not None
        methods = resolve_client_auth_methods(
            self.server,
            self.CLIENT_AUTH_METHODS,
            self._METADATA_NAME or self.ENDPOINT_NAME,
            self._ACCEPT_PUBLIC_CLIENTS,
        )
        client = self.server.authenticate_client(request, methods, self.ENDPOINT_NAME)
        request.client = client
        return client

    def search_token(self, request: OAuth2Request[ClientT, UserT]) -> Any:
        """Find the token of the request among all the supported token types.

        The type of the ``token_type_hint`` comes first, then the other types
        in the order of :attr:`SUPPORTED_TOKEN_TYPES`. For each type, the
        registered formats come before :meth:`query_token`. When the token is a
        refresh token, it is also saved as ``request.refresh_token``. When it
        comes from a registered format, the format is saved as
        ``request.token_format``.

        :return: The token, or ``None``.
        """
        token_string = request.form["token"]
        for token_type in self._get_search_order(request.form.get("token_type_hint")):
            token, token_format = self._query_token_type(token_string, token_type)
            if token is None:
                continue

            if token_type == "refresh_token":
                request.refresh_token = token

            request.token_format = token_format
            return token

        return None

    def _get_search_order(self, hint: str | None) -> list[str]:
        """Return the token types to search, the type of the hint first."""
        token_types = list(self.SUPPORTED_TOKEN_TYPES)
        for token_format in self._get_token_formats():
            if token_format.TOKEN_TYPE not in token_types:
                token_types.append(token_format.TOKEN_TYPE)

        if hint in token_types:
            token_types.remove(hint)
            token_types.insert(0, hint)

        return token_types

    def _query_token_type(
        self, token_string: str, token_type: str
    ) -> tuple[Any, TokenFormat | None]:
        """Find a token of the given type, and the format that found it."""
        for token_format in self._get_token_formats():
            if token_format.TOKEN_TYPE != token_type:
                continue

            bind_server(token_format, self.server)
            token = token_format.query_token(token_string)
            if token is not None:
                return token, token_format

        if token_type in self.SUPPORTED_TOKEN_TYPES:
            return self.query_token(token_string, token_type), None

        return None, None

    def _get_token_formats(self) -> list[TokenFormat]:
        """Return the registered formats that this endpoint searches."""
        return self.token_formats

    def query_token(self, token_string: str, token_type_hint: str) -> TokenT | None:
        """Find a token of the given type. Subclasses must implement this."""
        raise NotImplementedError()

    def authenticate_token(
        self, request: OAuth2Request[ClientT, UserT], client: ClientT
    ) -> TokenT | None:
        """Authenticate and return the token. Subclasses must implement this."""
        raise NotImplementedError()

    def create_endpoint_response(
        self, request: OAuth2Request[ClientT, UserT]
    ) -> OAuth2Response | None:
        """Process the request and return response. Subclasses must implement this."""
        raise NotImplementedError()
