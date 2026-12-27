from collections.abc import Callable
from collections.abc import Mapping
from typing import TYPE_CHECKING
from typing import Any
from typing import Generic

from authlib.common._typing import Headers

from ._typevars import ClientT
from ._typevars import UserT
from .errors import InsecureTransportError
from .util import normalize_response_type

if TYPE_CHECKING:
    from .token_endpoint import TokenFormat


class OAuth2Payload:
    _dpop_jkt: str | None = None

    @property
    def data(self) -> Mapping[str, Any]:
        raise NotImplementedError()

    @property
    def datalist(self) -> Mapping[str, list[Any]]:
        raise NotImplementedError()

    @property
    def client_id(self) -> str | None:
        """The authorization server issues the registered client a client
        identifier -- a unique string representing the registration
        information provided by the client. The value is extracted from
        request.

        :return: string
        """
        return self.data.get("client_id")

    @property
    def response_type(self) -> str | None:
        return normalize_response_type(self.data.get("response_type"))

    @property
    def grant_type(self) -> str | None:
        return self.data.get("grant_type")

    @property
    def redirect_uri(self) -> str | None:
        return self.data.get("redirect_uri")

    @property
    def scope(self) -> str | None:
        return self.data.get("scope")

    @property
    def state(self) -> str | None:
        return self.data.get("state")

    @property
    def dpop_jkt(self) -> str | None:
        if self._dpop_jkt:
            return self._dpop_jkt
        return self.data.get("dpop_jkt")

    @dpop_jkt.setter
    def dpop_jkt(self, value: str | None) -> None:
        self._dpop_jkt = value


class BasicOAuth2Payload(OAuth2Payload):
    def __init__(self, payload: Mapping[str, Any]):
        self._data = payload
        self._datalist = {key: [value] for key, value in payload.items()}

    @property
    def data(self) -> Mapping[str, Any]:
        return self._data

    @property
    def datalist(self) -> Mapping[str, list[Any]]:
        return self._datalist


class OAuth2Request(Generic[ClientT, UserT]):
    """An OAuth 2.0 request. Its type arguments are the client and user
    models, such as ``OAuth2Request[Client, User]``."""

    #: The request parameters. Each framework integration sets it.
    payload: OAuth2Payload

    def __init__(self, method: str, uri: str, *, headers: Headers | None = None):
        InsecureTransportError.check(uri)
        #: HTTP method
        self.method = method
        self.uri = uri
        #: HTTP headers
        self.headers: Headers = headers or {}

        #: A hash of the authorization request parameters. It is the same for
        #: all the HTTP requests of one authorization request.
        self.authorization_key: str | None = None

        self._request_time: float | None = None
        self._request_time_loader: (
            Callable[[OAuth2Request[ClientT, UserT]], float | None] | None
        ) = None

        #: The client of the request. ``None`` until the server has found it.
        self.client: ClientT | Any = None
        self.auth_method: str | None = None
        #: The user of the request. ``None`` until the server has found them.
        self.user: UserT | Any = None
        #: The authorization code of a token request, or ``None``.
        self.authorization_code: Any = None
        #: The token of a refresh token request, or ``None``.
        self.refresh_token: Any = None
        #: The registered token format of the token sent to a token endpoint
        self.token_format: TokenFormat | None = None
        self.credential: Any = None
        self._scope: str | None = None

    if TYPE_CHECKING:

        def __getattr__(self, name: str) -> Any:
            """Extensions add their own attributes to the request."""

    @property
    def request_time(self) -> float | None:
        """The time the authorization request started, or ``None``. The
        authorization session gives it on first use."""
        if self._request_time_loader is not None:
            self._request_time = self._request_time_loader(self)
            self._request_time_loader = None

        return self._request_time

    @request_time.setter
    def request_time(self, value: float | None) -> None:
        self._request_time_loader = None
        self._request_time = value

    @property
    def args(self) -> Mapping[str, str]:
        raise NotImplementedError()

    @property
    def form(self) -> Mapping[str, str]:
        raise NotImplementedError()

    @property
    def scope(self) -> str | None:
        if self._scope is not None:
            return self._scope
        return self.payload.scope

    @scope.setter
    def scope(self, value: str | None) -> None:
        self._scope = value


class JsonPayload:
    @property
    def data(self) -> Any:
        """The decoded JSON body, or ``None`` if the body is not valid JSON."""
        raise NotImplementedError()


class JsonRequest:
    #: The JSON body. Each framework integration sets it.
    payload: JsonPayload

    def __init__(self, method: str, uri: str, headers: Headers | None = None):
        self.method = method
        self.uri = uri
        self.headers: Headers = headers or {}
        #: The client of the request, once the endpoint has authenticated it.
        self.client: Any = None
        #: The token that authenticated the request, such as an initial or
        #: registration access token.
        self.credential: Any = None

    if TYPE_CHECKING:

        @property
        def form(self) -> Mapping[str, str]:
            """The form-encoded body. Framework integrations may provide it."""
