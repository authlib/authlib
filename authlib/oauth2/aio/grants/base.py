"""Asynchronous OAuth 2.0 grant base classes."""

import hashlib
import json
from typing import Any
from typing import ClassVar
from typing import Generic

from authlib.deprecate import deprecate
from authlib.oauth2.rfc6749._typevars import ClientT
from authlib.oauth2.rfc6749._typevars import UserT
from authlib.oauth2.rfc6749.errors import InvalidRequestError
from authlib.oauth2.rfc6749.errors import InvalidScopeError
from authlib.oauth2.rfc6749.errors import OAuth2Error
from authlib.oauth2.rfc6749.grants.base import validate_no_repeated_parameter
from authlib.oauth2.rfc6749.requests import OAuth2Request
from authlib.oauth2.rfc6749.responses import OAuth2Response
from authlib.oauth2.rfc6749.util import normalize_response_type

from .._utils import call_with_accepted_arguments
from .._utils import maybe_await
from ..authenticate_client import _validate_client

_UNSET = object()


class BaseGrant(Generic[ClientT, UserT]):
    """The asynchronous counterpart of
    :class:`authlib.oauth2.rfc6749.grants.BaseGrant`.

    Extension points may be implemented as regular functions or as coroutine
    functions.
    """

    TOKEN_ENDPOINT_AUTH_METHODS: list[str] = ["client_secret_basic"]
    GRANT_TYPE: ClassVar[Any] = None
    TOKEN_RESPONSE_HEADER: list[tuple[str, str]] = [
        ("Content-Type", "application/json"),
        ("Cache-Control", "no-store"),
        ("Pragma", "no-cache"),
    ]

    def __init__(
        self,
        request: OAuth2Request[ClientT, UserT],
        server: Any,
    ):
        self.interactions: list[str] = []
        self.authorization_session: Any = None
        self.silent = False
        self._deferred_error: OAuth2Error | None = None
        self._prompt: object = _UNSET
        self.redirect_uri: str | None = None
        self.request = request
        self.server = server

    @property
    def client(self) -> ClientT | Any:
        return self.request.client

    @property
    def prompt(self) -> Any:
        if self._prompt is not _UNSET:
            return self._prompt
        return self.interactions[0] if self.interactions else None

    @prompt.setter
    def prompt(self, value: Any) -> None:
        deprecate(
            "Setting 'grant.prompt' is deprecated. Read 'grant.interactions' "
            "instead, and keep your own values in your own attributes.",
            version="1.11",
        )
        self._prompt = value

    async def generate_token(
        self,
        user: UserT | None = None,
        scope: str | None = None,
        grant_type: str | None = None,
        expires_in: int | None = None,
        include_refresh_token: bool = True,
    ) -> dict[str, Any]:
        if grant_type is None:
            grant_type = self.GRANT_TYPE
        return await call_with_accepted_arguments(
            self.server.generate_token,
            ["request"],
            client=self.request.client,
            grant_type=grant_type,
            user=user,
            scope=scope,
            expires_in=expires_in,
            include_refresh_token=include_refresh_token,
            request=self.request,
        )

    async def authenticate_token_endpoint_client(self) -> ClientT:
        client = await maybe_await(
            self.server.authenticate_client(
                self.request, self.TOKEN_ENDPOINT_AUTH_METHODS
            )
        )
        await maybe_await(
            self.server.send_signal(
                "after_authenticate_client", client=client, grant=self
            )
        )
        return client

    async def save_token(self, token: dict[str, Any]) -> object:
        return await maybe_await(self.server.save_token(token, self.request))

    async def validate_requested_scope(self) -> None:
        scope = self.request.payload.scope
        await maybe_await(self.server.validate_requested_scope(scope))

    async def resolve_scope(self, scope: str | None) -> str:
        allowed = await maybe_await(self.request.client.get_allowed_scope(scope))
        if allowed is None:
            raise InvalidScopeError()
        return allowed


class TokenEndpointMixin(Generic[ClientT, UserT]):
    request: OAuth2Request[Any, Any]
    server: Any
    TOKEN_ENDPOINT_HTTP_METHODS: ClassVar[list[str]] = ["POST"]
    GRANT_TYPE: ClassVar[Any] = None

    @classmethod
    def check_token_endpoint(cls, request: OAuth2Request[Any, Any]) -> bool:
        return (
            request.payload.grant_type == cls.GRANT_TYPE
            and request.method in cls.TOKEN_ENDPOINT_HTTP_METHODS
        )

    async def validate_token_request(self) -> None:
        raise NotImplementedError()

    async def create_token_response(self) -> OAuth2Response:
        raise NotImplementedError()


class AuthorizationEndpointMixin(Generic[ClientT, UserT]):
    request: OAuth2Request[Any, Any]
    server: Any
    interactions: list[str]
    silent: bool
    authorization_session: Any
    redirect_uri: str | None
    _deferred_error: OAuth2Error | None
    RESPONSE_TYPES: ClassVar[set[str]] = set()
    ERROR_RESPONSE_FRAGMENT: ClassVar[bool] = False
    RESPONSE_MODE: ClassVar[str] = "query"
    response_mode: str | None = None
    AUTHORIZATION_PARAMETERS: ClassVar[dict[str, type]] = {
        "response_type": str,
        "client_id": str,
        "redirect_uri": str,
        "scope": str,
        "state": str,
    }
    _extension_authorization_parameters: dict[str, type] = {}

    @property
    def authorization_parameters(self) -> dict[str, type]:
        return {
            **self.server.authorization_parameters,
            **self.AUTHORIZATION_PARAMETERS,
            **self._extension_authorization_parameters,
        }

    def register_authorization_parameters(self, parameters: dict[str, type]) -> None:
        self._extension_authorization_parameters = {
            **self._extension_authorization_parameters,
            **parameters,
        }

    @classmethod
    def is_silent_request(cls, request: OAuth2Request[Any, Any]) -> bool:
        return False

    @classmethod
    def check_authorization_endpoint(cls, request: OAuth2Request[Any, Any]) -> bool:
        return normalize_response_type(request.payload.response_type) in {
            normalize_response_type(response_type)
            for response_type in cls.RESPONSE_TYPES
        }

    @staticmethod
    def validate_authorization_redirect_uri(
        request: OAuth2Request[Any, Any], client: Any
    ) -> str:
        if request.payload.redirect_uri:
            if not client.check_redirect_uri(request.payload.redirect_uri):
                raise InvalidRequestError(
                    "Redirect URI is not supported by client.",
                )
            return request.payload.redirect_uri

        redirect_uri = client.get_default_redirect_uri()
        if not redirect_uri:
            raise InvalidRequestError(
                "Missing 'redirect_uri' in request.",
                state=request.payload.state,
            )
        return redirect_uri

    async def query_authorization_client(self) -> ClientT:
        return await _validate_client(
            self.server.query_client, self.request.payload.client_id
        )

    async def validate_no_multiple_request_parameter(
        self, request: OAuth2Request[Any, Any]
    ) -> None:
        validate_no_repeated_parameter(request, self.authorization_parameters)

    def get_authorization_key(self) -> str:
        data = self.request.payload.data
        parameters = {
            name: data[name] for name in self.authorization_parameters if name in data
        }
        message = json.dumps(parameters, sort_keys=True)
        return hashlib.sha256(message.encode()).hexdigest()

    async def validate_authorization_request_payload(self, redirect_uri: str) -> None:
        await self.validate_requested_scope()
        self.request.scope = await self.resolve_scope(self.request.payload.scope)

    async def validate_consent_request(self) -> str:
        redirect_uri = await maybe_await(self.validate_authorization_request())
        self.redirect_uri = redirect_uri
        return redirect_uri

    async def validate_interactions(self) -> None:
        if (
            not self.request.user
            and not self.silent
            and "login" not in self.interactions
        ):
            index = 1 if self.interactions[:1] == ["create"] else 0
            self.interactions.insert(index, "login")

        session = self.authorization_session
        if (
            session is not None
            and self.request.user
            and "consent" not in self.interactions
            and await maybe_await(session.is_consent_needed(self.request))
        ):
            self.interactions.append("consent")

    async def validate_authorization_request(self) -> str:
        raise NotImplementedError()

    async def validate_requested_scope(self) -> None:
        raise NotImplementedError()

    async def resolve_scope(self, scope: str | None) -> str:
        raise NotImplementedError()

    async def create_authorization_response(
        self, redirect_uri: str, grant_user: UserT | None
    ) -> OAuth2Response:
        raise NotImplementedError()
