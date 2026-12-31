"""Asynchronous OAuth 2.0 resource protector."""

from collections.abc import Callable
from collections.abc import Collection
from typing import Any
from typing import Generic
from typing import cast

from authlib.oauth2.rfc6749._typevars import AccessTokenT
from authlib.oauth2.rfc6749.errors import MissingAuthorizationError
from authlib.oauth2.rfc6749.requests import JsonRequest
from authlib.oauth2.rfc6749.requests import OAuth2Request

from ._utils import maybe_await

_ResourceRequest = JsonRequest | OAuth2Request[Any, Any]


class TokenValidator(Generic[AccessTokenT]):
    TOKEN_TYPE: str = "bearer"

    def __init__(self, realm: str | None = None, **extra_attributes: Any):
        self.realm = realm
        self.extra_attributes = extra_attributes

    @staticmethod
    def scope_insufficient(
        token_scopes: Any, required_scopes: Collection[str] | None
    ) -> bool:
        from authlib.oauth2.rfc6749.util import scope_to_list

        if not required_scopes:
            return False

        scopes = scope_to_list(token_scopes)
        if not scopes:
            return True

        granted_scopes = set(scopes)
        for scope in required_scopes:
            resource_scopes = set(scope_to_list(scope))
            if granted_scopes.issuperset(resource_scopes):
                return False

        return True

    async def authenticate_token(self, token_string: str) -> AccessTokenT | None:
        raise NotImplementedError()

    async def validate_request(self, request: _ResourceRequest) -> None:
        """Validate the resource request itself, if needed."""

    async def validate_token(
        self,
        token: AccessTokenT | None,
        scopes: Collection[str] | None,
        request: _ResourceRequest,
        **kwargs: Any,
    ) -> None:
        raise NotImplementedError()


class ResourceProtector(Generic[AccessTokenT]):
    def __init__(self) -> None:
        self._token_validators: dict[str, TokenValidator[AccessTokenT]] = {}
        self._default_realm: str | None = None
        self._default_auth_type: str | None = None
        self._extensions: list[Callable[[ResourceProtector[AccessTokenT]], object]] = []

    def register_extension(
        self, extension: Callable[["ResourceProtector[AccessTokenT]"], object]
    ) -> None:
        extension(self)
        self._extensions.append(extension)

    def register_token_validator(self, validator: TokenValidator[AccessTokenT]) -> None:
        if not self._default_auth_type:
            self._default_realm = validator.realm
            self._default_auth_type = validator.TOKEN_TYPE

        if validator.TOKEN_TYPE not in self._token_validators:
            self._token_validators[validator.TOKEN_TYPE] = validator

    def get_token_validator(self, token_type: str) -> TokenValidator[AccessTokenT]:
        validator = self._token_validators.get(token_type.lower())
        if not validator:
            raise MissingAuthorizationError(
                self._default_auth_type, self._default_realm
            )
        return validator

    def parse_request_authorization(
        self, request: _ResourceRequest
    ) -> tuple[TokenValidator[AccessTokenT], str]:
        auth = request.headers.get("Authorization")
        if not auth:
            raise MissingAuthorizationError(
                self._default_auth_type, self._default_realm
            )

        token_parts = auth.split(None, 1)
        if len(token_parts) != 2:
            raise MissingAuthorizationError(
                self._default_auth_type, self._default_realm
            )

        token_type, token_string = token_parts
        validator = self.get_token_validator(token_type)
        return validator, token_string

    async def validate_request(
        self,
        scopes: Collection[str] | None,
        request: _ResourceRequest,
        **kwargs: Any,
    ) -> AccessTokenT:
        validator, token_string = self.parse_request_authorization(request)
        await maybe_await(validator.validate_request(request))
        token = await maybe_await(validator.authenticate_token(token_string))
        await maybe_await(validator.validate_token(token, scopes, request, **kwargs))
        return cast(AccessTokenT, token)

    async def acquire_request_token(
        self,
        request: OAuth2Request[Any, Any],
        scopes: Collection[str] | None = None,
    ) -> AccessTokenT:
        return await self.validate_request(scopes, request)
