"""authlib.oauth2.rfc6749.resource_protector.
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Implementation of Accessing Protected Resources per :rfc:`6749#section-7`.
"""

from collections.abc import Callable
from collections.abc import Collection
from typing import Any
from typing import Generic
from typing import cast

from authlib.common.hooks import Hookable

from ._typevars import AccessTokenT
from .errors import MissingAuthorizationError
from .requests import JsonRequest
from .requests import OAuth2Request
from .util import _Scopes
from .util import scope_to_list

_ResourceRequest = JsonRequest | OAuth2Request[Any, Any]


class TokenValidator(Generic[AccessTokenT]):
    """Base token validator class. Subclass this validator to register
    into ResourceProtector instance.
    """

    TOKEN_TYPE: str = "bearer"

    def __init__(self, realm: str | None = None, **extra_attributes: Any):
        self.realm = realm
        self.extra_attributes = extra_attributes

    @staticmethod
    def scope_insufficient(
        token_scopes: str | _Scopes | None, required_scopes: Collection[str] | None
    ) -> bool:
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

    def authenticate_token(self, token_string: str) -> AccessTokenT | None:
        """A method to query token from database with the given token string.
        Developers MUST re-implement this method. For instance::

            def authenticate_token(self, token_string):
                return get_token_from_database(token_string)

        :param token_string: A string to represent the access_token.
        :return: token
        """
        raise NotImplementedError()

    def validate_request(self, request: _ResourceRequest) -> None:
        """A method to validate if the HTTP request is valid or not. Developers MUST
        re-implement this method.  For instance, your server requires a
        "X-Device-Version" in the header::

            def validate_request(self, request):
                if "X-Device-Version" not in request.headers:
                    raise InvalidRequestError()

        Usually, you don't have to detect if the request is valid or not. If you have
        to, you MUST re-implement this method.

        :param request: instance of HttpRequest
        :raise: InvalidRequestError
        """

    def validate_token(
        self,
        token: AccessTokenT | None,
        scopes: Collection[str] | None,
        request: _ResourceRequest,
    ) -> None:
        """A method to validate if the authorized token is valid, if it has the
        permission on the given scopes. Developers MUST re-implement this method.
        e.g, check if token is expired, revoked::

            def validate_token(self, token, scopes, request):
                if not token or token.is_expired() or token.is_revoked():
                    raise InvalidTokenError(
                        realm=self.realm, extra_attributes=self.extra_attributes
                    )
                if self.scope_insufficient(token.get_scope(), scopes):
                    raise InsufficientScopeError(
                        realm=self.realm, extra_attributes=self.extra_attributes
                    )
        """
        raise NotImplementedError()


class ResourceProtector(Hookable, Generic[AccessTokenT]):
    def __init__(self) -> None:
        super().__init__()
        self._token_validators: dict[str, TokenValidator[AccessTokenT]] = {}
        self._default_realm: str | None = None
        self._default_auth_type: str | None = None
        self._extensions: list[Callable[[ResourceProtector[AccessTokenT]], object]] = []

    def register_extension(
        self, extension: Callable[["ResourceProtector[AccessTokenT]"], object]
    ) -> None:
        """Register an extension that can configure this protector.

        An extension is a callable that receives the protector instance::

            resource_protector.register_extension(my_extension)
        """
        extension(self)
        self._extensions.append(extension)

    def register_token_validator(self, validator: TokenValidator[AccessTokenT]) -> None:
        """Register a token validator for a given Authorization type.
        Authlib has a built-in BearerTokenValidator per rfc6750.
        """
        if not self._default_auth_type:
            self._default_realm = validator.realm
            self._default_auth_type = validator.TOKEN_TYPE

        if validator.TOKEN_TYPE not in self._token_validators:
            self._token_validators[validator.TOKEN_TYPE] = validator

    def get_token_validator(self, token_type: str) -> TokenValidator[AccessTokenT]:
        """Get token validator from registry for the given token type."""
        validator = self._token_validators.get(token_type.lower())
        if not validator:
            # Per RFC 6750 §3.1, an unsupported authentication method is
            # handled like a request without authentication information.
            raise MissingAuthorizationError(
                self._default_auth_type, self._default_realm
            )
        return validator

    def parse_request_authorization(
        self, request: _ResourceRequest
    ) -> tuple[TokenValidator[AccessTokenT], str]:
        """Parse the token and token validator from request Authorization header.
        Here is an example of Authorization header::

            Authorization: Bearer a-token-string

        This method will parse this header, if it can find the validator for
        ``Bearer``, it will return the validator and ``a-token-string``.

        :return: validator, token_string
        :raise: MissingAuthorizationError
        """
        auth = request.headers.get("Authorization")
        if not auth:
            raise MissingAuthorizationError(
                self._default_auth_type, self._default_realm
            )

        # https://tools.ietf.org/html/rfc6749#section-7.1
        token_parts = auth.split(None, 1)
        if len(token_parts) != 2:
            raise MissingAuthorizationError(
                self._default_auth_type, self._default_realm
            )

        token_type, token_string = token_parts
        validator = self.get_token_validator(token_type)
        return validator, token_string

    def validate_request(
        self, scopes: Collection[str] | None, request: _ResourceRequest, **kwargs: Any
    ) -> AccessTokenT:
        """Validate the request and return a token."""
        validator, token_string = self.parse_request_authorization(request)
        validator.validate_request(request)
        token = validator.authenticate_token(token_string)
        validator.validate_token(token, scopes, request, **kwargs)
        return cast(AccessTokenT, token)

    def acquire_request_token(
        self, request: OAuth2Request[Any, Any], scopes: Collection[str] | None = None
    ) -> AccessTokenT:
        """Validate the access token of an OAuth 2.0 request and return it.
        Endpoints protected by an access token call this method. By default,
        it calls :meth:`validate_request`. The Flask and Django integrations
        call their ``acquire_token`` method instead. A custom integration with
        its own ``acquire_token`` method must do the same::

            def acquire_request_token(self, request, scopes=None):
                return self.acquire_token(scopes)

        :param request: OAuth2Request instance
        :param scopes: a list of scope values
        :return: token object
        """
        return self.validate_request(scopes, request)
