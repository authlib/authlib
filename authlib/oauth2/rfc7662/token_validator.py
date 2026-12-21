from collections.abc import Collection
from typing import Any
from typing import cast

from ..rfc6749 import TokenValidator
from ..rfc6749.resource_protector import _ResourceRequest
from ..rfc6750 import InsufficientScopeError
from ..rfc6750 import InvalidTokenError
from .models import IntrospectionToken


class IntrospectTokenValidator(TokenValidator[IntrospectionToken]):
    TOKEN_TYPE: str = "bearer"

    def introspect_token(self, token_string: str) -> dict[str, Any]:
        """Request introspection token endpoint with the given token string,
        authorization server will return token information in JSON format.
        Developers MUST implement this method before using it::

            def introspect_token(self, token_string):
                # for example, introspection token endpoint has limited
                # internal IPs to access, so there is no need to add
                # authentication.
                url = "https://example.com/oauth/introspect"
                resp = requests.post(url, data={"token": token_string})
                resp.raise_for_status()
                return resp.json()
        """
        raise NotImplementedError()

    def authenticate_token(self, token_string: str) -> IntrospectionToken:
        """Introspect the token string.

        A plain dict returned by :meth:`introspect_token` is wrapped in an
        :class:`IntrospectionToken`. Any other value is returned unchanged, so
        it should be an :class:`IntrospectionToken` or a subclass.

        :param token_string: the access token of the request.
        """
        token = self.introspect_token(token_string)
        if type(token) is dict:
            return IntrospectionToken(token)

        return cast(IntrospectionToken, token)

    def validate_token(
        self,
        token: IntrospectionToken | None,
        scopes: Collection[str] | None,
        request: _ResourceRequest,
    ) -> None:
        """Check that the token is active and has the requested scopes.

        :param token: the introspection response.
        :param scopes: the scopes the resource requires.
        :param request: the request to the resource.
        :raises InvalidTokenError: if the token is not active.
        :raises InsufficientScopeError: if the token lacks the scopes.
        """
        if not token or not token.get("active"):
            raise InvalidTokenError(
                realm=self.realm, extra_attributes=self.extra_attributes
            )
        if self.scope_insufficient(token.get("scope"), scopes):
            raise InsufficientScopeError(
                realm=self.realm, extra_attributes=self.extra_attributes
            )
