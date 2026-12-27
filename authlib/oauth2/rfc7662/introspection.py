import functools
from typing import Any
from typing import ClassVar
from typing import Generic
from typing import cast

from authlib.deprecate import deprecate

from ..rfc6749 import InvalidRequestError
from ..rfc6749 import JsonResponse
from ..rfc6749 import OAuth2Request
from ..rfc6749 import TokenEndpoint
from ..rfc6749 import TokenFormat
from ..rfc6749 import TokenMixin
from ..rfc6749._typevars import ClientT
from ..rfc6749._typevars import TokenT
from ..rfc6749._typevars import UserT


class IntrospectionTokenFormat(TokenFormat):
    """Base class for a token format that the introspection endpoint handles.
    Register it with
    :meth:`~authlib.oauth2.rfc6749.TokenEndpoint.register_token_format`.
    """

    def introspect_token(
        self, token: Any, request: OAuth2Request[Any, Any]
    ) -> dict[str, Any]:
        """Return the introspection response of a token of this format, as a
        dictionary following :rfc:`7662#section-2.2`. Return
        ``{"active": False}`` if the token is not active.

        :param token: The token returned by
            :meth:`~authlib.oauth2.rfc6749.TokenFormat.query_token`.
        :param request: The introspection request.
        """
        raise NotImplementedError()


class IntrospectionEndpoint(
    TokenEndpoint[ClientT, UserT, TokenT], Generic[ClientT, UserT, TokenT]
):
    """Implementation of introspection endpoint which is described in
    :rfc:`7662`.
    """

    #: Endpoint name to be registered
    ENDPOINT_NAME = "introspection"
    _METADATA_NAME: ClassVar[str | None] = "introspection"

    def authenticate_token(
        self, request: OAuth2Request[ClientT, UserT], client: ClientT
    ) -> TokenT | Any | None:
        """The protected resource calls the introspection endpoint using an HTTP
        ``POST`` request with parameters sent as
        "application/x-www-form-urlencoded" data. The protected resource sends a
        parameter representing the token along with optional parameters
        representing additional context that is known by the protected resource
        to aid the authorization server in its response.

        token
            **REQUIRED**  The string value of the token. For access tokens, this
            is the ``access_token`` value returned from the token endpoint
            defined in OAuth 2.0. For refresh tokens, this is the
            ``refresh_token`` value returned from the token endpoint as defined
            in OAuth 2.0.

        token_type_hint
            **OPTIONAL**  A hint about the type of the token submitted for
            introspection.
        """
        self.check_params(request, client)
        token = self.search_token(request)
        if token is None:
            return None

        if token is request.refresh_token:
            allowed = self.check_refresh_token_permission(token, client, request)
        else:
            allowed = self.check_permission(token, client, request)

        return token if allowed else None

    def _get_token_formats(self) -> list[TokenFormat]:
        """Ignore the registered formats that cannot introspect their tokens."""
        return [
            token_format
            for token_format in self.token_formats
            if isinstance(token_format, IntrospectionTokenFormat)
        ]

    def check_params(
        self, request: OAuth2Request[ClientT, UserT], client: ClientT
    ) -> None:
        params = request.form
        if "token" not in params:
            raise InvalidRequestError()

    def create_endpoint_response(
        self, request: OAuth2Request[ClientT, UserT]
    ) -> JsonResponse:
        """Validate introspection request and create the response.

        :returns: an :class:`~authlib.oauth2.rfc6749.OAuth2Response`
        """
        # The authorization server first validates the client credentials
        client = self.authenticate_endpoint_client(request)

        # then verifies whether the token was issued to the client making
        # the revocation request
        token = self.authenticate_token(request, client)

        if token is None:
            body = {"active": False}
        elif request.token_format is not None:
            token_format = cast(IntrospectionTokenFormat, request.token_format)
            body = token_format.introspect_token(token, request)
        elif token is request.refresh_token:
            body = self._create_refresh_token_payload(token)
        else:
            body = self.create_introspection_payload(token)

        return JsonResponse(body)

    def create_introspection_payload(self, token: TokenT | None) -> dict[str, Any]:
        # the token is not active, does not exist on this server, or the
        # protected resource is not allowed to introspect this particular
        # token, then the authorization server MUST return an introspection
        # response with the "active" field set to "false"
        if not token:
            return {"active": False}
        if token.is_expired() or token.is_revoked():
            return {"active": False}
        payload = self.introspect_token(token)
        if "active" not in payload:
            payload["active"] = True
        return payload

    def _create_refresh_token_payload(self, token: TokenT) -> dict[str, Any]:
        """Create the introspection response of a refresh token."""
        if not _is_refresh_token_active(token):
            return {"active": False}

        return {"active": True, **self.introspect_refresh_token(token)}

    def check_permission(
        self,
        token: TokenT | Any,
        client: ClientT,
        request: OAuth2Request[ClientT, UserT],
    ) -> bool:
        """Check if the request has permission to introspect the token. Developers
        MUST implement this method::

            def check_permission(self, token, client, request):
                if token.check_client(client):
                    return True

                return client.client_id in token.get_resource_servers()

        Per :rfc:`7662#section-4`, if the token can be used only at certain
        resource servers, check that it can be used at the one that sends the
        request. Otherwise, a resource server accepts the tokens issued for the
        other ones.

        The endpoint calls this method for all the tokens, whatever their
        format. For refresh tokens, it calls it from
        :meth:`check_refresh_token_permission`.

        :return: bool
        """
        raise NotImplementedError()

    def check_refresh_token_permission(
        self, token: TokenT, client: ClientT, request: OAuth2Request[ClientT, UserT]
    ) -> bool:
        """Check if the request has permission to introspect the refresh token.
        By default, only the client the refresh token was issued to has this
        permission, and :meth:`check_permission` must accept it too.

        Per :rfc:`6749#section-1.5`, refresh tokens are never sent to resource
        servers. The response does not tell that a token is a refresh token, so
        a resource server would accept it as an access token.

        :return: bool
        """
        return token.check_client(client) and self.check_permission(
            token, client, request
        )

    def query_token(self, token_string: str, token_type_hint: str) -> TokenT | None:
        """Get the token from database/storage by the given token string.
        Developers should implement this method::

            def query_token(self, token_string, token_type_hint):
                if token_type_hint == "access_token":
                    return Token.query_by_access_token(token_string)
                if token_type_hint == "refresh_token":
                    return Token.query_by_refresh_token(token_string)

        The endpoint calls this method for each type of
        :attr:`SUPPORTED_TOKEN_TYPES`, the type of the request hint first. Per
        :rfc:`7662#section-2.1`, the hint only changes the order of the search.
        The ``token_type_hint`` argument is the type to search, not the hint
        of the request.

        Only search the given type. If this method returns a refresh token for
        ``"access_token"``, the endpoint handles it as an access token, and a
        resource server can introspect it.
        """
        raise NotImplementedError()

    def introspect_token(self, token: TokenT) -> dict[str, Any]:
        """Read given token and return its introspection metadata as a
        dictionary following :rfc:`7662#section-2.2`::

            def introspect_token(self, token):
                return {
                    "active": True,
                    "client_id": token.client_id,
                    "token_type": token.token_type,
                    "username": get_token_username(token),
                    "scope": token.get_scope(),
                    "sub": get_token_user_sub(token),
                    "aud": token.get_resource_servers(),
                    "iss": "https://server.example.com/",
                    "exp": token.expires_at,
                    "iat": token.issued_at,
                }
        """
        raise NotImplementedError()

    def introspect_refresh_token(self, token: TokenT) -> dict[str, Any]:
        """Return the introspection metadata of an active refresh token. By
        default, it returns the result of :meth:`introspect_token` without
        ``exp`` and ``token_type``, which describe the access token. If your
        refresh tokens expire, return their own ``exp``::

            def introspect_refresh_token(self, token):
                return {
                    "client_id": token.client_id,
                    "scope": token.get_scope(),
                    "exp": token.refresh_token_expires_at,
                }
        """
        payload = self.introspect_token(token)
        return {
            key: value
            for key, value in payload.items()
            if key not in ("exp", "token_type")
        }


def _is_refresh_token_active(token: TokenMixin) -> bool:
    """Tell if a refresh token is active, with the 1.9 behavior as a fallback."""
    is_active = getattr(token, "is_refresh_token_active", None)
    if is_active is not None:
        try:
            return is_active()
        except NotImplementedError:
            pass

    _deprecate_missing_refresh_token_active()
    return not token.is_expired() and not token.is_revoked()


@functools.cache
def _deprecate_missing_refresh_token_active() -> None:
    """Warn once that the token model lacks ``is_refresh_token_active``."""
    deprecate(
        "Implement 'is_refresh_token_active' in your token model. Until then, "
        "a refresh token is inactive once its access token is expired or revoked.",
        version="1.11.0",
    )
