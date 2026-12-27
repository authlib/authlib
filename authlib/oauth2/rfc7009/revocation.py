from typing import Any
from typing import ClassVar
from typing import Generic
from typing import cast

from ..rfc6749 import InvalidGrantError
from ..rfc6749 import InvalidRequestError
from ..rfc6749 import JsonResponse
from ..rfc6749 import OAuth2Request
from ..rfc6749 import TokenEndpoint
from ..rfc6749 import TokenFormat
from ..rfc6749 import UnsupportedTokenTypeError
from ..rfc6749._typevars import ClientT
from ..rfc6749._typevars import TokenT
from ..rfc6749._typevars import UserT
from ..rfc6749.util import _DefaultMethods


class RevocationTokenFormat(TokenFormat):
    """Base class for a token format that the revocation endpoint handles.
    Register it with
    :meth:`~authlib.oauth2.rfc6749.TokenEndpoint.register_token_format`.
    The tokens of the registered formats that do not inherit from this class
    get an ``unsupported_token_type`` error, per :rfc:`7009#section-2.2.1`.
    """

    def revoke_token(self, token: Any, request: OAuth2Request[Any, Any]) -> None:
        """Revoke a token of this format.

        :param token: The token returned by
            :meth:`~authlib.oauth2.rfc6749.TokenFormat.query_token`.
        :param request: The revocation request.
        """
        raise NotImplementedError()


class RevocationEndpoint(
    TokenEndpoint[ClientT, UserT, TokenT], Generic[ClientT, UserT, TokenT]
):
    """Implementation of revocation endpoint which is described in
    :rfc:`7009`.
    """

    #: Endpoint name to be registered
    ENDPOINT_NAME = "revocation"
    _METADATA_NAME: ClassVar[str | None] = "revocation"

    #: Per :rfc:`RFC 7009 §2.1 <7009#section-2.1>`, the server authenticates
    #: confidential clients, and per :rfc:`RFC 7009 §5 <7009#section-5>`,
    #: public clients can revoke their tokens too. A client can restrict its
    #: own method with ``check_endpoint_auth_method``.
    CLIENT_AUTH_METHODS: list[str] = _DefaultMethods(
        ["client_secret_basic", "client_secret_post", "none"]
    )
    _ACCEPT_PUBLIC_CLIENTS: ClassVar[bool] = True

    def authenticate_token(
        self, request: OAuth2Request[ClientT, UserT], client: ClientT
    ) -> TokenT | Any | None:
        """The client constructs the request by including the following
        parameters using the "application/x-www-form-urlencoded" format in
        the HTTP request entity-body:

        token
            REQUIRED.  The token that the client wants to get revoked.

        token_type_hint
            OPTIONAL.  A hint about the type of the token submitted for
            revocation.
        """
        self.check_params(request, client)
        token = self.search_token(request)
        if token is None:
            return None

        # Per RFC 7009 §2.2.1, the server may not support the revocation of
        # the presented token type.
        token_format = request.token_format
        if token_format is not None and not isinstance(
            token_format, RevocationTokenFormat
        ):
            raise UnsupportedTokenTypeError()

        if not token.check_client(client):
            raise InvalidGrantError()

        return token

    def check_params(
        self, request: OAuth2Request[ClientT, UserT], client: ClientT
    ) -> None:
        if "token" not in request.form:
            raise InvalidRequestError()

    def create_endpoint_response(
        self, request: OAuth2Request[ClientT, UserT]
    ) -> JsonResponse:
        """Validate revocation request and create the response for revocation.
        For example, a client may request the revocation of a refresh token
        with the following request::

            POST /revoke HTTP/1.1
            Host: server.example.com
            Content-Type: application/x-www-form-urlencoded
            Authorization: Basic czZCaGRSa3F0MzpnWDFmQmF0M2JW

            token=45ghiukldjahdnhzdauz&token_type_hint=refresh_token

        :returns: an :class:`~authlib.oauth2.rfc6749.OAuth2Response`
        """
        # The authorization server first validates the client credentials
        client = self.authenticate_endpoint_client(request)

        # then verifies whether the token was issued to the client making
        # the revocation request
        token = self.authenticate_token(request, client)

        # the authorization server invalidates the token
        if token is not None:
            if request.token_format is not None:
                token_format = cast(RevocationTokenFormat, request.token_format)
                token_format.revoke_token(token, request)
            else:
                self.revoke_token(token, request)

            self.server.send_signal(
                "after_revoke_token",
                token=token,
                client=client,
            )
        return JsonResponse({})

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
        :rfc:`7009#section-2.1`, the hint only changes the order of the search.
        The ``token_type_hint`` argument is the type to search, not the hint
        of the request.
        Only search the given type.
        """
        raise NotImplementedError()

    def revoke_token(
        self, token: TokenT, request: OAuth2Request[ClientT, UserT]
    ) -> None:
        """Mark token as revoked. Since token MUST be unique, it would be
        dangerous to delete it. Consider this situation:

        1. Jane obtained a token XYZ
        2. Jane revoked (deleted) token XYZ
        3. Bob generated a new token XYZ
        4. Jane can use XYZ to access Bob's resource

        It would be secure to mark a token as revoked::

            def revoke_token(self, token, request):
                token.access_token_revoked = True
                if request.refresh_token is not None:
                    token.refresh_token_revoked = True
                token.save()

        Per :rfc:`7009#section-2.1`, revoking a refresh token should also
        invalidate the access token. When the presented token is a refresh
        token, the endpoint saves it as ``request.refresh_token``. Do not use
        the hint, which may not match the presented token.
        """
        raise NotImplementedError()
