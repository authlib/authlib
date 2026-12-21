from typing import Any
from typing import Generic

from authlib.common.errors import ContinueIteration
from authlib.deprecate import deprecate
from authlib.oauth2.rfc6750.errors import InvalidTokenError

from ..rfc6749 import AuthorizationServer
from ..rfc6749 import JsonResponse
from ..rfc6749 import OAuth2Request
from ..rfc6749._typevars import ClientT
from ..rfc6749._typevars import UserT
from ..rfc7662 import IntrospectionEndpoint
from .access_tokens import JWTAccessTokens
from .claims import JWTAccessTokenClaims
from .claims import _is_access_token
from .claims import _read_unverified_access_token
from .token_validator import JWTBearerTokenValidator


class JWTIntrospectionEndpoint(
    IntrospectionEndpoint[ClientT, UserT, Any], Generic[ClientT, UserT]
):
    r"""Deprecated: register a :class:`~authlib.oauth2.rfc9068.JWTAccessTokens`
    token format on an :class:`~authlib.oauth2.rfc7662.IntrospectionEndpoint`
    instead. This class will be removed in 1.11.

    JWTIntrospectionEndpoint inherits from :ref:`specs/rfc7662`
    :class:`~authlib.oauth2.rfc7662.IntrospectionEndpoint` and implements the machinery
    to automatically process the JWT access tokens.

    :param issuer: The issuer identifier for which tokens will be introspected.

    :param \\*\\*kwargs: Other parameters are inherited from
        :class:`~authlib.oauth2.rfc7662.introspection.IntrospectionEndpoint`.

    ::

        class MyJWTAccessTokenIntrospectionEndpoint(JWTIntrospectionEndpoint):
            def get_jwks(self): ...

            def get_username(self, user_id): ...


        # endpoint dedicated to JWT access token introspection
        authorization_server.register_endpoint(
            MyJWTAccessTokenIntrospectionEndpoint(
                issuer="https://authorization-server.example.org",
            )
        )

        # another endpoint dedicated to refresh token introspection
        authorization_server.register_endpoint(MyRefreshTokenIntrospectionEndpoint)

    """

    #: Endpoint name to be registered
    ENDPOINT_NAME = "introspection"

    def __init__(
        self,
        issuer: str,
        server: AuthorizationServer[ClientT, UserT] | None = None,
        **kwargs: Any,
    ):
        deprecate(
            "'JWTIntrospectionEndpoint' is deprecated. Register a "
            "'JWTAccessTokens' token format on an 'IntrospectionEndpoint' instead.",
            version="1.11.0",
        )
        super().__init__(server=server, **kwargs)
        self.issuer = issuer

    def create_endpoint_response(
        self, request: OAuth2Request[ClientT, UserT]
    ) -> JsonResponse:
        """"""
        self._skip_other_tokens(request)

        client = self.authenticate_endpoint_client(request)
        token = self.authenticate_token(request, client)
        body = self.create_introspection_payload(token)
        return JsonResponse(body)

    def _skip_other_tokens(self, request: OAuth2Request[ClientT, UserT]) -> None:
        """Pass the other tokens to the next endpoint before the client is
        authenticated, so that the next endpoint authenticates it only once.
        The signature is verified after the client authentication.
        """
        if "token" not in request.form:
            return

        token = _read_unverified_access_token(request.form["token"])
        if token is None:
            raise ContinueIteration()

        # Per RFC 9068 §4, the issuer identifier MUST exactly match the
        # value of the iss claim.
        if token.claims.get("iss") != self.issuer:
            raise ContinueIteration()

    def authenticate_token(
        self, request: OAuth2Request[ClientT, UserT], client: ClientT
    ) -> JWTAccessTokenClaims | None:
        """"""
        self.check_params(request, client)

        validator = JWTBearerTokenValidator(issuer=self.issuer, resource_server=None)
        validator.get_jwks = self.get_jwks
        try:
            token = validator.authenticate_token(request.form["token"])

        # if the token is not a JWT, fall back to the regular flow
        except InvalidTokenError as exc:
            raise ContinueIteration() from exc

        # Per RFC 9068 §2.1, JWT access tokens have an at+jwt typ header.
        if not _is_access_token(token):
            raise ContinueIteration()

        if self.check_permission(token, client, request):
            return token

        return None

    def create_introspection_payload(
        self, token: JWTAccessTokenClaims | None
    ) -> dict[str, Any]:
        if not token:
            return {"active": False}

        access_tokens = JWTAccessTokens(self.issuer)
        access_tokens.get_username = self.get_username
        return access_tokens.introspect_token(token)

    def get_jwks(self) -> Any:
        """Return the JWKs that will be used to check the JWT access token signature.
        Developers MUST re-implement this method::

            def get_jwks(self):
                return load_jwks("jwks.json")
        """
        raise NotImplementedError()

    def get_username(self, user_id: str) -> str | None:
        """Returns an username from a user ID.
        Developers MAY re-implement this method::

            def get_username(self, user_id):
                return User.get(id=user_id).username
        """
        return None
