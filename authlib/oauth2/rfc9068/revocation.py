from typing import Any
from typing import Generic
from typing import NoReturn

from authlib.common.errors import ContinueIteration
from authlib.deprecate import deprecate
from authlib.oauth2.rfc6750.errors import InvalidTokenError
from authlib.oauth2.rfc9068.claims import _is_access_token
from authlib.oauth2.rfc9068.claims import _read_unverified_access_token
from authlib.oauth2.rfc9068.token_validator import JWTBearerTokenValidator

from ..rfc6749 import AuthorizationServer
from ..rfc6749 import JsonResponse
from ..rfc6749 import OAuth2Request
from ..rfc6749 import UnsupportedTokenTypeError
from ..rfc6749._typevars import ClientT
from ..rfc6749._typevars import UserT
from ..rfc7009 import RevocationEndpoint


class JWTRevocationEndpoint(
    RevocationEndpoint[ClientT, UserT, Any], Generic[ClientT, UserT]
):
    r"""Deprecated: register a :class:`~authlib.oauth2.rfc9068.JWTAccessTokens`
    token format on a :class:`~authlib.oauth2.rfc7009.RevocationEndpoint`
    instead. This class will be removed in 1.11.

    JWTRevocationEndpoint inherits from :rfc:`7009`
    :class:`~authlib.oauth2.rfc7009.RevocationEndpoint`.

    The JWT access tokens cannot be revoked.
    If the submitted token is a JWT access token, then revocation returns
    an ``unsupported_token_type`` error.

    :param issuer: The issuer identifier.

    :param \\*\\*kwargs: Other parameters are inherited from
        :class:`~authlib.oauth2.rfc7009.RevocationEndpoint`.

    Plain text access tokens and other kind of tokens such as refresh_tokens
    will be ignored by this endpoint and passed to the next revocation endpoint::

        class MyJWTAccessTokenRevocationEndpoint(JWTRevocationEndpoint):
            def get_jwks(self): ...


        # endpoint dedicated to JWT access token revokation
        authorization_server.register_endpoint(
            MyJWTAccessTokenRevocationEndpoint(
                issuer="https://authorization-server.example.org",
            )
        )

        # another endpoint dedicated to refresh token revokation
        authorization_server.register_endpoint(MyRefreshTokenRevocationEndpoint)
    """

    def __init__(
        self,
        issuer: str,
        server: AuthorizationServer[ClientT, UserT] | None = None,
        **kwargs: Any,
    ):
        deprecate(
            "'JWTRevocationEndpoint' is deprecated. Register a "
            "'JWTAccessTokens' token format on a 'RevocationEndpoint' instead.",
            version="1.11.0",
        )
        super().__init__(server=server, **kwargs)
        self.issuer = issuer

    def create_endpoint_response(
        self, request: OAuth2Request[ClientT, UserT]
    ) -> JsonResponse:
        """"""
        self._skip_other_tokens(request)
        return super().create_endpoint_response(request)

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

    def authenticate_token(
        self, request: OAuth2Request[ClientT, UserT], client: ClientT
    ) -> NoReturn:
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

        # JWT access token cannot be revoked
        raise UnsupportedTokenTypeError()

    def get_jwks(self) -> Any:
        """Return the JWKs that will be used to check the JWT access token signature.
        Developers MUST re-implement this method::

            def get_jwks(self):
                return load_jwks("jwks.json")
        """
        raise NotImplementedError()
