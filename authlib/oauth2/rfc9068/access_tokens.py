from typing import Any

from joserfc.errors import ClaimError

from authlib._joserfc_helpers import import_any_key
from authlib.deprecate import deprecate
from authlib.deprecate import overrides
from authlib.oauth2.rfc6749.keys import ServerKeysMixin
from authlib.oauth2.rfc6750.errors import InvalidTokenError

from ..rfc6749 import OAuth2Request
from ..rfc7662 import IntrospectionTokenFormat
from .claims import JWTAccessTokenClaims
from .claims import _read_unverified_access_token
from .token_validator import JWTBearerTokenValidator


class JWTAccessTokens(ServerKeysMixin, IntrospectionTokenFormat):
    """The JWT access tokens of :rfc:`9068`, as a token format for the
    introspection and revocation endpoints.

    :param issuer: The issuer identifier of the tokens.

    The access tokens are verified with the keys of the server, from
    :meth:`~authlib.oauth2.rfc6749.AuthorizationServer.resolve_jwks`.
    Override :meth:`resolve_jwks` to verify them with other keys.

    Register it on the endpoints, next to your own
    :meth:`~authlib.oauth2.rfc6749.TokenEndpoint.query_token` method for
    refresh tokens and opaque access tokens::

        jwt_access_tokens = JWTAccessTokens(issuer="https://auth.example.org")

        introspection_endpoint = MyIntrospectionEndpoint()
        introspection_endpoint.register_token_format(jwt_access_tokens)
        authorization_server.register_endpoint(introspection_endpoint)

        revocation_endpoint = MyRevocationEndpoint()
        revocation_endpoint.register_token_format(jwt_access_tokens)
        authorization_server.register_endpoint(revocation_endpoint)

    The introspection endpoint calls its
    :meth:`~authlib.oauth2.rfc7662.IntrospectionEndpoint.check_permission`
    method with the
    claims of the token, a ``JWTAccessTokenClaims``.
    JWT access tokens cannot be revoked: the revocation endpoint returns an
    ``unsupported_token_type`` error, per :rfc:`7009#section-2.2.1`.
    """

    TOKEN_TYPE = "access_token"

    def __init__(self, issuer: str):
        self.issuer = issuer

    def __init_subclass__(cls, **kwargs: Any) -> None:
        super().__init_subclass__(**kwargs)
        if overrides(cls, "get_jwks", JWTAccessTokens):
            deprecate(
                "'JWTAccessTokens.get_jwks' is deprecated. Implement "
                "'resolve_jwks' on the authorization server, or override "
                "'resolve_jwks'.",
                version="1.11",
            )

    def query_token(self, token_string: str) -> JWTAccessTokenClaims | None:
        """Return the claims of a JWT access token of this issuer with a valid
        signature, or ``None``.
        """
        token = _read_unverified_access_token(token_string)
        # Per RFC 9068 §4, the issuer identifier MUST exactly match the value
        # of the iss claim.
        if token is None or token.claims.get("iss") != self.issuer:
            return None

        validator = JWTBearerTokenValidator(issuer=self.issuer, resource_server=None)
        validator.get_jwks = self._get_verification_keys
        try:
            return validator.authenticate_token(token_string)
        except InvalidTokenError:
            return None

    def introspect_token(
        self,
        token: JWTAccessTokenClaims,
        request: OAuth2Request[Any, Any] | None = None,
    ) -> dict[str, Any]:
        """Return the introspection response of a JWT access token."""
        # Per RFC 7662 §2.3, an invalid token is not an error response. The
        # authorization server MUST respond with the active field set to false.
        try:
            token.validate()
        except ClaimError:
            return {"active": False}

        payload = {
            "active": True,
            "token_type": "Bearer",
            "client_id": token["client_id"],
            "sub": token["sub"],
            "aud": token["aud"],
            "iss": token["iss"],
            "exp": token["exp"],
            "iat": token["iat"],
        }

        if "scope" in token:
            payload["scope"] = token["scope"]

        if username := self.get_username(token["sub"]):
            payload["username"] = username

        return payload

    def get_jwks(self) -> Any:
        """Deprecated: implement
        :meth:`~authlib.oauth2.rfc6749.AuthorizationServer.resolve_jwks` instead,
        or override :meth:`resolve_jwks`. This method will be removed in 1.11.
        """
        raise NotImplementedError()

    def _get_verification_keys(self) -> Any:
        """Return the keys that verify the access tokens."""
        if overrides(self, "get_jwks", JWTAccessTokens):
            return self.get_jwks()

        return import_any_key(self.resolve_jwks())

    def get_username(self, user_id: str) -> str | None:
        """Returns an username from a user ID.
        Developers MAY re-implement this method::

            def get_username(self, user_id):
                return User.get(id=user_id).username
        """
        return None
