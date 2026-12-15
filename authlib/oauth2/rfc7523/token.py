import time
from typing import Any
from typing import ClassVar

from joserfc import jwt

from authlib._joserfc_helpers import import_any_key
from authlib.deprecate import deprecate
from authlib.oauth2.rfc6750 import BearerTokenGenerator

from ..rfc6749 import ClientMixin


class JWTBearerTokenGenerator:
    """A JSON Web Token formatted bearer token generator for jwt-bearer grant type.
    This token generator can be registered into authorization server::

        authorization_server.register_token_generator(
            "urn:ietf:params:oauth:grant-type:jwt-bearer",
            JWTBearerTokenGenerator(private_rsa_key),
        )

    In this way, we can generate the token into JWT format. And we don't have to
    save this token into database, since it will be short time valid. Consider to
    rewrite ``JWTBearerGrant.save_token``::

        class MyJWTBearerGrant(JWTBearerGrant):
            def save_token(self, token):
                pass

    :param secret_key: private RSA key in bytes, JWK or JWK Set.
    :param issuer: a string or URI of the issuer
    :param alg: ``alg`` to use in JWT

    .. deprecated:: 1.10
        Use :class:`authlib.oauth2.rfc9068.JWTBearerTokenGenerator`, which
        follows :rfc:`9068`.
    """

    DEFAULT_EXPIRES_IN: ClassVar[int] = 3600

    def __init__(self, secret_key: Any, issuer: str | None = None, alg: str = "RS256"):
        deprecate(
            "'authlib.oauth2.rfc7523.JWTBearerTokenGenerator' is deprecated, "
            "use 'authlib.oauth2.rfc9068.JWTBearerTokenGenerator' instead.",
            version="1.11",
        )
        self.secret_key = import_any_key(secret_key)
        self.issuer = issuer
        self.alg = alg

    @staticmethod
    def get_allowed_scope(client: ClientMixin, scope: str | None) -> str | None:
        """Remove the scopes that the client may not use."""
        return BearerTokenGenerator.get_allowed_scope(client, scope)

    @staticmethod
    def get_sub_value(user: Any) -> str:
        """Return user's ID as ``sub`` value in token payload. For instance::

        @staticmethod
        def get_sub_value(user):
            return str(user.id)
        """
        return str(user.get_user_id())

    def get_token_data(
        self,
        grant_type: str,
        client: ClientMixin,
        expires_in: int,
        user: Any = None,
        scope: str | None = None,
    ) -> dict[str, Any]:
        issued_at = int(time.time())
        data: dict[str, Any] = {
            "scope": scope,
            "grant_type": grant_type,
            "iat": issued_at,
            "exp": issued_at + expires_in,
            "client_id": client.get_client_id(),
        }
        if self.issuer:
            data["iss"] = self.issuer

        if user:
            data["sub"] = self.get_sub_value(user)

        return data

    def generate(
        self,
        grant_type: str,
        client: ClientMixin,
        user: Any = None,
        scope: str | None = None,
        expires_in: int | None = None,
    ) -> dict[str, Any]:
        """Generate a bearer token for OAuth 2.0 authorization token endpoint.

        :param client: the client that making the request.
        :param grant_type: current requested grant_type.
        :param user: current authorized user.
        :param expires_in: if provided, use this value as expires_in.
        :param scope: current requested scope.
        :return: Token dict
        """
        scope = self.get_allowed_scope(client, scope)
        if expires_in is None:
            expires_in = self.DEFAULT_EXPIRES_IN

        token_data = self.get_token_data(grant_type, client, expires_in, user, scope)
        access_token = jwt.encode(
            {"alg": self.alg},
            claims=token_data,
            key=self.secret_key,
            algorithms=[self.alg],
        )
        token: dict[str, Any] = {
            "token_type": "Bearer",
            "access_token": access_token,
            "expires_in": expires_in,
        }
        if scope:
            token["scope"] = scope

        return token

    def __call__(
        self,
        grant_type: str,
        client: ClientMixin,
        user: Any = None,
        scope: str | None = None,
        expires_in: int | None = None,
        include_refresh_token: bool = True,
        request: Any = None,
    ) -> dict[str, Any]:
        """Generate a bearer token. See :meth:`generate`."""
        # there is absolutely no refresh token in JWT format
        return self.generate(grant_type, client, user, scope, expires_in)
