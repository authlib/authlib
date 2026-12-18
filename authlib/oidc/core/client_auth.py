"""Client authentication methods of OpenID Connect Core 1.0 §9.

https://openid.net/specs/openid-connect-core-1_0.html#ClientAuthentication
"""

from joserfc.jwk import OctKey

from authlib.oauth2.rfc6749 import InvalidClientError
from authlib.oauth2.rfc7523 import JWTBearerClientAssertion


class ClientSecretJWTAuthentication(JWTBearerClientAssertion):
    """The ``client_secret_jwt`` client authentication method. The client
    signs the JWT with its secret, using an HMAC algorithm.

    Only clients registered with ``client_secret_jwt`` can use it::

        class MyClientSecretJWTAuthentication(ClientSecretJWTAuthentication):
            def get_audiences(self): ...

            def validate_jti(self, claims, jti): ...

            def resolve_client_secret(self, client):
                return client.client_secret


        authorization_server.register_client_auth_method(
            MyClientSecretJWTAuthentication.CLIENT_AUTH_METHOD,
            MyClientSecretJWTAuthentication(),
        )
    """

    CLIENT_AUTH_METHOD = "client_secret_jwt"
    ALGORITHMS = ["HS256", "HS384", "HS512"]

    def resolve_client_secret(self, client) -> str | bytes:
        """Return the secret of the client, in plain text. Developers MUST
        implement this method::

            def resolve_client_secret(self, client):
                return client.client_secret

        The server must be able to read the secret, so it cannot be stored as
        a hash.
        """
        raise NotImplementedError()

    def resolve_client_public_key(self, client):
        """Return the secret of the client as an ``OctKey``."""
        try:
            return OctKey.import_key(self.resolve_client_secret(client))
        except (TypeError, ValueError) as error:
            raise InvalidClientError(
                description="The client has no usable secret."
            ) from error


class PrivateKeyJWTAuthentication(JWTBearerClientAssertion):
    """The ``private_key_jwt`` client authentication method. The client signs
    the JWT with its private key, and the server verifies it with the public
    key of the client.

    Only clients registered with ``private_key_jwt`` can use it, and only with
    asymmetric algorithms::

        class MyPrivateKeyJWTAuthentication(PrivateKeyJWTAuthentication):
            def get_audiences(self): ...

            def validate_jti(self, claims, jti): ...

            def resolve_client_public_key(self, client):
                return KeySet.import_key_set(client.jwks)


        authorization_server.register_client_auth_method(
            MyPrivateKeyJWTAuthentication.CLIENT_AUTH_METHOD,
            MyPrivateKeyJWTAuthentication(),
        )
    """

    CLIENT_AUTH_METHOD = "private_key_jwt"
    ALGORITHMS = [
        "RS256",
        "RS384",
        "RS512",
        "PS256",
        "PS384",
        "PS512",
        "ES256",
        "ES384",
        "ES512",
        "Ed25519",
        "Ed448",
        "EdDSA",
    ]
