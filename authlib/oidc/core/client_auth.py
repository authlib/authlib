"""Client authentication methods of OpenID Connect Core 1.0 §9.

https://openid.net/specs/openid-connect-core-1_0.html#ClientAuthentication
"""

from authlib.oauth2.rfc6749._typevars import ClientT
from authlib.oauth2.rfc7523 import JWTBearerClientAssertion

from .keys import OpenIDClientKeysMixin


class ClientSecretJWTAuthentication(
    OpenIDClientKeysMixin, JWTBearerClientAssertion[ClientT]
):
    """The ``client_secret_jwt`` client authentication method. The client
    signs the JWT with its secret, using an HMAC algorithm.

    Only clients registered with ``client_secret_jwt`` can use it. The JWTs
    are verified with the client secret, from
    :meth:`~authlib.oauth2.rfc6749.ClientMixin.get_client_secret`::

        class MyClientSecretJWTAuthentication(ClientSecretJWTAuthentication):
            def get_audiences(self): ...

            def validate_jti(self, claims, jti): ...


        authorization_server.register_client_auth_method(
            MyClientSecretJWTAuthentication.CLIENT_AUTH_METHOD,
            MyClientSecretJWTAuthentication(),
        )
    """

    CLIENT_AUTH_METHOD = "client_secret_jwt"
    ALGORITHMS = ["HS256", "HS384", "HS512"]


class PrivateKeyJWTAuthentication(JWTBearerClientAssertion[ClientT]):
    """The ``private_key_jwt`` client authentication method. The client signs
    the JWT with its private key, and the server verifies it with the public
    key of the client.

    Only clients registered with ``private_key_jwt`` can use it, and only with
    asymmetric algorithms. The JWTs are verified with the keys of the client,
    from :meth:`~authlib.oauth2.rfc6749.ClientMixin.get_jwks`::

        class MyPrivateKeyJWTAuthentication(PrivateKeyJWTAuthentication):
            def get_audiences(self): ...

            def validate_jti(self, claims, jti): ...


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
