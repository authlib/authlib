"""The rules of OpenID Connect Core §10.1 and OpenID Connect Registration §2
on the keys and algorithms of the JWTs."""

from typing import Any

from authlib._joserfc_helpers import import_any_key
from authlib._joserfc_helpers import is_hmac_algorithm
from authlib._joserfc_helpers import secret_key
from authlib.oauth2.rfc6749.keys import ClientKeysMixin


class OpenIDClientKeysMixin(ClientKeysMixin):
    """The keys of the clients, for a module of OpenID Connect. Per OpenID
    Connect Core §10.1, the JWTs signed with an HMAC algorithm use the client
    secret.
    """

    def resolve_client_secret(self, client: Any) -> str | bytes | None:
        """Return the secret of the client, in plain text. Per OpenID Connect
        Core §10.1, it is the key of the JWTs signed with ``HS256``,
        ``HS384`` or ``HS512``, by the client or by the server. By default,
        it calls :meth:`~authlib.oauth2.rfc6749.ClientMixin.get_client_secret`.

        :param client: the client
        :return: the secret, or ``None``
        """
        return client.get_client_secret()


class ClientAlgorithmMixin:
    """The signing algorithm that a client registered for the JWTs of a
    module. Per OpenID Connect Registration §2, each kind of JWT has its own
    client metadata, like ``id_token_signed_response_alg`` for the ID tokens.
    """

    #: The client metadata that holds the algorithm of the JWTs of this module.
    CLIENT_ALGORITHM_METADATA: str | None = None

    #: The algorithm of the JWTs when the client did not register one.
    DEFAULT_ALGORITHM: str | None = None

    def get_client_algorithm(self, client: Any) -> str | None:
        """Return the algorithm of the JWTs of this module for a client: the
        client metadata in ``CLIENT_ALGORITHM_METADATA``, read in
        ``client.client_metadata`` or as an attribute of the client. Without
        it, the algorithm is ``DEFAULT_ALGORITHM``. Override this method when
        the client stores this value elsewhere::

            def get_client_algorithm(self, client):
                return client.settings["id_token_alg"]

        :param client: the client
        :return: the name of the algorithm, or ``None``
        """
        name = self.CLIENT_ALGORITHM_METADATA
        if name is None:
            return self.DEFAULT_ALGORITHM

        metadata = getattr(client, "client_metadata", None) or {}
        alg = metadata.get(name) or getattr(client, name, None)
        return alg or self.DEFAULT_ALGORITHM


def server_signing_key(component: Any, alg: str, client: Any) -> Any:
    """Return the key that signs a JWT of the server for a client: the client
    secret for an HMAC algorithm, the signing key of the server otherwise, or
    ``None`` for ``none``."""
    if alg == "none":
        return None

    # Per OpenID Connect Core §10.1, symmetric signatures use the octets of
    # the client_secret as the key.
    if is_hmac_algorithm(alg):
        return secret_key(
            component.resolve_client_secret(client),
            "No client secret to sign with an HMAC algorithm. Implement "
            "'get_client_secret' on the client model.",
        )

    return component.resolve_signing_key(alg)


def server_verification_key(component: Any, alg: str, client: Any) -> Any:
    """Return the keys that verify a JWT of the server for a client: the
    client secret for an HMAC algorithm, the published keys otherwise."""
    # Per OpenID Connect Core §10.1, symmetric signatures use the octets of
    # the client_secret as the key.
    if is_hmac_algorithm(alg):
        return secret_key(
            component.resolve_client_secret(client),
            "No client secret to verify a JWT signed with an HMAC algorithm.",
        )

    return import_any_key(component.resolve_jwks())
