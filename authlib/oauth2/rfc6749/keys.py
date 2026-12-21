"""The keys of the authorization server and of the clients, for the modules
that sign or verify JWTs."""

from typing import Any

from joserfc.errors import MissingKeyError
from joserfc.jwk import GuestProtocol
from joserfc.jwk import Key
from joserfc.jwk import KeyCallable
from joserfc.jwk import KeySet

from authlib._joserfc_helpers import import_any_key
from authlib._joserfc_helpers import is_hmac_algorithm
from authlib._joserfc_helpers import secret_key
from authlib._joserfc_helpers import select_signing_key
from authlib.deprecate import overrides


class ServerKeysMixin:
    """The keys of the server, for a module that signs or verifies the JWTs
    of the server. By default, they come from
    :meth:`~authlib.oauth2.rfc6749.AuthorizationServer.resolve_jwks` and
    :meth:`~authlib.oauth2.rfc6749.AuthorizationServer.resolve_signing_key`.
    """

    #: The authorization server. It is set when the module is registered on
    #: the server.
    server: Any = None

    def resolve_jwks(self) -> Key | KeySet | None:
        """Return every key that the server publishes, retired keys included.
        They verify the JWTs that the server issued. By default, it calls
        :meth:`~authlib.oauth2.rfc6749.AuthorizationServer.resolve_jwks`.

        :return: a joserfc ``Key`` or ``KeySet``, or ``None``
        """
        return _get_server(self, "resolve_jwks").resolve_jwks()

    def resolve_signing_key(self, alg: str) -> Key:
        """Return the key that signs the JWTs of the server with ``alg``. By
        default, it calls
        :meth:`~authlib.oauth2.rfc6749.AuthorizationServer.resolve_signing_key`.
        When this class overrides :meth:`resolve_jwks`, it returns the key of
        :meth:`resolve_jwks` that can sign with ``alg`` instead.

        :param alg: the algorithm of the JWT, like ``RS256``
        :return: a joserfc ``Key``
        :raises joserfc.errors.MissingKeyError: if no key or several keys can
            sign with ``alg``
        """
        if overrides(self, "resolve_jwks", ServerKeysMixin):
            return select_signing_key(self.resolve_jwks(), alg)

        return _get_server(self, "resolve_signing_key").resolve_signing_key(alg)


class ClientKeysMixin:
    """The keys of the clients, for a module that verifies the JWTs of the
    clients.
    """

    def resolve_client_jwks(self, client: Any) -> Any:
        """Return the public keys of the client. They verify the JWTs that
        the client signs with an asymmetric algorithm. By default, it calls
        :meth:`~authlib.oauth2.rfc6749.ClientMixin.get_jwks`.

        :param client: the client
        :return: a joserfc ``Key`` or ``KeySet``, or ``None``
        """
        return client.get_jwks()

    def resolve_client_secret(self, client: Any) -> str | bytes | None:
        """Return the secret of the client, in plain text, to verify the JWTs
        that the client signs with an HMAC algorithm. A JWT signed with an
        HMAC algorithm is never verified with the keys of the client. By
        default, there is no secret, and these JWTs are rejected::

            def resolve_client_secret(self, client):
                return client.get_client_secret()

        :param client: the client
        :return: the secret, or ``None``
        """
        return None


def client_key_resolver(component: ClientKeysMixin, client: Any) -> KeyCallable:
    """Return a joserfc key callable that verifies a JWT of a client: with the
    client secret for an HMAC algorithm, with the keys of the client
    otherwise."""

    def resolve_key(obj: GuestProtocol) -> Any:
        if is_hmac_algorithm(obj.headers()["alg"]):
            return secret_key(
                component.resolve_client_secret(client),
                "No client secret to verify a JWT signed with an HMAC algorithm.",
            )

        key = import_any_key(component.resolve_client_jwks(client))
        if key is None:
            raise MissingKeyError(
                "No public key to verify a JWT signed with an asymmetric algorithm."
            )

        return key(obj) if callable(key) else key

    return resolve_key


def _get_server(component: object, method: str) -> Any:
    """Return the authorization server of a component."""
    server = getattr(component, "server", None)
    if server is None:
        raise NotImplementedError(
            f"Pass the authorization server as the 'server' parameter, or "
            f"override '{method}'."
        )

    return server
