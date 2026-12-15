from collections.abc import Callable
from collections.abc import Sequence
from typing import Any
from typing import Generic

from joserfc import jws
from joserfc.errors import JoseError

from authlib.common.encoding import to_bytes
from authlib.oauth2.rfc6749 import AuthorizationServer
from authlib.oauth2.rfc6749 import InvalidClientError
from authlib.oauth2.rfc6749 import OAuth2Request
from authlib.oauth2.rfc6749._typevars import ClientT

JWT_AUTH_METHODS = ("client_secret_jwt", "private_key_jwt")


class TokenEndpointAuthSigningAlg(Generic[ClientT]):
    """Authorization server extension for the ``token_endpoint_auth_signing_alg``
    client metadata of OpenID Connect Dynamic Client Registration 1.0 §2::

        authorization_server.register_extension(TokenEndpointAuthSigningAlg())

    At the token endpoint, a client that authenticates with
    ``client_secret_jwt`` or ``private_key_jwt`` must sign its assertion with
    its registered algorithm. Otherwise, it gets ``invalid_client``.
    """

    def __call__(self, authorization_server: AuthorizationServer[Any, Any]) -> None:
        authorization_server.register_hook(
            self.check_signing_alg,
            replace=AuthorizationServer.authenticate_client,
        )

    def check_signing_alg(
        self,
        authorization_server: AuthorizationServer[Any, Any],
        authenticate_client: Callable[..., ClientT],
        request: OAuth2Request[Any, Any],
        methods: Sequence[str],
        endpoint: str = "token",
    ) -> ClientT:
        """Authenticate the client, then check the algorithm of its assertion.

        :param authorization_server: The authorization server.
        :param authenticate_client: The ``authenticate_client`` method of the
            server.
        :param request: The OAuth 2 request.
        :param methods: The client authentication methods of the endpoint.
        :param endpoint: The name of the endpoint.
        :raises InvalidClientError: if the assertion is not signed with the
            registered algorithm
        """
        client = authenticate_client(request, methods, endpoint)
        # Per OIDC Registration §2, token_endpoint_auth_signing_alg applies to
        # the private_key_jwt and client_secret_jwt methods at the token endpoint.
        if endpoint != "token" or request.auth_method not in JWT_AUTH_METHODS:
            return client

        alg = self.get_client_token_endpoint_auth_signing_alg(client)
        if not alg:
            return client

        # Per OIDC Registration §2, the server MUST reject the assertions
        # signed with an algorithm other than token_endpoint_auth_signing_alg.
        if _assertion_alg(request) != alg:
            raise InvalidClientError(
                description="The assertion is not signed with the registered algorithm."
            )

        return client

    def get_client_token_endpoint_auth_signing_alg(self, client: ClientT) -> str | None:
        """Return the ``token_endpoint_auth_signing_alg`` of the client.
        When it returns ``None`` or an empty string, all the algorithms of the
        authentication method are accepted.

        By default, it reads ``client.client_metadata``. Override it when the
        client stores this value elsewhere::

            class MyTokenEndpointAuthSigningAlg(TokenEndpointAuthSigningAlg):
                def get_client_token_endpoint_auth_signing_alg(self, client):
                    return client.token_endpoint_auth_signing_alg
        """
        metadata = getattr(client, "client_metadata", None) or {}
        return metadata.get("token_endpoint_auth_signing_alg")


def _assertion_alg(request: OAuth2Request[Any, Any]) -> str | None:
    """Return the alg header of the client assertion, or None."""
    assertion = request.form.get("client_assertion")
    if not assertion:
        return None

    try:
        return jws.extract_compact(to_bytes(assertion)).headers().get("alg")
    except JoseError:
        return None
