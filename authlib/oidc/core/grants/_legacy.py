import time
from typing import TYPE_CHECKING
from typing import Any
from typing import ClassVar
from typing import Generic

from authlib._joserfc_helpers import import_any_key
from authlib.deprecate import deprecate
from authlib.deprecate import overrides
from authlib.oauth2 import OAuth2Request
from authlib.oauth2.rfc6749._typevars import ClientT
from authlib.oauth2.rfc6749.keys import ServerKeysMixin
from authlib.oidc.core.keys import ClientAlgorithmMixin
from authlib.oidc.core.keys import OpenIDClientKeysMixin
from authlib.oidc.core.keys import server_signing_key
from authlib.oidc.core.keys import server_verification_key


class LegacyMixin(
    ServerKeysMixin, OpenIDClientKeysMixin, ClientAlgorithmMixin, Generic[ClientT]
):
    """The ID token settings of the OpenID Connect grants and extensions.
    Its type argument is the client model."""

    DEFAULT_EXPIRES_IN: ClassVar[int] = 3600

    # Per OpenID Connect Registration §2, the default ID token algorithm is
    # RS256.
    CLIENT_ALGORITHM_METADATA = "id_token_signed_response_alg"
    DEFAULT_ALGORITHM = "RS256"

    if TYPE_CHECKING:

        def get_client_algorithm(self, client: ClientT) -> str: ...

    def __init_subclass__(cls, **kwargs: Any) -> None:
        super().__init_subclass__(**kwargs)
        if overrides(cls, "resolve_client_private_key", LegacyMixin):
            deprecate(
                "'resolve_client_private_key' is deprecated. Implement "
                "'resolve_jwks' on the authorization server and "
                "'get_client_secret' on the client model.",
                version="1.11",
            )

    def resolve_client_private_key(self, client: ClientT) -> Any:
        """Deprecated: implement
        :meth:`~authlib.oauth2.rfc6749.AuthorizationServer.resolve_jwks` and
        :meth:`~authlib.oauth2.rfc6749.ClientMixin.get_client_secret` instead.
        This method will be removed in 1.11.

        When a subclass implements it, its key signs the ID tokens and
        verifies the ``id_token_hint`` parameter.
        """
        raise NotImplementedError()

    def _get_id_token_signing_key(self, client: ClientT, alg: str) -> Any:
        """Return the key that signs the ID tokens of a client."""
        if overrides(self, "resolve_client_private_key", LegacyMixin):
            return import_any_key(self.resolve_client_private_key(client))

        return server_signing_key(self, alg, client)

    def _get_id_token_verification_key(self, client: ClientT, alg: str) -> Any:
        """Return the keys that verify the ID tokens of a client."""
        if overrides(self, "resolve_client_private_key", LegacyMixin):
            return import_any_key(self.resolve_client_private_key(client))

        return server_verification_key(self, alg, client)

    def get_client_claims(self, client: ClientT) -> dict[str, Any]:
        """Return the default client claims for encoding the ``id_token``. Developers
        MUST implement this method in subclass, e.g.::

            def get_client_claims(self, client):
                return {
                    "iss": "your-service-url",
                    "aud": client.get_client_id(),
                }

        Per OpenID Connect Core §2, ``aud`` can be a single string or a list.
        Without ``aud``, the ID token has ``client_id`` as a single string.
        """
        raise NotImplementedError()

    def get_encode_header(self, client: ClientT) -> dict[str, Any]:
        return {"alg": self.get_client_algorithm(client)}

    def get_compatible_claims(
        self, request: OAuth2Request[ClientT, Any]
    ) -> dict[str, Any]:
        now = int(time.time())
        assert request.client is not None

        claims = dict(self.get_client_claims(request.client))
        claims.setdefault("iat", now)
        claims.setdefault("exp", now + self.DEFAULT_EXPIRES_IN)
        claims.setdefault("auth_time", now)
        claims.setdefault("aud", request.client.get_client_id())
        return claims
