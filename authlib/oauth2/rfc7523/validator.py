import logging
import time
from typing import Any
from typing import ClassVar

from joserfc import jwt
from joserfc.errors import JoseError
from joserfc.jwt import ClaimsOption

from authlib._joserfc_helpers import import_any_key
from authlib.deprecate import deprecate

from ..rfc6749 import ClientMixin
from ..rfc6749 import TokenMixin
from ..rfc6750 import BearerTokenValidator

logger = logging.getLogger(__name__)


class JWTBearerToken(TokenMixin, dict[str, Any]):
    def check_client(self, client: ClientMixin) -> bool:
        return self["client_id"] == client.get_client_id()

    def get_scope(self) -> str | None:
        return self.get("scope")

    def get_expires_in(self) -> int:
        return self["exp"] - self["iat"]

    def is_expired(self) -> bool:
        return self["exp"] < time.time()

    def is_revoked(self) -> bool:
        return False


class JWTBearerTokenValidator(BearerTokenValidator[JWTBearerToken]):
    """Validate JWT access tokens, such as those of ``JWTBearerTokenGenerator``.

    :param public_key: the key that verifies the token signature.
    :param issuer: the expected ``iss`` value.
    :param audience: the identifier of this resource server, as a string. When
        it is set, the ``aud`` claim must contain it. When it is not set, tokens
        with an ``aud`` claim are rejected.
    :param realm: the realm of the ``WWW-Authenticate`` header.
    :param leeway: the clock skew tolerance, in seconds.

    .. deprecated:: 1.10
        Use :class:`authlib.oauth2.rfc9068.JWTBearerTokenValidator`, which
        follows :rfc:`9068`.
    """

    TOKEN_TYPE: str = "bearer"
    token_cls: ClassVar[type[JWTBearerToken]] = JWTBearerToken

    def __init__(
        self,
        public_key: Any,
        issuer: str | None = None,
        realm: str | None = None,
        leeway: int = 60,
        audience: str | None = None,
        **extra_attributes: Any,
    ):
        deprecate(
            "'authlib.oauth2.rfc7523.JWTBearerTokenValidator' is deprecated, "
            "use 'authlib.oauth2.rfc9068.JWTBearerTokenValidator' instead.",
            version="2.0.0",
        )
        super().__init__(realm, **extra_attributes)
        self.public_key = import_any_key(public_key)
        self.leeway = leeway
        claims_options: dict[str, ClaimsOption] = {
            "exp": {"essential": True},
            "client_id": {"essential": True},
            "grant_type": {"essential": True},
        }
        if issuer:
            claims_options["iss"] = {"essential": True, "value": issuer}

        if audience:
            claims_options["aud"] = {"essential": True, "value": audience}

        self.claims_options = claims_options

    def authenticate_token(self, token_string: str) -> JWTBearerToken | None:
        try:
            token = jwt.decode(token_string, self.public_key)
        except JoseError as error:
            logger.debug("Authenticate token failed. %r", error)
            return None

        claims_requests = jwt.JWTClaimsRegistry(
            now=None, leeway=self.leeway, **self.claims_options
        )
        try:
            claims_requests.validate(token.claims)
        except JoseError as error:
            logger.debug("Authenticate token failed. %r", error)
            return None

        # Per RFC 7519 §4.1.3, if the principal processing the claim does not
        # identify itself with a value in the "aud" claim when this claim is
        # present, then the JWT MUST be rejected.
        if "aud" in token.claims and "aud" not in self.claims_options:
            logger.debug("Authenticate token failed. Unexpected 'aud' claim.")
            return None

        return JWTBearerToken(token.claims)
