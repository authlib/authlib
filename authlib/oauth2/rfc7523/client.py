from __future__ import annotations

import logging
from typing import Any
from typing import ClassVar
from typing import Generic

from joserfc import jwk
from joserfc import jws
from joserfc import jwt
from joserfc.errors import JoseError
from joserfc.jwk import KeyFlexible
from joserfc.jwt import ClaimsOption
from joserfc.util import to_bytes

from authlib._joserfc_helpers import import_any_key
from authlib.common.encoding import json_loads
from authlib.deprecate import deprecate
from authlib.deprecate import overrides
from authlib.oauth2.rfc6749.keys import ClientKeysMixin
from authlib.oauth2.rfc6749.keys import client_key_resolver

from ..rfc6749 import InvalidClientError
from ..rfc6749 import OAuth2Request
from ..rfc6749._typevars import ClientT
from ..rfc6749.authenticate_client import _QueryClient

ASSERTION_TYPE = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
log = logging.getLogger(__name__)


class JWTBearerClientAssertion(ClientKeysMixin, Generic[ClientT]):
    """Implementation of Using JWTs for Client Authentication, which is
    defined by RFC7523.

    The assertions are verified with the keys of the client, from
    :meth:`~authlib.oauth2.rfc6749.ClientMixin.get_jwks`. Assertions signed
    with an HMAC algorithm are rejected, unless :meth:`resolve_client_secret`
    returns a secret.

    The clients registered with the ``client_assertion_jwt`` method can use it.
    For the ``client_secret_jwt`` and ``private_key_jwt`` methods of OpenID
    Connect, use :class:`~authlib.oidc.core.ClientSecretJWTAuthentication` and
    :class:`~authlib.oidc.core.PrivateKeyJWTAuthentication`.
    """

    #: Value of ``client_assertion_type`` of JWTs
    CLIENT_ASSERTION_TYPE: str = ASSERTION_TYPE
    #: Name of the client authentication method
    CLIENT_AUTH_METHOD: ClassVar[str] = "client_assertion_jwt"
    #: Allowed signing algorithms. ``None`` allows the algorithms that joserfc
    #: recommends.
    ALGORITHMS: list[str] | None = None

    def __init__(self, *, validate_jti: bool = True, leeway: int = 60):
        self._validate_jti = validate_jti
        # A small allowance of time, typically no more than a few minutes,
        # to account for clock skew. The default is 60 seconds.
        self.leeway = leeway

    def __init_subclass__(cls, **kwargs: Any) -> None:
        super().__init_subclass__(**kwargs)
        if overrides(cls, "resolve_client_public_key", JWTBearerClientAssertion):
            deprecate(
                f"'{cls.__name__}.resolve_client_public_key' is deprecated. "
                "Implement 'get_jwks' on the client model, or override "
                "'resolve_client_jwks'. Override 'resolve_client_secret' to "
                "accept HMAC algorithms.",
                version="1.11",
            )

    def __call__(
        self, query_client: _QueryClient[ClientT], request: OAuth2Request[ClientT, Any]
    ) -> ClientT | None:
        data = request.form
        assertion_type = data.get("client_assertion_type")
        assertion = data.get("client_assertion")
        if assertion_type == ASSERTION_TYPE and assertion:
            _, claims = self.extract_assertion(assertion)
            # "sub" is read before the signature and the claims are verified,
            # so it cannot be assumed to be present nor to be a string.
            if "sub" not in claims:
                raise InvalidClientError(description="Missing claim: 'sub'")

            client_id = claims["sub"]
            if not isinstance(client_id, str):
                raise InvalidClientError(description="Invalid claim: 'sub'")

            client = query_client(client_id)
            if not client:
                raise InvalidClientError(
                    description="The client does not exist on this server."
                )

            # Per RFC 7591 §2, token_endpoint_auth_method is the authentication
            # method of the client at the token endpoint.
            if not client.check_endpoint_auth_method(self.CLIENT_AUTH_METHOD, "token"):
                log.debug("Authenticate via %r failed", self.CLIENT_AUTH_METHOD)
                return None

            key = self._get_verification_key(client)
            request.client = client
            self.process_assertion_claims(assertion, key)
            return self.authenticate_client(client)

        log.debug("Authenticate via %r failed", self.CLIENT_AUTH_METHOD)
        return None

    def verify_claims(self, claims: jwt.Claims) -> None:
        audiences = self.get_audiences()
        if not audiences:
            raise InvalidClientError(
                description="No audience identifiers configured for this authorization server."
            )

        # iss and sub MUST be the client_id
        options: dict[str, ClaimsOption] = {
            "iss": {"essential": True},
            "sub": {"essential": True},
            "aud": {"essential": True, "values": audiences},
            "exp": {"essential": True},
        }
        claims_requests = jwt.JWTClaimsRegistry(now=None, leeway=self.leeway, **options)

        try:
            claims_requests.validate(claims)
        except JoseError as e:
            log.debug("Assertion Error: %r", e)
            raise InvalidClientError(description=e.description) from e

        if claims["sub"] != claims["iss"]:
            raise InvalidClientError(description="Issuer and Subject MUST match.")

        if self._validate_jti:
            if "jti" not in claims:
                raise InvalidClientError(description="Missing JWT ID.")

            if not self.validate_jti(claims, claims["jti"]):
                raise InvalidClientError(description="JWT ID is used before.")

    def get_audiences(self) -> list[str]:
        """Return a list of valid audience identifiers for this authorization
        server. Per RFC 7523 Section 3, the audience identifies the
        authorization server as an intended audience.

        Developers MUST implement this method to return a non-empty list::

            def get_audiences(self):
                return ["https://example.com/oauth/token", "https://example.com"]

        If this method returns an empty list, the assertion is rejected with
        an ``invalid_client`` error.

        :return: list of valid audience strings
        """
        raise NotImplementedError()  # pragma: no cover

    def process_assertion_claims(
        self, assertion: str, resolve_key: KeyFlexible
    ) -> dict[str, Any]:
        """Extract JWT payload claims from request "assertion", per
        :rfc:`7523#section-3.1`.

        :param assertion: assertion string value in the request
        :param resolve_key: function to resolve the sign key
        :return: JWTClaims
        :raise: InvalidClientError
        """
        try:
            token = jwt.decode(assertion, resolve_key, algorithms=self.ALGORITHMS)
        except JoseError as e:
            log.debug("Assertion Error: %r", e)
            raise InvalidClientError(description=e.description) from e

        self.verify_claims(token.claims)
        return token.claims

    def authenticate_client(self, client: ClientT) -> ClientT:
        if client.check_endpoint_auth_method(self.CLIENT_AUTH_METHOD, "token"):
            return client

        raise InvalidClientError(
            description=f"The client cannot authenticate with method: {self.CLIENT_AUTH_METHOD}"
        )

    def extract_assertion(
        self, assertion: str
    ) -> tuple[dict[str, Any], dict[str, Any]]:
        try:
            obj = jws.extract_compact(to_bytes(assertion))
        except JoseError as e:
            log.debug("Assertion Error: %r", e)
            raise InvalidClientError(description="Invalid JWT assertion.") from e

        try:
            claims = json_loads(obj.payload)
        except ValueError:
            raise InvalidClientError(description="Invalid JWT payload.") from None

        if not isinstance(claims, dict):
            raise InvalidClientError(description="Invalid JWT payload.")

        return obj.headers(), claims

    def validate_jti(self, claims: dict[str, Any], jti: str) -> bool:
        """Validate if the given ``jti`` value is used before. Developers
        MUST implement this method. Keep the ``jti`` until the assertion
        expires, that is until ``exp`` plus ``leeway``::

            def validate_jti(self, claims, jti):
                key = "jti:{}-{}".format(claims["sub"], jti)
                timeout = claims["exp"] - int(time.time()) + self.leeway
                return bool(redis.set(key, 1, ex=max(timeout, 1), nx=True))
        """
        raise NotImplementedError()

    def resolve_client_public_key(self, client: ClientT) -> jwk.Key | jwk.KeySet:
        """Deprecated: implement
        :meth:`~authlib.oauth2.rfc6749.ClientMixin.get_jwks` instead, or
        override :meth:`resolve_client_jwks`. Override
        :meth:`resolve_client_secret` to accept HMAC algorithms. This method
        will be removed in 1.11.
        """
        raise NotImplementedError()

    def _get_verification_key(self, client: ClientT) -> Any:
        """Return the key, or the key callable, that verifies the assertions
        of a client."""
        if overrides(self, "resolve_client_public_key", JWTBearerClientAssertion):
            return import_any_key(self.resolve_client_public_key(client))

        return client_key_resolver(self, client)
