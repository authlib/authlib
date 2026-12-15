"""Identity Assertion JWT Authorization Grant (ID-JAG).

A draft IETF extension (``draft-ietf-oauth-identity-assertion-authz-grant``) that
enables cross-application access using identity assertions issued by an
external enterprise IdP.

Uses the same ``grant_type`` URI as RFC 7523
(``urn:ietf:params:oauth:grant-type:jwt-bearer``); differentiation is by
the ``typ: oauth-id-jag+jwt`` header in the JWT.

This grant is intentionally **not** a subclass of
:class:`~authlib.oauth2.rfc7523.JWTBearerGrant`: the two grants share
only the grant-type URI and a few trivial helpers.  Inheriting would
force ID-JAG to carry several RFC 7523 hooks
(``resolve_issuer_client``, ``resolve_client_public_key``,
``has_granted_permission``) that have no meaning in the ID-JAG
three-party model.
"""

import inspect
import logging
from collections.abc import Mapping
from typing import Any
from typing import ClassVar
from typing import Generic

from joserfc import jwk
from joserfc import jws
from joserfc import jwt
from joserfc.errors import JoseError
from joserfc.jwt import ClaimsOption
from joserfc.util import to_bytes

from authlib._joserfc_helpers import import_any_key
from authlib.common.encoding import json_loads
from authlib.common.security import generate_token
from authlib.deprecate import deprecate

from ..rfc6749 import BaseGrant
from ..rfc6749 import InvalidGrantError
from ..rfc6749 import InvalidRequestError
from ..rfc6749 import InvalidScopeError
from ..rfc6749 import JsonResponse
from ..rfc6749 import TokenEndpointMixin
from ..rfc6749 import UnauthorizedClientError
from ..rfc6749 import scope_to_list
from ..rfc6749._typevars import ClientT
from ..rfc6749._typevars import UserT
from ..rfc7523.assertion import sign_jwt_bearer_assertion
from ..rfc7523.jwt_bearer import JWT_BEARER_GRANT_TYPE

log = logging.getLogger(__name__)


class IDJAGGrant(
    BaseGrant[ClientT, UserT],
    TokenEndpointMixin[ClientT, UserT],
    Generic[ClientT, UserT],
):
    """Identity Assertion JWT Authorization Grant (ID-JAG).

    A 3-party JWT bearer grant where an external IdP issues the
    assertion and the ``client_id`` is decoupled from the issuer.  Uses
    the same grant type URI as RFC 7523; differentiation is by the
    ``typ: oauth-id-jag+jwt`` header in the JWT.

    Clients must authenticate at the token endpoint, and the assertion's
    ``client_id`` must match the authenticated client. The default method is
    ``client_secret_basic``; subclasses can configure other methods with
    ``TOKEN_ENDPOINT_AUTH_METHODS``.

    Subclasses **must** implement:

    - :meth:`get_audiences`
    - :meth:`resolve_issuer_key`
    - :meth:`resolve_user`
    - :meth:`check_jti`
    - :meth:`check_id_jag_permission`
    """

    #: Same grant_type URI as RFC 7523.  Cannot coexist with
    #: :class:`~authlib.oauth2.rfc7523.JWTBearerGrant` on the same server;
    #: register only one of them.
    GRANT_TYPE: ClassVar[str | None] = JWT_BEARER_GRANT_TYPE

    #: Required JWT ``typ`` header value per the ID-JAG draft.
    REQUIRED_TYP: ClassVar[str] = "oauth-id-jag+jwt"

    #: Essential claims required by the ID-JAG draft.
    CLAIMS_OPTIONS: ClassVar[dict[str, ClaimsOption]] = {
        "iss": {"essential": True},
        "sub": {"essential": True},
        "aud": {"essential": True},
        "exp": {"essential": True},
        "iat": {"essential": True},
        "jti": {"essential": True},
        "client_id": {"essential": True},
    }

    #: Clock-skew allowance, in seconds.
    LEEWAY: ClassVar[int] = 60

    _legacy_check_id_jag_permission: ClassVar[bool] = False

    def __init_subclass__(cls, **kwargs: Any) -> None:
        super().__init_subclass__(**kwargs)
        if (
            cls.authenticate_user is not IDJAGGrant.authenticate_user
            and cls.resolve_user is IDJAGGrant.resolve_user
        ):
            deprecate(
                "'IDJAGGrant.authenticate_user' is deprecated. Implement "
                "'resolve_user(claims)' instead, and resolve the user with the "
                "'iss' and 'sub' claims.",
                version="1.11",
            )

        if cls.check_id_jag_permission is not IDJAGGrant.check_id_jag_permission:
            signature = inspect.signature(cls.check_id_jag_permission)
            try:
                signature.bind(None, None, None, None, None)
                cls._legacy_check_id_jag_permission = False
            except TypeError:
                cls._legacy_check_id_jag_permission = True

            if cls._legacy_check_id_jag_permission:
                deprecate(
                    "'IDJAGGrant.check_id_jag_permission' without a 'claims' "
                    "argument is deprecated.",
                    version="1.11",
                )

    # ------------------------------------------------------------------
    # Static helper for producing assertions (for tests and clients)
    # ------------------------------------------------------------------

    @staticmethod
    def sign(
        key: Any,
        issuer: str,
        audience: str | list[str],
        subject: str,
        client_id: str,
        jti: str | None = None,
        issued_at: int | None = None,
        expires_at: int | None = None,
        claims: dict[str, Any] | None = None,
        **kwargs: Any,
    ) -> str:
        """Create a signed ID-JAG JWT assertion.

        :param key: signing key (private key or shared secret)
        :param issuer: ``iss`` claim - identifies the IdP
        :param audience: ``aud`` claim - the resource AS issuer identifier
        :param subject: ``sub`` claim - the end user (required)
        :param client_id: ``client_id`` claim - the client identifier at the
            resource AS
        :param jti: ``jti`` claim (auto-generated when *None*)
        :param issued_at: ``iat`` claim (defaults to now)
        :param expires_at: ``exp`` claim
        :param claims: additional claims dict
        :param kwargs: forwarded to ``sign_jwt_bearer_assertion``
            (e.g. ``alg="RS256"``)
        :return: compact-serialised JWT string
        """
        if not subject:
            raise ValueError("'subject' is required for ID-JAG assertions")

        header = kwargs.pop("header", {})
        header["typ"] = "oauth-id-jag+jwt"

        if claims is None:
            claims = {}
        claims["client_id"] = client_id
        if jti is None:
            jti = generate_token(36)
        claims["jti"] = jti

        return sign_jwt_bearer_assertion(
            key,
            issuer,
            audience,
            subject,
            issued_at,
            expires_at,
            claims,
            header=header,
            **kwargs,
        )

    # ------------------------------------------------------------------
    # Grant lifecycle
    # ------------------------------------------------------------------

    def validate_token_request(self) -> None:
        """Validate an ID-JAG token request.

        Authenticates the client, binds it to the assertion's ``client_id``
        claim, and enforces replay protection and the ID-JAG policy hook.
        """
        client = self.authenticate_token_endpoint_client()

        assertion = self.request.form.get("assertion")
        if not assertion:
            raise InvalidRequestError("Missing 'assertion' in request")

        claims = self._process_assertion_claims(assertion)
        self.request.id_jag_claims = claims  # ty: ignore[missing-attribute]

        client_id_claim = claims["client_id"]
        if client.get_client_id() != client_id_claim:
            raise InvalidGrantError(
                description="Authenticated client does not match 'client_id' claim"
            )

        assert self.GRANT_TYPE is not None
        if not client.check_grant_type(self.GRANT_TYPE):
            raise UnauthorizedClientError(
                f"The client is not authorized to use 'grant_type={self.GRANT_TYPE}'"
            )

        # Bind the assertion to its client before recording it as used.
        jti = claims["jti"]
        if not self.check_jti(claims, jti):
            raise InvalidGrantError(
                description="JWT has already been used (jti replay)"
            )

        self.request.client = client
        log.debug("Validate token request of %s", client)
        self.validate_requested_scope()
        self.request.scope = self._resolve_scope(claims)

        user = self.resolve_user(claims)
        if not user:
            raise InvalidGrantError(description="Invalid 'sub' value in assertion")

        scopes = scope_to_list(self.request.scope) or []
        if self._legacy_check_id_jag_permission:
            allowed = self.check_id_jag_permission(client, user, scopes)  # ty: ignore[missing-argument]
        else:
            allowed = self.check_id_jag_permission(client, user, scopes, claims)

        if not allowed:
            raise InvalidGrantError(
                description=(
                    "Permission denied: client is not authorized "
                    "for the requested resource"
                )
            )

        self.request.user = user

    def create_token_response(self) -> JsonResponse:
        """Issue an access token (no refresh token per the ID-JAG draft)."""
        token = self.generate_token(
            scope=self.request.scope,
            user=self.request.user,
            include_refresh_token=False,
        )
        log.debug("Issue token %r to %r", token, self.request.client)
        self.save_token(token)
        return JsonResponse(token, headers=self.TOKEN_RESPONSE_HEADER)

    # ------------------------------------------------------------------
    # JWT processing (internal)
    # ------------------------------------------------------------------

    def _process_assertion_claims(self, assertion: str) -> dict[str, Any]:
        """Extract, verify, and return JWT claims from ``assertion``."""
        headers, raw_claims = self._extract_assertion(assertion)
        self._validate_typ_header(headers)

        issuer = raw_claims.get("iss")
        if not issuer:
            raise InvalidGrantError(
                description="Missing required 'iss' claim in assertion"
            )

        if not isinstance(issuer, str):
            raise InvalidGrantError(description="Invalid 'iss' claim in assertion")

        key = import_any_key(self.resolve_issuer_key(issuer, headers))

        try:
            token = jwt.decode(assertion, key)
        except JoseError as e:
            log.debug("Assertion Error: %r", e)
            raise InvalidGrantError(description=e.description) from e
        except ValueError as e:
            log.debug("Assertion Error: %r", e)
            raise InvalidGrantError("Invalid JWT assertion") from None

        self._verify_claims(token.claims)

        return token.claims

    def _resolve_scope(self, claims: Mapping[str, Any]) -> str:
        """Return the scope of the access token.

        The scope is bounded by the scope claim of the assertion, and
        defaults to it. Without that claim, the requested scope is used.
        """
        requested = self.request.payload.scope
        if "scope" not in claims:
            return self.resolve_scope(requested)

        granted = claims["scope"]
        if not isinstance(granted, str):
            raise InvalidGrantError(description="Invalid 'scope' claim in assertion")

        if not requested:
            scope = granted
        else:
            # RFC 7521 §4.1: "the requested scope MUST be equal to or less than
            # the scope originally granted to the authorized accessor."
            if not set(scope_to_list(requested)).issubset(scope_to_list(granted)):
                raise InvalidScopeError(
                    description="The requested scope exceeds the 'scope' claim in assertion"
                )
            scope = requested

        if not scope_to_list(scope):
            return ""
        return self.resolve_scope(scope)

    def _extract_assertion(
        self, assertion: str
    ) -> tuple[dict[str, Any], dict[str, Any]]:
        try:
            obj = jws.extract_compact(to_bytes(assertion))
        except (JoseError, ValueError) as e:
            log.debug("Assertion Error: %r", e)
            raise InvalidGrantError(description="Invalid JWT assertion") from e

        try:
            claims = json_loads(obj.payload)
        except ValueError:
            raise InvalidGrantError(description="Invalid JWT payload.") from None

        if not isinstance(claims, dict):
            raise InvalidGrantError(description="Invalid JWT payload.")

        return obj.headers(), claims

    def _validate_typ_header(self, headers: Mapping[str, Any]) -> None:
        typ = headers.get("typ")
        if typ != self.REQUIRED_TYP:
            raise InvalidGrantError(
                description=f"Invalid 'typ' header: expected '{self.REQUIRED_TYP}'."
            ) from None

    def _verify_claims(self, claims: jwt.Claims) -> None:
        options = dict(self.CLAIMS_OPTIONS)
        audiences = self.get_audiences()
        if not audiences:
            raise InvalidGrantError(
                description="No audience identifiers configured for this authorization server."
            )
        options["aud"] = {"essential": True, "values": audiences}

        claims_requests = jwt.JWTClaimsRegistry(now=None, leeway=self.LEEWAY, **options)
        try:
            claims_requests.validate(claims)
        except JoseError as e:
            log.debug("Assertion Error: %r", e)
            raise InvalidGrantError(description=e.description) from e

        # Per draft-ietf-oauth-identity-assertion-authz-grant-06 §4.4.1, an
        # 'aud' array contains exactly one element.
        if isinstance(claims["aud"], list) and len(claims["aud"]) != 1:
            raise InvalidGrantError(
                description="The 'aud' claim must contain exactly one audience."
            )

        if "tenant" in claims and not isinstance(claims["tenant"], str):
            raise InvalidGrantError(description="Invalid 'tenant' claim in assertion")

        # Per draft-ietf-oauth-identity-assertion-authz-grant-06 §9.11, a
        # server that does not support the confirmation method in the 'cnf'
        # claim rejects the request. Authlib supports neither DPoP nor mTLS.
        if "cnf" in claims:
            raise InvalidGrantError(
                description="Unsupported confirmation method in the 'cnf' claim."
            )

    # ------------------------------------------------------------------
    # Application hooks
    #
    # All hooks below raise NotImplementedError and MUST be overridden by
    # application subclasses.  This follows the established Authlib
    # pattern (see authlib/oauth2/rfc7523/jwt_bearer.py:199 ff.) rather
    # than abc.abstractmethod, because grants compose via mixins and are
    # instantiated by the framework.
    # ------------------------------------------------------------------

    def get_audiences(self) -> list[str]:
        """Return the list of valid ``aud`` values for this AS.

        Per the ID-JAG draft, ``aud`` is the issuer identifier of the
        Resource Authorization Server. The returned list must be non-empty; ``aud`` validation is
        mandatory for ID-JAG assertions. If the list is empty, the assertion is
        rejected with an ``invalid_grant`` error.
        """
        raise NotImplementedError()

    def resolve_issuer_key(
        self, issuer: str, headers: dict[str, Any]
    ) -> jwk.Key | jwk.KeySet:
        """Return the IdP's public key(s) for the given ``issuer``.

        :param issuer: ``iss`` claim identifying the IdP
        :param headers: JWT headers (may contain ``kid``)
        """
        raise NotImplementedError()

    def resolve_user(self, claims: dict[str, Any]) -> UserT | None:
        """Return the user of the ID-JAG, or *None* to reject it.

        Per the ID-JAG draft -06 §3.1, ``sub`` is only unique within its issuer,
        and within its ``tenant`` for a multi-tenant issuer. When the server
        trusts several IdPs, resolve the user with the issuer too (§4.1)::

            def resolve_user(self, claims):
                return User.query.filter_by(
                    issuer=claims["iss"], sub=claims["sub"]
                ).first()

        For a multi-tenant issuer, also resolve the user within the ``tenant``
        claim (§4.4.1).

        :param claims: the verified claims of the ID-JAG
        :return: a user, or *None*
        """
        if type(self).authenticate_user is IDJAGGrant.authenticate_user:
            raise NotImplementedError()

        return self.authenticate_user(claims["sub"])

    def authenticate_user(self, subject: str) -> UserT | None:
        """Deprecated. Implement :meth:`resolve_user` instead.

        :param subject: the ``sub`` claim of the ID-JAG
        """
        raise NotImplementedError()

    def check_jti(self, claims: dict[str, Any], jti: str) -> bool:
        """Return *True* if ``jti`` has not been seen before (replay
        protection), *False* otherwise.

        Check and save the ``jti`` in one atomic operation. Otherwise, two
        simultaneous requests can use the same ID-JAG.
        """
        raise NotImplementedError()

    def check_id_jag_permission(
        self, client: ClientT, user: UserT, scopes: list[str], claims: dict[str, Any]
    ) -> bool:
        """Application policy: return *True* if *client* may act on
        behalf of *user* for *scopes*.

        :param client: the authenticated client
        :param user: the user returned by :meth:`resolve_user`
        :param scopes: the scopes of the access token
        :param claims: the verified claims of the ID-JAG, for a policy that
            depends on the issuer or the tenant
        """
        raise NotImplementedError()
