from typing import Any

from joserfc.errors import InvalidClaimError
from joserfc.jwt import JWTClaimsRegistry
from joserfc.jwt import Token

from authlib.common.encoding import json_loads
from authlib.common.encoding import to_bytes
from authlib.common.encoding import urlsafe_b64decode
from authlib.oauth2.claims import BaseClaims
from authlib.oauth2.claims import JWTClaims
from authlib.oauth2.claims import _ClaimType
from authlib.oauth2.rfc6749.models import ClientMixin

_ACCESS_TOKEN_TYPES = ("at+jwt", "application/at+jwt")


def _is_access_token(claims: Token | BaseClaims) -> bool:
    """Tell if the JWT header declares an access token."""
    typ = claims.header.get("typ")
    return isinstance(typ, str) and typ.lower() in _ACCESS_TOKEN_TYPES


def _read_unverified_access_token(token_string: str) -> Token | None:
    """Read a JWT access token without verifying its signature.

    Return None if the token is not a JWT access token.
    """
    parts = to_bytes(token_string).split(b".")
    if len(parts) != 3:
        return None

    try:
        header = json_loads(urlsafe_b64decode(parts[0]))
        claims = json_loads(urlsafe_b64decode(parts[1]))
    except ValueError:
        return None

    if not isinstance(header, dict) or not isinstance(claims, dict):
        return None

    token = Token(header, claims)
    # Per RFC 9068 §2.1, JWT access tokens have an at+jwt typ header.
    if not _is_access_token(token):
        return None

    return token


class JWTAccessTokenClaimsValidator(JWTClaimsRegistry):
    def validate_auth_time(self, auth_time: Any) -> None:
        if not isinstance(auth_time, (int, float)):
            raise InvalidClaimError("auth_time")
        self.check_value("auth_time", auth_time)

    def validate_amr(self, amr: Any) -> None:
        if not isinstance(amr, list):
            raise InvalidClaimError("amr", amr)


class JWTAccessTokenClaims(JWTClaims):
    registry_cls = JWTAccessTokenClaimsValidator
    # Per RFC 8693 §4.2, the value of the scope claim is a JSON string.
    CLAIM_TYPES: dict[str, _ClaimType] = {"scope": str}
    REGISTERED_CLAIMS = JWTClaims.REGISTERED_CLAIMS + [
        "client_id",
        "auth_time",
        "acr",
        "amr",
        "scope",
        "groups",
        "roles",
        "entitlements",
    ]

    def get_scope(self) -> str | None:
        """Return the value of the ``scope`` claim, or ``None`` if the token
        has no scope.
        """
        return self.get("scope")

    def check_client(self, client: ClientMixin) -> bool:
        """Tell if the token was issued to the given client, like
        :meth:`~authlib.oauth2.rfc6749.TokenMixin.check_client`.
        """
        return self.get("client_id") == client.get_client_id()

    def validate(self, now: int | None = None, leeway: int = 0) -> None:
        # Per RFC 9068 §4, the resource server MUST verify that the typ header
        # value is at+jwt or application/at+jwt.
        if not _is_access_token(self):
            raise InvalidClaimError("typ")

        super().validate(now, leeway)
