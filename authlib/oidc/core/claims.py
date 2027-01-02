from __future__ import annotations

import hmac
from typing import Any
from typing import ClassVar

from joserfc.errors import InvalidClaimError
from joserfc.errors import MissingClaimError

from authlib.common.encoding import to_bytes
from authlib.common.language import is_valid_language_tag
from authlib.oauth2.claims import JWTClaims
from authlib.oauth2.rfc6749.util import normalize_response_type
from authlib.oauth2.rfc6749.util import scope_to_list

from .util import create_half_hash

__all__ = [
    "IDToken",
    "CodeIDToken",
    "RefreshIDToken",
    "ImplicitIDToken",
    "HybridIDToken",
    "UserInfo",
    "get_claim_cls_by_response_type",
]

_REGISTERED_CLAIMS = [
    "iss",
    "sub",
    "aud",
    "exp",
    "nbf",
    "iat",
    "auth_time",
    "nonce",
    "acr",
    "amr",
    "azp",
    "at_hash",
]


class IDToken(JWTClaims):
    ESSENTIAL_CLAIMS: list[str] = ["iss", "sub", "aud", "exp", "iat"]

    def validate(self, now: int | None = None, leeway: int = 0) -> None:
        for k in self.ESSENTIAL_CLAIMS:
            if k not in self:
                raise MissingClaimError(k)

        super().validate(now, leeway)
        self.validate_aud()
        self.validate_auth_time()
        self.validate_nonce()
        self.validate_amr()
        self.validate_azp()
        self.validate_at_hash()

    def validate_aud(self) -> None:
        """REQUIRED. Audience(s) that this ID Token is intended for. It MUST
        contain the OAuth 2.0 client_id of the Relying Party as an audience
        value. The Client MUST validate that the aud (audience) Claim contains
        its client_id value registered at the Issuer identified by the iss
        (issuer) Claim as an audience.
        """
        client_id = self.params.get("client_id")
        if not client_id:
            return

        aud = self["aud"]
        audiences = aud if isinstance(aud, list) else [aud]
        if client_id not in audiences:
            raise InvalidClaimError("aud")

    def validate_auth_time(self) -> None:
        """Time when the End-User authentication occurred. Its value is a JSON
        number representing the number of seconds from 1970-01-01T0:0:0Z as
        measured in UTC until the date/time. When a max_age request is made or
        when auth_time is requested as an Essential Claim, then this Claim is
        REQUIRED; otherwise, its inclusion is OPTIONAL.
        """
        if self.params.get("max_age") is not None and "auth_time" not in self:
            raise MissingClaimError("auth_time")

        if "auth_time" in self:
            auth_time = self["auth_time"]
            if isinstance(auth_time, bool) or not isinstance(auth_time, (int, float)):
                raise InvalidClaimError("auth_time")

    def validate_nonce(self) -> None:
        """String value used to associate a Client session with an ID Token,
        and to mitigate replay attacks. The value is passed through unmodified
        from the Authentication Request to the ID Token. If present in the ID
        Token, Clients MUST verify that the nonce Claim Value is equal to the
        value of the nonce parameter sent in the Authentication Request. If
        present in the Authentication Request, Authorization Servers MUST
        include a nonce Claim in the ID Token with the Claim Value being the
        nonce value sent in the Authentication Request. Authorization Servers
        SHOULD perform no other processing on nonce values used. The nonce
        value is a case sensitive string.
        """
        nonce_value = self.params.get("nonce")
        if nonce_value:
            if "nonce" not in self:
                raise MissingClaimError("nonce")
            if nonce_value != self["nonce"]:
                raise InvalidClaimError("nonce")

    def validate_amr(self) -> None:
        """OPTIONAL. Authentication Methods References. JSON array of strings
        that are identifiers for authentication methods used in the
        authentication. For instance, values might indicate that both password
        and OTP authentication methods were used. The definition of particular
        values to be used in the amr Claim is beyond the scope of this
        specification. Parties using this claim will need to agree upon the
        meanings of the values used, which may be context-specific. The amr
        value is an array of case sensitive strings.
        """
        if "amr" in self and not isinstance(self["amr"], list):
            raise InvalidClaimError("amr")

    def validate_azp(self) -> None:
        """OPTIONAL. Authorized party - the party to which the ID Token was
        issued. If present, it MUST contain the OAuth 2.0 Client ID of this
        party. This Claim is only needed when the ID Token has a single
        audience value and that audience is different than the authorized
        party. It MAY be included even when the authorized party is the same
        as the sole audience. The azp value is a case sensitive string
        containing a StringOrURI value.
        """
        aud = self.get("aud")
        client_id = self.params.get("client_id")
        required = bool(client_id) and isinstance(aud, list) and len(aud) > 1
        if required and "azp" not in self:
            raise MissingClaimError("azp")

        if "azp" in self and client_id and self["azp"] != client_id:
            raise InvalidClaimError("azp")

    def validate_at_hash(self) -> None:
        """OPTIONAL. Access Token hash value. Its value is the base64url
        encoding of the left-most half of the hash of the octets of the ASCII
        representation of the access_token value, where the hash algorithm
        used is the hash algorithm used in the alg Header Parameter of the
        ID Token's JOSE Header. For instance, if the alg is RS256, hash the
        access_token value with SHA-256, then take the left-most 128 bits and
        base64url encode them. The at_hash value is a case sensitive string.
        """
        access_token = self.params.get("access_token")
        if access_token and "at_hash" in self:
            at_hash = self["at_hash"]
            if not isinstance(at_hash, str) or not _verify_hash(
                at_hash, access_token, self.header["alg"]
            ):
                raise InvalidClaimError("at_hash")


class CodeIDToken(IDToken):
    RESPONSE_TYPES: ClassVar[tuple[str, ...]] = ("code",)
    REGISTERED_CLAIMS = _REGISTERED_CLAIMS


class RefreshIDToken(CodeIDToken):
    """Claims of an ID Token returned in a refresh token response.

    Per OpenID Connect Core §12.2, the ID Token is compared with the ID Token
    issued at the original authentication. Its claims are given as the
    ``original`` parameter.
    """

    def validate(self, now: int | None = None, leeway: int = 0) -> None:
        if not self.params.get("original"):
            raise ValueError("The claims of the original ID Token are required.")

        super().validate(now=now, leeway=leeway)
        self.validate_original_claims()

    def validate_original_claims(self) -> None:
        """Its iss, sub and aud Claim Values MUST be the same as in the ID
        Token issued when the original authentication occurred.
        """
        original = self.params["original"]
        for name in ("iss", "sub"):
            if self.get(name) != original.get(name):
                raise InvalidClaimError(name)

        if _audiences(self.get("aud")) != _audiences(original.get("aud")):
            raise InvalidClaimError("aud")

    def validate_auth_time(self) -> None:
        """If the ID Token contains an auth_time Claim, its value MUST
        represent the time of the original authentication. It is compared
        when the original ID Token has one too.
        """
        super().validate_auth_time()
        original = self.params["original"]
        if "auth_time" in self and "auth_time" in original:
            if self["auth_time"] != original["auth_time"]:
                raise InvalidClaimError("auth_time")

    def validate_nonce(self) -> None:
        """It SHOULD NOT have a nonce Claim, even when the original ID Token
        contained nonce. However, if it is present, its value MUST be the same
        as in the original ID Token.
        """
        original = self.params["original"]
        if "nonce" in self and self["nonce"] != original.get("nonce"):
            raise InvalidClaimError("nonce")


class ImplicitIDToken(IDToken):
    RESPONSE_TYPES: ClassVar[tuple[str, ...]] = ("id_token", "id_token token")
    ESSENTIAL_CLAIMS = ["iss", "sub", "aud", "exp", "iat", "nonce"]
    REGISTERED_CLAIMS = _REGISTERED_CLAIMS

    def validate_at_hash(self) -> None:
        """If the ID Token is issued from the Authorization Endpoint with an
        access_token value, which is the case for the response_type value
        id_token token, this is REQUIRED; it MAY NOT be used when no Access
        Token is issued, which is the case for the response_type value
        id_token.
        """
        access_token = self.params.get("access_token")
        if access_token and "at_hash" not in self:
            raise MissingClaimError("at_hash")
        super().validate_at_hash()


class HybridIDToken(ImplicitIDToken):
    RESPONSE_TYPES = ("code id_token", "code token", "code id_token token")
    REGISTERED_CLAIMS = _REGISTERED_CLAIMS + ["c_hash"]

    def validate(self, now: int | None = None, leeway: int = 0) -> None:
        super().validate(now=now, leeway=leeway)
        self.validate_c_hash()

    def validate_c_hash(self) -> None:
        """Code hash value. Its value is the base64url encoding of the
        left-most half of the hash of the octets of the ASCII representation
        of the code value, where the hash algorithm used is the hash algorithm
        used in the alg Header Parameter of the ID Token's JOSE Header. For
        instance, if the alg is HS512, hash the code value with SHA-512, then
        take the left-most 256 bits and base64url encode them. The c_hash
        value is a case sensitive string.
        If the ID Token is issued from the Authorization Endpoint with a code,
        which is the case for the response_type values code id_token and code
        id_token token, this is REQUIRED; otherwise, its inclusion is OPTIONAL.
        """
        code = self.params.get("code")
        if code:
            if "c_hash" not in self:
                raise MissingClaimError("c_hash")
            c_hash = self["c_hash"]
            if not isinstance(c_hash, str) or not _verify_hash(
                c_hash, code, self.header["alg"]
            ):
                raise InvalidClaimError("c_hash")


class UserInfo(dict[str, Any]):
    """The standard claims of a UserInfo object. Defined per `Section 5.1`_.

    .. _`Section 5.1`: http://openid.net/specs/openid-connect-core-1_0.html#StandardClaims
    """

    #: registered claims that UserInfo supports
    REGISTERED_CLAIMS: ClassVar[list[str]] = [
        "sub",
        "name",
        "given_name",
        "family_name",
        "middle_name",
        "nickname",
        "preferred_username",
        "profile",
        "picture",
        "website",
        "email",
        "email_verified",
        "gender",
        "birthdate",
        "zoneinfo",
        "locale",
        "phone_number",
        "phone_number_verified",
        "address",
        "updated_at",
    ]

    SCOPES_CLAIMS_MAPPING: dict[str, list[str]] = {
        "openid": ["sub"],
        "profile": [
            "name",
            "family_name",
            "given_name",
            "middle_name",
            "nickname",
            "preferred_username",
            "profile",
            "picture",
            "website",
            "gender",
            "birthdate",
            "zoneinfo",
            "locale",
            "updated_at",
        ],
        "email": ["email", "email_verified"],
        "address": ["address"],
        "phone": ["phone_number", "phone_number_verified"],
    }

    def validate_locale(self) -> None:
        """Validate the locale claim is a BCP 47 language tag."""
        locale = self.get("locale")
        if locale is not None and not is_valid_language_tag(locale):
            raise ValueError('"locale" MUST be a BCP 47 language tag')

    def filter(self, scope: str, claims: dict[str, Any] | None = None) -> UserInfo:
        """Return a new UserInfo object containing only the claims matching
        the scope, and the claims that a member of the ``claims`` parameter
        requests (OIDC Core §5.5)."""
        scopes = scope_to_list(scope)
        filtered_claims = [
            claim
            for scope_part in scopes
            for claim in self.SCOPES_CLAIMS_MAPPING.get(scope_part, [])
        ]
        filtered_claims.extend(claims or {})
        filtered_items = {
            key: val for key, val in self.items() if key in filtered_claims
        }
        return UserInfo(filtered_items)

    def __getattr__(self, key: str) -> Any:
        try:
            return object.__getattribute__(self, key)
        except AttributeError as error:
            if key in self.REGISTERED_CLAIMS:
                return self.get(key)
            raise error


def get_claim_cls_by_response_type(response_type: str) -> type[IDToken] | None:
    """Return the ID Token claims class for a response type.

    Per RFC 6749 §3.1.1, the order of the values does not matter.

    :param response_type: the ``response_type`` of the authorization request
    :return: a claims class, or ``None`` if no class matches
    """
    response_type = normalize_response_type(response_type)
    claims_classes = (CodeIDToken, ImplicitIDToken, HybridIDToken)
    for claims_cls in claims_classes:
        if response_type in {
            normalize_response_type(rt) for rt in claims_cls.RESPONSE_TYPES
        }:
            return claims_cls


def _audiences(aud: Any) -> set[str]:
    """Return the audiences of an aud claim as a set."""
    if isinstance(aud, str):
        return {aud}

    return set(aud or [])


def _verify_hash(signature: str, s: str, alg: str) -> bool:
    hash_value = create_half_hash(s, alg)
    if hash_value is None:
        return False
    return hmac.compare_digest(hash_value, to_bytes(signature))
