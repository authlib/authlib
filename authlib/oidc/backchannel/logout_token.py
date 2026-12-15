"""Logout token creation for OIDC Back-Channel Logout 1.0.

https://openid.net/specs/openid-connect-backchannel-1_0.html
"""

import time
import uuid
from typing import Any
from typing import cast

from joserfc import jwt
from joserfc.jwk import Key
from joserfc.jwk import KeySet
from joserfc.jwk import KeySetSerialization
from joserfc.jwk import import_key

BACKCHANNEL_LOGOUT_EVENT = "http://schemas.openid.net/event/backchannel-logout"


def create_logout_token(
    issuer: str,
    audience: str,
    key: Key | KeySet | dict[str, Any],
    algorithm: str = "RS256",
    sub: str | None = None,
    sid: str | None = None,
    expires_in: int = 120,
) -> str:
    """Create a signed logout token JWT.

    :param issuer: The OP's issuer identifier.
    :param audience: The client_id of the RP being notified.
    :param key: The signing key (joserfc Key, KeySet, JWK dict, or JWKS dict).
    :param algorithm: JWT signing algorithm.
    :param sub: Subject identifier. Required if ``sid`` is not provided.
    :param sid: Session ID. Required if ``sub`` is not provided.
    :param expires_in: Token lifetime in seconds. Spec recommends at most 120.
    :raises ValueError: If neither ``sub`` nor ``sid`` is provided, or if
        ``algorithm`` is ``none``.
    """
    # backchannel §2.4: "A Logout Token MUST contain either a sub or a sid
    # Claim, and MAY contain both."
    if sub is None and sid is None:
        raise ValueError("At least one of 'sub' or 'sid' must be provided")

    # backchannel §2.6: "Additionally, an alg with the value none MUST NOT be
    # used for Logout Tokens."
    if algorithm == "none":
        raise ValueError("Logout tokens must not use the 'none' algorithm")

    now = int(time.time())
    payload: dict[str, Any] = {
        "iss": issuer,
        "aud": audience,
        "iat": now,
        "exp": now + expires_in,
        "jti": str(uuid.uuid4()),
        # backchannel §2.4: "events - REQUIRED. Claim whose value is a JSON
        # object containing the member name
        # http://schemas.openid.net/event/backchannel-logout. [...] The
        # corresponding member value MUST be a JSON object and SHOULD be the
        # empty JSON object {}."
        "events": {BACKCHANNEL_LOGOUT_EVENT: {}},
    }

    if sub is not None:
        payload["sub"] = sub
    if sid is not None:
        payload["sid"] = sid

    # backchannel §2.4: "It is RECOMMENDED that Logout Tokens be explicitly
    # typed. This is accomplished by including a typ (type) Header Parameter
    # with a value of logout+jwt in the Logout Token."
    header = {"alg": algorithm, "typ": "logout+jwt"}

    if isinstance(key, dict):
        if "keys" in key:
            key = KeySet.import_key_set(cast(KeySetSerialization, key))
        else:
            key = import_key(key)

    if not isinstance(key, KeySet) and key.kid:
        header["kid"] = key.kid

    return jwt.encode(header, payload, key, algorithms=[algorithm])
