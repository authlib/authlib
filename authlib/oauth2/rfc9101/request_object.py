import time
from collections.abc import Mapping
from typing import Any

from joserfc import jwt

from authlib._joserfc_helpers import add_key_id
from authlib._joserfc_helpers import import_any_key
from authlib.common.security import generate_token

_EC_ALGORITHMS = {
    "P-256": "ES256",
    "P-384": "ES384",
    "P-521": "ES512",
    "secp256k1": "ES256K",
}
_OKP_ALGORITHMS = {"Ed25519": "Ed25519", "Ed448": "Ed448"}


def sign_request_object(
    key: Any,
    client_id: str,
    params: Mapping[str, Any],
    alg: str | None = None,
    audience: str | list[str] | None = None,
    header: Mapping[str, Any] | None = None,
    expires_in: int = 300,
) -> str:
    """Build a signed Request Object, as defined in :rfc:`RFC9101 <9101>`
    section 4. The authorization request parameters are its claims.

    :param key: The key that signs the request object. Use the client secret
        with an HMAC algorithm such as ``HS256``, and a private key otherwise.
    :param client_id: The client ID. It is the ``iss`` and ``client_id`` claim.
    :param params: The authorization request parameters, such as
        ``response_type``, ``redirect_uri``, ``scope``, ``state`` and ``nonce``.
        ``None`` values are left out. They can also replace the ``iat``,
        ``nbf``, ``exp`` and ``jti`` claims that are added by default.
    :param alg: The signing algorithm. It is chosen from the type of the key
        when not given: ``HS256`` for a secret, ``RS256`` for an RSA key,
        ``ES256``, ``ES384`` or ``ES512`` for an EC key, ``Ed25519`` or ``Ed448``
        for an OKP key. ``none`` is rejected, because a request object must be signed.
    :param audience: The ``aud`` claim, usually the issuer of the
        authorization server. It is left out when not given.
    :param header: Extra JOSE header parameters. Some servers require
        ``{"typ": "oauth-authz-req+jwt"}``.
    :param expires_in: Lifetime of the request object in seconds, default is
        300. It sets the ``exp`` claim.
    :return: The request object, to send as the ``request`` parameter.
    """
    if alg == "none":
        raise ValueError("A request object must be signed.")

    if "request" in params or "request_uri" in params:
        raise ValueError("A request object cannot contain 'request' or 'request_uri'.")

    jose_key = import_any_key(key)
    if alg is None:
        alg = _guess_algorithm(jose_key)

    # Short lived and unique, so that a leaked request object is of little use
    # (FAPI requires exp and nbf, RFC 7523 uses the same claims for assertions).
    now = int(time.time())
    claims: dict[str, Any] = {
        "iat": now,
        "nbf": now,
        "exp": now + expires_in,
        "jti": generate_token(36),
    }
    claims.update({name: value for name, value in params.items() if value is not None})

    claims["iss"] = client_id
    claims["client_id"] = client_id
    if audience:
        claims["aud"] = audience

    jose_header: dict[str, Any] = {**(header or {}), "alg": alg}
    add_key_id(jose_header, jose_key)
    return jwt.encode(jose_header, claims, jose_key, algorithms=[alg])


def _guess_algorithm(key: Any) -> str:
    """Choose the signing algorithm from the type of the key."""
    key_type = getattr(key, "key_type", None)
    if key_type == "oct":
        return "HS256"
    if key_type == "RSA":
        return "RS256"
    if key_type == "EC" and key.curve_name in _EC_ALGORITHMS:
        return _EC_ALGORITHMS[key.curve_name]
    if key_type == "OKP" and key.curve_name in _OKP_ALGORITHMS:
        return _OKP_ALGORITHMS[key.curve_name]
    raise ValueError("Cannot choose the algorithm from this key, pass 'alg'.")
