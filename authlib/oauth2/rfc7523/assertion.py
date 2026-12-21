import time
from typing import Any

from joserfc import jwt

from authlib._joserfc_helpers import add_key_id
from authlib._joserfc_helpers import import_any_key
from authlib.common.security import generate_token


def sign_jwt_bearer_assertion(
    key: Any,
    issuer: str,
    audience: str | list[str],
    subject: str | None = None,
    issued_at: int | None = None,
    expires_at: int | None = None,
    claims: dict[str, Any] | None = None,
    header: dict[str, Any] | None = None,
    **kwargs: Any,
) -> str:
    header = dict(header or {})
    alg = kwargs.pop("alg", None)
    if alg:
        header["alg"] = alg
    if "alg" not in header:
        raise ValueError("Missing 'alg' in header")

    payload: dict[str, Any] = {"iss": issuer, "aud": audience}

    # subject is not required in Google service
    if subject:
        payload["sub"] = subject

    if not issued_at:
        issued_at = int(time.time())

    expires_in = kwargs.pop("expires_in", 3600)
    if expires_at is None:
        expires_at = issued_at + expires_in

    payload["iat"] = issued_at
    payload["exp"] = expires_at

    # jti uniquely identifies the JWT and prevents replay attacks (RFC 7523 §3)
    payload["jti"] = generate_token(36)

    if claims:
        payload.update(claims)

    key = import_any_key(key)
    add_key_id(header, key)
    return jwt.encode(header, payload, key, algorithms=[header["alg"]])


def client_secret_jwt_sign(
    client_secret: Any,
    client_id: str,
    token_endpoint: str,
    alg: str = "HS256",
    claims: dict[str, Any] | None = None,
    **kwargs: Any,
) -> str:
    return _sign(client_secret, client_id, token_endpoint, alg, claims, **kwargs)


def private_key_jwt_sign(
    private_key: Any,
    client_id: str,
    token_endpoint: str,
    alg: str = "RS256",
    claims: dict[str, Any] | None = None,
    **kwargs: Any,
) -> str:
    return _sign(private_key, client_id, token_endpoint, alg, claims, **kwargs)


def _sign(
    key: Any,
    client_id: str,
    token_endpoint: str,
    alg: str,
    claims: dict[str, Any] | None = None,
    **kwargs: Any,
) -> str:
    # REQUIRED. Issuer. This MUST contain the client_id of the OAuth Client.
    issuer = client_id
    # REQUIRED. Subject. This MUST contain the client_id of the OAuth Client.
    subject = client_id
    # The Audience SHOULD be the URL of the Authorization Server's Token Endpoint.
    audience = token_endpoint

    return sign_jwt_bearer_assertion(
        key=key,
        issuer=issuer,
        audience=audience,
        subject=subject,
        claims=claims,
        alg=alg,
        **kwargs,
    )
