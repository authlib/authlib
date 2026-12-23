from collections.abc import Mapping
from typing import Any

from joserfc import jwt

from authlib._joserfc_helpers import add_key_id
from authlib._joserfc_helpers import import_any_key


def sign_request_object(
    key: Any,
    client_id: str,
    params: Mapping[str, Any],
    alg: str = "RS256",
    audience: str | list[str] | None = None,
    header: Mapping[str, Any] | None = None,
) -> str:
    """Build a signed Request Object, as defined in :rfc:`RFC9101 <9101>`
    section 4. The authorization request parameters are its claims.

    :param key: The key that signs the request object. Use the client secret
        with an HMAC algorithm such as ``HS256``, and a private key otherwise.
    :param client_id: The client ID. It is the ``iss`` and ``client_id`` claim.
    :param params: The authorization request parameters, such as
        ``response_type``, ``redirect_uri``, ``scope``, ``state`` and ``nonce``.
        ``None`` values are left out.
    :param alg: The signing algorithm. ``none`` is rejected, because a request
        object must be signed.
    :param audience: The ``aud`` claim, usually the issuer of the
        authorization server. It is left out when not given.
    :param header: Extra JOSE header parameters. Some servers require
        ``{"typ": "oauth-authz-req+jwt"}``.
    :return: The request object, to send as the ``request`` parameter.
    """

    # throws ValueError if the request object is not signed with a valid algorithm
    if alg == "none":
        raise ValueError("A request object must be signed.")

    # throws ValueError if the request object contains "request" or "request_uri"
    if "request" in params or "request_uri" in params:
        raise ValueError("A request object cannot contain 'request' or 'request_uri'.")

    # Build the claims and JOSE header, then sign the request object.
    claims: dict[str, Any] = {
        key_: value for key_, value in params.items() if value is not None
    }

    # Add the required claims: ``iss``, ``client_id``, and optionally ``aud``.
    claims["iss"] = client_id
    claims["client_id"] = client_id
    if audience:
        claims["aud"] = audience

    # Build the JOSE header, import the key, and add the key ID if available.
    jose_header: dict[str, Any] = {**(header or {}), "alg": alg}
    jose_key = import_any_key(key)
    add_key_id(jose_header, jose_key)

    # Sign the request object and return it.
    return jwt.encode(jose_header, claims, jose_key, algorithms=[alg])
