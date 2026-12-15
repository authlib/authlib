import sys
from typing import Any

from joserfc.errors import JoseError
from joserfc.errors import MissingKeyError
from joserfc.jwk import KeyFlexible
from joserfc.jwk import KeySet
from joserfc.jwk import OctKey
from joserfc.jwk import import_key
from joserfc.jws import JWSRegistry

from authlib.common.encoding import json_loads
from authlib.deprecate import deprecate


def import_any_key(data: Any) -> KeyFlexible:
    if "authlib.jose" in sys.modules:
        from authlib.jose.rfc7518 import ECKey
        from authlib.jose.rfc7518 import OctKey
        from authlib.jose.rfc7518 import RSAKey
        from authlib.jose.rfc8037 import OKPKey

        if isinstance(data, (OctKey, RSAKey, ECKey, OKPKey)):
            deprecate("Please use joserfc to import keys.", version="2.0.0")
            return import_key(data.as_dict(is_private=not data.public_only))

    if (
        isinstance(data, str)
        and data.strip().startswith("{")
        and data.strip().endswith("}")
    ):
        deprecate(
            "Please use OctKey, RSAKey, ECKey, OKPKey, and KeySet directly.",
            version="2.0.0",
        )
        data = json_loads(data)

    if isinstance(data, (str, bytes)):
        deprecate(
            "Please use OctKey, RSAKey, ECKey, OKPKey, and KeySet directly.",
            version="2.0.0",
        )
        return import_key(data)

    elif isinstance(data, dict):
        if "keys" in data:
            deprecate(
                "Please `KeySet.import_key_set` from `joserfc.jwk` to import jwks.",
                version="2.0.0",
            )
            return KeySet.import_key_set(data)
        return import_key(data)
    return data


def add_key_id(header: dict, key: Any) -> dict:
    """Add the kid of a key to a JWS header that has no kid.

    :param header: the JWS header
    :param key: the signing key
    :return: the header
    """
    # Per OpenID Connect Core §10.1, a kid value MUST be provided when the
    # JWK Set of the signer has several keys.
    # Workaround for joserfc: it only sets the kid when signing with a KeySet
    # (joserfc#115). Remove when joserfc#125 is released.
    kid = getattr(key, "kid", None)
    if kid and "kid" not in header:
        header["kid"] = kid

    return header


def audience_matches(aud: Any, accepted: str | list[str]) -> bool:
    """Tell whether the aud claim contains one of the accepted values."""
    if isinstance(accepted, str):
        accepted = [accepted]

    audiences = aud if isinstance(aud, list) else [aud]
    return any(audience in accepted for audience in audiences)


def is_hmac_algorithm(alg: str) -> bool:
    """Tell whether ``alg`` is an HMAC algorithm, signed with a secret."""
    algorithm = JWSRegistry.algorithms.get(alg)
    return algorithm is not None and algorithm.key_type == "oct"


def select_signing_key(keys: Any, alg: str) -> Any:
    """Return the only key that can sign with ``alg``.

    :param keys: a joserfc ``Key`` or ``KeySet``, a JWK or JWKS dict, or
        ``None``
    :param alg: the algorithm of the JWT
    :return: a joserfc ``Key``
    :raises joserfc.errors.MissingKeyError: if no key or several keys can
        sign with ``alg``
    """
    keys = import_any_key(keys)
    if keys is None:
        candidates = []
    elif isinstance(keys, KeySet):
        candidates = [key for key in keys.keys if _can_sign(key, alg)]
    else:
        candidates = [keys] if _can_sign(keys, alg) else []

    if not candidates:
        raise MissingKeyError(f"No key can sign with '{alg}'.")

    if len(candidates) > 1:
        raise MissingKeyError(
            f"Several keys can sign with '{alg}'. Override "
            "'resolve_signing_key' to return the active key."
        )

    return candidates[0]


def _can_sign(key: Any, alg: str) -> bool:
    """Tell whether a private key can sign with an algorithm."""
    algorithm = JWSRegistry.algorithms.get(alg)
    if algorithm is None or not key.is_private:
        return False

    try:
        algorithm.check_key(key)
        key.check_key_op("sign")
    except JoseError:
        return False

    return True


def secret_key(secret: str | bytes | None, error: str) -> OctKey:
    """Return a client secret as an ``OctKey``.

    :param secret: the secret of the client, or ``None``
    :param error: the message of the error when there is no secret
    :raises joserfc.errors.MissingKeyError: if there is no usable secret
    """
    if not secret:
        raise MissingKeyError(error)

    return OctKey.import_key(secret)
