from unittest.mock import patch

import pytest
from joserfc.errors import InvalidClaimError

from authlib.oidc.core import CodeIDToken
from authlib.oidc.core import HybridIDToken
from authlib.oidc.core import UserInfo
from authlib.oidc.core.grants.util import generate_id_token
from authlib.oidc.core.util import create_half_hash

ALGORITHMS = ("ML-DSA-44", "ML-DSA-65", "ML-DSA-87")

# Published examples from the OpenID Foundation, Copyright (c) 2026:
# OpenID Connect Token Hash Algorithm Implementer's Guide 1.0, Section 3.
# https://openid.net/specs/openid-connect-token-hash-algorithms-1_0.html
ACCESS_TOKEN = (
    "YmJiZTAwYmYtMzgyOC00NzhkLTkyOTItNjJjNDM3MGYzOWIy9sFhvH8K_x8UIHj1osisS57f5DduL"
)
MLDSA_HASH = "sB_U72jyb0WgtX8TsVoqJnm6CD295W9gfSDRxkilB3I"
SHA512_HASH = "p2LHG4H-8pYDc0hyVOo3iIHvZJUqe9tbj3jESOuXbkY"


@pytest.mark.parametrize("alg", ALGORITHMS)
@pytest.mark.parametrize("value", [ACCESS_TOKEN, ACCESS_TOKEN.encode("ascii")])
def test_create_mldsa_half_hash(alg, value):
    """All parameter sets use the guide's SHAKE256/64-byte hash claim rule."""
    assert create_half_hash(value, alg) == MLDSA_HASH.encode("ascii")


@pytest.mark.parametrize("alg", ["ML-DSA", "ML-DSA-128", "ml-dsa-44"])
def test_unknown_mldsa_algorithm_has_no_hash(alg):
    assert create_half_hash(ACCESS_TOKEN, alg) is None


@pytest.mark.parametrize("alg", ALGORITHMS)
@pytest.mark.parametrize(
    "claims_class,claim_name,parameter",
    [
        (CodeIDToken, "at_hash", "access_token"),
        (HybridIDToken, "c_hash", "code"),
    ],
)
def test_validate_mldsa_hash_claim(alg, claims_class, claim_name, parameter):
    claims = claims_class(
        {
            "iss": "https://provider.test",
            "sub": "subject",
            "aud": "client_id",
            "exp": 10000,
            "iat": 100,
            "nonce": "nonce",
            claim_name: MLDSA_HASH,
        },
        {"alg": alg},
        params={parameter: ACCESS_TOKEN},
    )
    claims.validate(1000)

    # The SHA-512 half-hash has the correct length but the wrong digest.
    claims[claim_name] = SHA512_HASH
    with pytest.raises(InvalidClaimError, match=claim_name):
        claims.validate(1000)

    claims[claim_name] = MLDSA_HASH
    claims.params[parameter] = "another-value"
    with pytest.raises(InvalidClaimError, match=claim_name):
        claims.validate(1000)


@pytest.mark.parametrize("alg", ALGORITHMS)
def test_generate_mldsa_hash_claims(alg):
    """Authlib supplies both bindings before handing the claims to JOSE."""
    key = object()
    # Isolate signing: released joserfc need not yet support ML-DSA signatures
    # for Authlib's hash generation and validation to be tested.
    with patch(
        "authlib.oidc.core.grants.util.jwt.encode",
        autospec=True,
        return_value="encoded-id-token",
    ) as encode:
        result = generate_id_token(
            token={"access_token": ACCESS_TOKEN},
            user_info=UserInfo({"sub": "subject"}),
            key=key,
            iss="https://provider.test",
            aud="client_id",
            alg=alg,
            code="authorization-code",
        )

    assert result == "encoded-id-token"
    assert encode.call_count == 1
    header, payload, signing_key, algorithms = encode.call_args.args
    assert header == {"alg": alg}
    assert algorithms == [alg]
    assert signing_key is key
    assert payload["at_hash"] == MLDSA_HASH
    # A distinct code ensures each claim is bound to its own input.
    assert payload["c_hash"] == "yNbBbtw4f78JJFaGg_BBJ4KGaUAJv6HCHtHeFGQBrwU"
