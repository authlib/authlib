import json
import time

import pytest
from httpx2 import ASGITransport
from joserfc import jwk
from joserfc import jwt
from joserfc.errors import ExpiredTokenError
from joserfc.errors import InvalidClaimError
from joserfc.errors import InvalidKeyIdError
from joserfc.errors import JoseError
from joserfc.errors import MissingClaimError
from joserfc.errors import UnsupportedAlgorithmError
from joserfc.jwk import KeySet
from starlette.requests import Request

from authlib.common.errors import AuthlibBaseError
from authlib.integrations.base_client import InvalidUserInfoError
from authlib.integrations.starlette_client import OAuth
from authlib.oidc.core import CodeIDToken
from authlib.oidc.core.grants.util import create_half_hash

from ..asgi_helper import AsyncPathMapDispatch
from ..util import get_bearer_token
from ..util import get_bearer_token_with_claims
from ..util import raises_id_token_error
from ..util import raises_userinfo_error
from ..util import read_key_file

secret_key = jwk.import_key("test-oct-secret", "oct", {"kid": "f"})


async def run_fetch_userinfo(payload):
    oauth = OAuth()

    async def fetch_token(request):
        return get_bearer_token()

    transport = ASGITransport(AsyncPathMapDispatch({"/userinfo": {"body": payload}}))

    client = oauth.register(
        "dev",
        client_id="dev",
        client_secret="dev",
        fetch_token=fetch_token,
        userinfo_endpoint="https://provider.test/userinfo",
        client_kwargs={
            "transport": transport,
        },
    )

    req_scope = {"type": "http", "session": {}}
    req = Request(req_scope)
    user = await client.userinfo(request=req)
    assert user.sub == "123"


@pytest.mark.asyncio
async def test_fetch_userinfo():
    await run_fetch_userinfo({"sub": "123"})


@pytest.mark.asyncio
async def test_parse_id_token():
    token = get_bearer_token()
    now = int(time.time())
    claims = {
        "sub": "123",
        "iss": "https://provider.test",
        "aud": "dev",
        "iat": now,
        "auth_time": now,
        "exp": now + 3600,
        "nonce": "n",
        "at_hash": create_half_hash(token["access_token"], "HS256").decode("utf-8"),
    }
    id_token = jwt.encode({"alg": "HS256"}, claims, secret_key)

    oauth = OAuth()
    client = oauth.register(
        "dev",
        client_id="dev",
        client_secret="dev",
        fetch_token=get_bearer_token,
        jwks={"keys": [secret_key.as_dict()]},
        issuer="https://provider.test",
        id_token_signing_alg_values_supported=["HS256", "RS256"],
    )
    assert await client.parse_id_token(token, nonce="n") is None

    token["id_token"] = id_token
    user = await client.parse_id_token(token, nonce="n")
    assert user.sub == "123"

    claims_options = {"iss": {"value": "https://provider.test"}}
    user = await client.parse_id_token(token, nonce="n", claims_options=claims_options)
    assert user.sub == "123"

    with raises_id_token_error(InvalidClaimError):
        claims_options = {"iss": {"value": "https://wrong-provider.test"}}
        await client.parse_id_token(token, nonce="n", claims_options=claims_options)


ORIGINAL_CLAIMS = {
    "sub": "123",
    "iss": "https://provider.test",
    "aud": "dev",
    "auth_time": 1000,
}


def register_refresh_client():
    oauth = OAuth()
    return oauth.register(
        "dev",
        client_id="dev",
        client_secret="dev",
        jwks={"keys": [secret_key.as_dict()]},
        issuer="https://provider.test",
        id_token_signing_alg_values_supported=["HS256"],
    )


@pytest.mark.asyncio
@pytest.mark.parametrize(("new", "ok"), [({}, True), ({"sub": "456"}, False)])
async def test_parse_refreshed_id_token(new, ok):
    now = int(time.time())
    claims = {**ORIGINAL_CLAIMS, "iat": now, "exp": now + 3600, **new}
    id_token = jwt.encode({"alg": "HS256"}, claims, secret_key)
    token = {"access_token": "at", "id_token": id_token}

    client = register_refresh_client()
    if ok:
        user = await client.parse_refreshed_id_token(token, ORIGINAL_CLAIMS)
        assert user.sub == "123"
    else:
        with raises_id_token_error(InvalidClaimError):
            await client.parse_refreshed_id_token(token, ORIGINAL_CLAIMS)


@pytest.mark.asyncio
async def test_parse_refreshed_id_token_without_id_token():
    client = register_refresh_client()
    token = {"access_token": "at"}
    assert await client.parse_refreshed_id_token(token, ORIGINAL_CLAIMS) is None


@pytest.mark.asyncio
async def test_parse_refreshed_id_token_without_original():
    client = register_refresh_client()
    token = {"access_token": "at", "id_token": "x"}
    with pytest.raises(ValueError, match="original"):
        await client.parse_refreshed_id_token(token, None)


@pytest.mark.parametrize("token_nonce", [None, "wrong", "n"])
@pytest.mark.asyncio
async def test_parse_id_token_nonce_supported(token_nonce):
    token = get_bearer_token()
    now = int(time.time())
    claims = {
        "sub": "123",
        "iss": "https://provider.test",
        "aud": "dev",
        "iat": now,
        "auth_time": now,
        "exp": now + 3600,
        "nonce_supported": False,
        "at_hash": create_half_hash(token["access_token"], "HS256").decode("utf-8"),
    }
    if token_nonce is not None:
        claims["nonce"] = token_nonce
    id_token = jwt.encode({"alg": "HS256"}, claims, secret_key)
    token["id_token"] = id_token

    oauth = OAuth()
    client = oauth.register(
        "dev",
        client_id="dev",
        client_secret="dev",
        fetch_token=get_bearer_token,
        jwks={"keys": [secret_key.as_dict()]},
        issuer="https://provider.test",
        id_token_signing_alg_values_supported=["HS256", "RS256"],
    )
    if token_nonce == "n":
        assert (await client.parse_id_token(token, nonce="n")).sub == "123"
    else:
        error = MissingClaimError if token_nonce is None else InvalidClaimError
        with raises_id_token_error(error):
            await client.parse_id_token(token, nonce="n")

    assert (await client.parse_id_token(token, nonce=None)).sub == "123"


@pytest.mark.asyncio
async def test_parse_id_token_verify_nonce_disabled():
    token = get_bearer_token()
    now = int(time.time())
    claims = {
        "sub": "123",
        "iss": "https://provider.test",
        "aud": "dev",
        "iat": now,
        "auth_time": now,
        "exp": now + 3600,
        "at_hash": create_half_hash(token["access_token"], "HS256").decode("utf-8"),
    }
    token["id_token"] = jwt.encode({"alg": "HS256"}, claims, secret_key)

    oauth = OAuth()
    client = oauth.register(
        "dev",
        client_id="dev",
        client_secret="dev",
        fetch_token=get_bearer_token,
        jwks={"keys": [secret_key.as_dict()]},
        issuer="https://provider.test",
        id_token_signing_alg_values_supported=["HS256"],
        verify_nonce=False,
    )
    assert (await client.parse_id_token(token, nonce="n")).sub == "123"

    token["id_token"] = jwt.encode(
        {"alg": "HS256"}, {**claims, "iss": "https://other.test"}, secret_key
    )
    with raises_id_token_error(InvalidClaimError):
        await client.parse_id_token(token, nonce="n")


@pytest.mark.asyncio
async def test_runtime_error_fetch_jwks_uri():
    token = get_bearer_token()
    now = int(time.time())
    claims = {
        "sub": "123",
        "iss": "https://provider.test",
        "aud": "dev",
        "iat": now,
        "auth_time": now,
        "exp": now + 3600,
        "nonce": "n",
        "at_hash": create_half_hash(token["access_token"], "HS256").decode("utf-8"),
    }
    id_token = jwt.encode({"alg": "HS256"}, claims, secret_key)

    oauth = OAuth()
    client = oauth.register(
        "dev",
        client_id="dev",
        client_secret="dev",
        fetch_token=get_bearer_token,
        issuer="https://provider.test",
        id_token_signing_alg_values_supported=["HS256"],
    )
    token["id_token"] = id_token
    with pytest.raises(RuntimeError):
        await client.parse_id_token(token, nonce="n")


@pytest.mark.asyncio
async def test_force_fetch_jwks_uri():
    secret_keys = KeySet.import_key_set(read_key_file("jwks_private.json"))
    token = get_bearer_token()
    now = int(time.time())
    claims = {
        "sub": "123",
        "iss": "https://provider.test",
        "aud": "dev",
        "iat": now,
        "auth_time": now,
        "exp": now + 3600,
        "nonce": "n",
        "at_hash": create_half_hash(token["access_token"], "RS256").decode("utf-8"),
    }
    id_token = jwt.encode({"alg": "RS256"}, claims, secret_keys)
    token["id_token"] = id_token

    transport = ASGITransport(
        AsyncPathMapDispatch({"/jwks": {"body": read_key_file("jwks_public.json")}})
    )

    oauth = OAuth()
    client = oauth.register(
        "dev",
        client_id="dev",
        client_secret="dev",
        fetch_token=get_bearer_token,
        jwks={"keys": [secret_key.as_dict()]},
        jwks_uri="https://provider.test/jwks",
        issuer="https://provider.test",
        client_kwargs={
            "transport": transport,
        },
    )
    user = await client.parse_id_token(token, nonce="n")
    assert user.sub == "123"


@pytest.mark.filterwarnings("ignore::joserfc.errors.SecurityWarning")
@pytest.mark.parametrize(
    "alg,key,algorithms",
    [("HS256", secret_key, None), ("none", None, ["RS256", "none"])],
    ids=["default", "none"],
)
@pytest.mark.asyncio
async def test_parse_id_token_refused_algorithm(alg, key, algorithms):
    """Only RS256 is accepted by default, and none is always refused."""
    now = int(time.time())
    claims = {
        "sub": "123",
        "iss": "https://provider.test",
        "aud": "dev",
        "iat": now,
        "exp": now + 3600,
        "nonce": "n",
    }
    id_token = jwt.encode({"alg": alg}, claims, key, algorithms=[alg])
    metadata = {}
    if algorithms:
        metadata["id_token_signing_alg_values_supported"] = algorithms

    oauth = OAuth()
    client = oauth.register(
        "dev",
        client_id="dev",
        client_secret="dev",
        jwks={"keys": [secret_key.as_dict()]},
        issuer="https://provider.test",
        **metadata,
    )
    with raises_id_token_error(UnsupportedAlgorithmError):
        await client.parse_id_token({"id_token": id_token}, nonce="n")


@pytest.mark.asyncio
async def test_parse_id_token_claims_cls_at_hash():
    """The at_hash claim is checked with a custom claims class."""

    class CustomIDToken(CodeIDToken):
        pass

    token = get_bearer_token()
    now = int(time.time())
    claims = {
        "sub": "123",
        "iss": "https://provider.test",
        "aud": "dev",
        "iat": now,
        "exp": now + 3600,
        "nonce": "n",
        "at_hash": create_half_hash(token["access_token"], "HS256").decode("utf-8"),
    }

    oauth = OAuth()
    client = oauth.register(
        "dev",
        client_id="dev",
        client_secret="dev",
        jwks={"keys": [secret_key.as_dict()]},
        issuer="https://provider.test",
        id_token_signing_alg_values_supported=["HS256"],
    )
    token["id_token"] = jwt.encode({"alg": "HS256"}, claims, secret_key)
    user = await client.parse_id_token(token, nonce="n", claims_cls=CustomIDToken)
    assert user.sub == "123"

    claims["at_hash"] = "wrong"
    token["id_token"] = jwt.encode({"alg": "HS256"}, claims, secret_key)
    with raises_id_token_error(InvalidClaimError, match="at_hash"):
        await client.parse_id_token(token, nonce="n", claims_cls=CustomIDToken)


@pytest.mark.asyncio
async def test_parse_id_token_claims_options_keep_issuer():
    """Claims options without iss keep the issuer check."""
    now = int(time.time())
    claims = {
        "sub": "123",
        "iss": "https://other.test",
        "aud": "dev",
        "iat": now,
        "exp": now + 3600,
        "nonce": "n",
    }
    id_token = jwt.encode({"alg": "HS256"}, claims, secret_key)

    oauth = OAuth()
    client = oauth.register(
        "dev",
        client_id="dev",
        client_secret="dev",
        jwks={"keys": [secret_key.as_dict()]},
        issuer="https://provider.test",
        id_token_signing_alg_values_supported=["HS256"],
    )
    with raises_id_token_error(InvalidClaimError):
        await client.parse_id_token(
            {"id_token": id_token},
            nonce="n",
            claims_options={"email": {"essential": False}},
        )


@pytest.mark.asyncio
async def test_parse_id_token_unknown_kid_refresh_interval():
    """An unknown kid fetches the JWK set again at most once per interval."""
    now = int(time.time())
    claims = {"sub": "123", "iss": "https://provider.test", "aud": "dev"}
    claims.update({"iat": now, "exp": now + 3600, "nonce": "n"})
    id_token = jwt.encode({"alg": "HS256", "kid": "unknown"}, claims, secret_key)
    fetches = []
    transport = ASGITransport(
        AsyncPathMapDispatch(
            {"/jwks": {"body": {"keys": [secret_key.as_dict()]}}},
            side_effects={"/jwks": fetches.append},
        )
    )

    oauth = OAuth()
    client = oauth.register(
        "dev",
        client_id="dev",
        client_secret="dev",
        jwks={"keys": [secret_key.as_dict()]},
        jwks_uri="https://provider.test/jwks",
        issuer="https://provider.test",
        id_token_signing_alg_values_supported=["HS256"],
        client_kwargs={"transport": transport},
    )
    for _ in range(3):
        with raises_id_token_error(InvalidKeyIdError):
            await client.parse_id_token({"id_token": id_token}, nonce="n")
    assert len(fetches) == 1

    client._jwk_set_refreshed_at -= client.jwks_refresh_interval
    with raises_id_token_error(InvalidKeyIdError):
        await client.parse_id_token({"id_token": id_token}, nonce="n")
    assert len(fetches) == 2


def encode_signed_userinfo(claims):
    return jwt.encode({"alg": "HS256", "kid": "f"}, claims, secret_key)


async def run_fetch_signed_userinfo(
    payload,
    jwks=None,
    jwks_uri=None,
    client_id="dev",
    content_type=b"application/jwt",
    token=None,
    fetched_token=None,
    **metadata,
):

    oauth = OAuth()

    async def fetch_token(request):
        return fetched_token or get_bearer_token()

    path_maps = {
        "/userinfo": {
            "body": payload,
            "headers": [(b"content-type", content_type)],
        }
    }
    if jwks_uri:
        path_maps["/jwks"] = {
            "body": read_key_file("jwks_public.json"),
            "headers": [(b"content-type", b"application/json")],
        }
    transport = ASGITransport(AsyncPathMapDispatch(path_maps))

    client = oauth.register(
        "dev",
        client_id=client_id,
        client_secret="dev",
        fetch_token=fetch_token,
        userinfo_endpoint="https://provider.test/userinfo",
        userinfo_signing_alg_values_supported=["HS256", "RS256"],
        issuer="https://provider.test",
        jwks=jwks,
        jwks_uri=jwks_uri,
        client_kwargs={
            "transport": transport,
        },
        **metadata,
    )

    req_scope = {"type": "http", "session": {}}
    req = Request(req_scope)
    return await client.userinfo(request=req, token=token)


@pytest.mark.asyncio
async def test_fetch_userinfo_signed_jwt_response():
    import time

    now = int(time.time())
    claims = {
        "iss": "https://provider.test",
        "aud": "dev",
        "sub": "123",
        "name": "John Doe",
        "iat": now,
        "exp": now + 3600,
    }
    user = await run_fetch_signed_userinfo(
        encode_signed_userinfo(claims),
        jwks={"keys": [secret_key.as_dict()]},
    )
    assert user.sub == "123"
    assert user["name"] == "John Doe"


@pytest.mark.asyncio
async def test_fetch_userinfo_signed_jwt_rejects_wrong_issuer():
    import time

    now = int(time.time())
    claims = {
        "iss": "https://evil.test",
        "aud": "dev",
        "sub": "123",
        "iat": now,
        "exp": now + 3600,
    }
    with raises_userinfo_error(InvalidClaimError):
        await run_fetch_signed_userinfo(
            encode_signed_userinfo(claims),
            jwks={"keys": [secret_key.as_dict()]},
        )


@pytest.mark.asyncio
async def test_fetch_userinfo_signed_jwt_rejects_wrong_audience():
    import time

    now = int(time.time())
    claims = {
        "iss": "https://provider.test",
        "aud": "another-client",
        "sub": "123",
        "iat": now,
        "exp": now + 3600,
    }
    with raises_userinfo_error(InvalidClaimError):
        await run_fetch_signed_userinfo(
            encode_signed_userinfo(claims),
            jwks={"keys": [secret_key.as_dict()]},
        )


@pytest.mark.asyncio
async def test_fetch_userinfo_signed_jwt_rejects_bad_signature():
    import time

    now = int(time.time())
    claims = {
        "iss": "https://provider.test",
        "aud": "dev",
        "sub": "123",
        "iat": now,
        "exp": now + 3600,
    }
    attacker_key = jwk.import_key("attacker-oct-secret", "oct", {"kid": "f"})
    id_token = jwt.encode({"alg": "HS256", "kid": "f"}, claims, attacker_key)
    from joserfc.errors import BadSignatureError

    with raises_userinfo_error(BadSignatureError):
        await run_fetch_signed_userinfo(
            id_token,
            jwks={"keys": [secret_key.as_dict()]},
        )


@pytest.mark.asyncio
async def test_fetch_userinfo_signed_jwt_rejects_missing_sub():
    now = int(time.time())
    claims = {
        "iss": "https://provider.test",
        "aud": "dev",
        "name": "John Doe",
        "iat": now,
        "exp": now + 3600,
    }
    with raises_userinfo_error(MissingClaimError):
        await run_fetch_signed_userinfo(
            encode_signed_userinfo(claims),
            jwks={"keys": [secret_key.as_dict()]},
        )


@pytest.mark.asyncio
async def test_fetch_userinfo_signed_jwt_rejects_missing_iss():
    now = int(time.time())
    claims = {
        "aud": "dev",
        "sub": "123",
        "iat": now,
        "exp": now + 3600,
    }
    with raises_userinfo_error(MissingClaimError):
        await run_fetch_signed_userinfo(
            encode_signed_userinfo(claims),
            jwks={"keys": [secret_key.as_dict()]},
        )


@pytest.mark.asyncio
async def test_fetch_userinfo_signed_jwt_rejects_missing_aud():
    now = int(time.time())
    claims = {
        "iss": "https://provider.test",
        "sub": "123",
        "iat": now,
        "exp": now + 3600,
    }
    with raises_userinfo_error(MissingClaimError):
        await run_fetch_signed_userinfo(
            encode_signed_userinfo(claims),
            jwks={"keys": [secret_key.as_dict()]},
        )


@pytest.mark.asyncio
async def test_fetch_userinfo_signed_jwt_requires_aud_without_client_id():
    now = int(time.time())
    claims = {
        "iss": "https://provider.test",
        "sub": "123",
        "iat": now,
        "exp": now + 3600,
    }
    with raises_userinfo_error(MissingClaimError):
        await run_fetch_signed_userinfo(
            encode_signed_userinfo(claims),
            jwks={"keys": [secret_key.as_dict()]},
            client_id=None,
        )


@pytest.mark.asyncio
async def test_fetch_userinfo_signed_jwt_via_jwks_uri_key_rotation():
    import time

    now = int(time.time())
    claims = {
        "iss": "https://provider.test",
        "aud": "dev",
        "sub": "123",
        "iat": now,
        "exp": now + 3600,
    }
    # sign with a key NOT in the initial cached jwks dict; the client must
    # force a refresh from jwks_uri (InvalidKeyIdError -> fetch force=True)
    secret_keys = KeySet.import_key_set(read_key_file("jwks_private.json"))
    id_token = jwt.encode({"alg": "RS256"}, claims, secret_keys)

    user = await run_fetch_signed_userinfo(
        id_token,
        jwks={"keys": [secret_key.as_dict()]},
        jwks_uri="https://provider.test/jwks",
    )
    assert user.sub == "123"


@pytest.mark.asyncio
async def test_fetch_userinfo_signed_response_alg():
    """Only the registered userinfo_signed_response_alg is accepted."""
    now = int(time.time())
    claims = {
        "iss": "https://provider.test",
        "aud": "dev",
        "sub": "123",
        "exp": now + 60,
    }
    with raises_userinfo_error(UnsupportedAlgorithmError):
        await run_fetch_signed_userinfo(
            encode_signed_userinfo(claims),
            jwks={"keys": [secret_key.as_dict()]},
            userinfo_signed_response_alg="RS256",
        )


@pytest.mark.asyncio
async def test_fetch_userinfo_json_with_signed_response_alg():
    """A JSON response is refused when userinfo_signed_response_alg is set."""
    with pytest.raises(InvalidUserInfoError, match="not signed"):
        await run_fetch_signed_userinfo(
            json.dumps({"sub": "123"}),
            content_type=b"application/json",
            userinfo_signed_response_alg="HS256",
        )


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "token",
    [
        get_bearer_token_with_claims(),
        get_bearer_token(),
        None,
    ],
    ids=["id-token", "no-id-token", "no-token"],
)
async def test_fetch_userinfo_sub_accepted(token):
    """The UserInfo response is returned when its sub is the ID token sub,
    or when no ID token is known.
    """
    user = await run_fetch_signed_userinfo(
        json.dumps({"sub": "123"}),
        content_type=b"application/json",
        token=token,
    )
    assert user.sub == "123"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "payload",
    [{"sub": "456"}, {"name": "John Doe"}],
    ids=["other-sub", "missing-sub"],
)
async def test_fetch_userinfo_json_sub_mismatch(payload):
    """A JSON UserInfo response without the ID token sub is refused."""
    with pytest.raises(InvalidUserInfoError, match="sub"):
        await run_fetch_signed_userinfo(
            json.dumps(payload),
            content_type=b"application/json",
            token=get_bearer_token_with_claims(),
        )


@pytest.mark.asyncio
async def test_fetch_userinfo_sub_mismatch_with_fetched_token():
    """The sub is checked against the token that fetch_token returns, when no
    token is passed.
    """
    with pytest.raises(InvalidUserInfoError, match="sub"):
        await run_fetch_signed_userinfo(
            json.dumps({"sub": "456"}),
            content_type=b"application/json",
            fetched_token=get_bearer_token_with_claims(),
        )


@pytest.mark.asyncio
async def test_fetch_userinfo_signed_jwt_sub_mismatch():
    """A signed UserInfo response with another sub is refused."""
    now = int(time.time())
    claims = {
        "iss": "https://provider.test",
        "aud": "dev",
        "sub": "456",
        "iat": now,
        "exp": now + 3600,
    }
    with pytest.raises(InvalidUserInfoError, match="sub"):
        await run_fetch_signed_userinfo(
            encode_signed_userinfo(claims),
            jwks={"keys": [secret_key.as_dict()]},
            token=get_bearer_token_with_claims(),
        )


@pytest.mark.asyncio
async def test_parse_id_token_errors_are_authlib_errors():
    """ID token failures can be caught as AuthlibBaseError."""
    now = int(time.time())
    claims = {"sub": "123", "iss": "https://provider.test", "aud": "dev"}
    claims.update({"iat": now - 7200, "exp": now - 3600, "nonce": "n"})
    id_token = jwt.encode({"alg": "HS256"}, claims, secret_key)

    oauth = OAuth()
    client = oauth.register(
        "dev",
        client_id="dev",
        client_secret="dev",
        jwks={"keys": [secret_key.as_dict()]},
        issuer="https://provider.test",
        id_token_signing_alg_values_supported=["HS256"],
    )
    with pytest.raises(AuthlibBaseError) as exc_info:
        await client.parse_id_token({"id_token": id_token}, nonce="n")

    assert isinstance(exc_info.value.__cause__, ExpiredTokenError)
    assert exc_info.value.error == ExpiredTokenError.error
    assert exc_info.value.description == exc_info.value.__cause__.description


@pytest.mark.asyncio
async def test_parse_id_token_invalid_jwk_set():
    """An invalid JWK set from the provider raises an InvalidIDTokenError."""
    now = int(time.time())
    claims = {"sub": "123", "iss": "https://provider.test", "aud": "dev"}
    claims.update({"iat": now, "exp": now + 3600, "nonce": "n"})
    id_token = jwt.encode({"alg": "HS256"}, claims, secret_key)

    oauth = OAuth()
    client = oauth.register(
        "dev",
        client_id="dev",
        client_secret="dev",
        jwks={"keys": [{"kty": "unknown"}]},
        issuer="https://provider.test",
        id_token_signing_alg_values_supported=["HS256"],
    )
    with raises_id_token_error(JoseError):
        await client.parse_id_token({"id_token": id_token}, nonce="n")
