from unittest import mock

import pytest
from joserfc.errors import InvalidClaimError
from joserfc.errors import MissingClaimError

from authlib.oidc.core import CodeIDToken
from authlib.oidc.core import HybridIDToken
from authlib.oidc.core import ImplicitIDToken
from authlib.oidc.core import UserInfo
from authlib.oidc.core import get_claim_cls_by_response_type
from authlib.oidc.core.grants._legacy import LegacyMixin


def test_essential_claims():
    claims = CodeIDToken({}, {})
    with pytest.raises(MissingClaimError):
        claims.validate()
    claims = CodeIDToken(
        {"iss": "1", "sub": "1", "aud": "1", "exp": 10000, "iat": 100}, {}
    )
    claims.validate(1000)


def test_validate_auth_time():
    claims = CodeIDToken(
        {"iss": "1", "sub": "1", "aud": "1", "exp": 10000, "iat": 100}, {}
    )
    claims.params = {"max_age": 100}
    with pytest.raises(MissingClaimError):
        claims.validate(1000)

    claims["auth_time"] = "foo"
    with pytest.raises(InvalidClaimError):
        claims.validate(1000)


def test_validate_nonce():
    claims = CodeIDToken(
        {"iss": "1", "sub": "1", "aud": "1", "exp": 10000, "iat": 100}, {}
    )
    claims.params = {"nonce": "foo"}
    with pytest.raises(MissingClaimError):
        claims.validate(1000)
    claims["nonce"] = "bar"
    with pytest.raises(InvalidClaimError):
        claims.validate(1000)
    claims["nonce"] = "foo"
    claims.validate(1000)


def test_validate_amr():
    claims = CodeIDToken(
        {
            "iss": "1",
            "sub": "1",
            "aud": "1",
            "exp": 10000,
            "iat": 100,
            "amr": "invalid",
        },
        {},
    )
    with pytest.raises(InvalidClaimError):
        claims.validate(1000)


def test_validate_azp():
    claims = CodeIDToken(
        {
            "iss": "1",
            "sub": "1",
            "aud": "1",
            "exp": 10000,
            "iat": 100,
        },
        {},
    )
    claims.params = {"client_id": "2"}
    with pytest.raises(MissingClaimError):
        claims.validate(1000)

    claims["azp"] = "1"
    with pytest.raises(InvalidClaimError):
        claims.validate(1000)

    claims["azp"] = "2"
    claims.validate(1000)


def test_validate_at_hash():
    claims = CodeIDToken(
        {
            "iss": "1",
            "sub": "1",
            "aud": "1",
            "exp": 10000,
            "iat": 100,
            "at_hash": "a",
        },
        {},
    )
    claims.params = {"access_token": "a"}

    # invalid alg will raise too
    claims.header = {"alg": "HS222"}
    with pytest.raises(InvalidClaimError):
        claims.validate(1000)

    claims.header = {"alg": "HS256"}
    with pytest.raises(InvalidClaimError):
        claims.validate(1000)


def test_implicit_id_token():
    claims = ImplicitIDToken(
        {
            "iss": "1",
            "sub": "1",
            "aud": "1",
            "exp": 10000,
            "iat": 100,
            "nonce": "a",
        },
        {},
    )
    claims.params = {"access_token": "a"}
    with pytest.raises(MissingClaimError):
        claims.validate(1000)


def test_hybrid_id_token():
    claims = HybridIDToken(
        {
            "iss": "1",
            "sub": "1",
            "aud": "1",
            "exp": 10000,
            "iat": 100,
            "nonce": "a",
        },
        {},
    )
    claims.validate(1000)

    claims.params = {"code": "a"}
    with pytest.raises(MissingClaimError):
        claims.validate(1000)

    # invalid alg will raise too
    claims.header = {"alg": "HS222"}
    claims["c_hash"] = "a"
    with pytest.raises(InvalidClaimError):
        claims.validate(1000)

    claims.header = {"alg": "HS256"}
    with pytest.raises(InvalidClaimError):
        claims.validate(1000)


def test_get_claim_cls_by_response_type():
    cls = get_claim_cls_by_response_type("id_token")
    assert cls == ImplicitIDToken
    cls = get_claim_cls_by_response_type("code")
    assert cls == CodeIDToken
    cls = get_claim_cls_by_response_type("code id_token")
    assert cls == HybridIDToken
    cls = get_claim_cls_by_response_type("none")
    assert cls is None


def test_userinfo_getattribute():
    user = UserInfo({"sub": "1"})
    assert user.sub == "1"
    assert user.email is None
    with pytest.raises(AttributeError):
        user.invalid  # noqa: B018


def test_userinfo_validate_locale():
    UserInfo({"sub": "1"}).validate_locale()
    UserInfo({"sub": "1", "locale": "en"}).validate_locale()
    UserInfo({"sub": "1", "locale": "en-US"}).validate_locale()
    UserInfo({"sub": "1", "locale": "zh-Hans-CN"}).validate_locale()
    UserInfo({"sub": "1", "locale": "x-custom"}).validate_locale()

    with pytest.raises(ValueError, match="BCP 47"):
        UserInfo({"sub": "1", "locale": "fr_FR"}).validate_locale()

    with pytest.raises(ValueError, match="BCP 47"):
        UserInfo({"sub": "1", "locale": "toolongsubtag"}).validate_locale()


def test_validate_hook_kept_in_shared_options():
    """The same options dict validates every claims object built from it."""
    options = {
        "hd": {"essential": True, "validate": lambda claims, value: value == "a"}
    }
    payload = {"iss": "1", "sub": "1", "aud": "1", "exp": 10000, "iat": 100}

    for _ in range(2):
        claims = CodeIDToken({**payload, "hd": "b"}, {}, options)
        with pytest.raises(InvalidClaimError):
            claims.validate(1000)

    assert "validate" in options["hd"]


def test_compatible_claims_copy_client_claims():
    """The ID token claims do not modify the dict of get_client_claims."""
    client_claims = {"iss": "https://provider.test"}

    class Grant(LegacyMixin):
        def get_client_claims(self, client):
            return client_claims

    request = mock.Mock()
    request.client.get_client_id.return_value = "client"
    claims = Grant().get_compatible_claims(request)
    claims["sub"] = "alice"

    assert client_claims == {"iss": "https://provider.test"}
