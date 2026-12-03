import pytest
from joserfc.errors import InvalidClaimError

from authlib.oauth2.rfc7591 import ClientMetadataClaims


def test_validate_redirect_uris():
    claims = ClientMetadataClaims({"redirect_uris": ["foo"]}, {})
    with pytest.raises(InvalidClaimError):
        claims.validate()


@pytest.mark.parametrize(
    "uri",
    [
        "https://client.test@attacker.test/cb",
        "http://[::1]:80@attacker.test/cb",
    ],
)
def test_validate_redirect_uris_userinfo(uri):
    claims = ClientMetadataClaims({"redirect_uris": [uri]}, {})
    with pytest.raises(InvalidClaimError):
        claims.validate()


def test_validate_client_uri():
    claims = ClientMetadataClaims({"client_uri": "foo"}, {})
    with pytest.raises(InvalidClaimError):
        claims.validate()


def test_validate_logo_uri():
    claims = ClientMetadataClaims({"logo_uri": "foo"}, {})
    with pytest.raises(InvalidClaimError):
        claims.validate()


def test_validate_tos_uri():
    claims = ClientMetadataClaims({"tos_uri": "foo"}, {})
    with pytest.raises(InvalidClaimError):
        claims.validate()


def test_validate_policy_uri():
    claims = ClientMetadataClaims({"policy_uri": "foo"}, {})
    with pytest.raises(InvalidClaimError):
        claims.validate()


def test_validate_jwks_uri():
    claims = ClientMetadataClaims({"jwks_uri": "foo"}, {})
    with pytest.raises(InvalidClaimError):
        claims.validate()


WEB_URI_FIELDS = ["client_uri", "logo_uri", "tos_uri", "policy_uri"]


@pytest.mark.parametrize("field", WEB_URI_FIELDS)
@pytest.mark.parametrize(
    "uri",
    [
        "javascript://client.test/%0Aalert(1)",
        "data://client.test/text/html,hello",
        "ftp://client.test/policy",
        "com.example.app://client.test/home",
    ],
)
def test_validate_web_uri_scheme(field, uri):
    claims = ClientMetadataClaims({field: uri}, {})
    with pytest.raises(InvalidClaimError):
        claims.validate()


@pytest.mark.parametrize("field", WEB_URI_FIELDS)
@pytest.mark.parametrize("uri", ["https://client.test/page", "HTTP://client.test/page"])
def test_validate_web_uri_http(field, uri):
    claims = ClientMetadataClaims({field: uri}, {})
    claims.validate()


@pytest.mark.parametrize(
    "metadata,valid",
    [
        ({"grant_types": ["authorization_code"], "response_types": ["code"]}, True),
        ({"grant_types": ["implicit"], "response_types": ["token"]}, True),
        (
            {
                "grant_types": ["authorization_code", "implicit"],
                "response_types": ["code token"],
            },
            True,
        ),
        ({"grant_types": ["client_credentials"], "response_types": []}, True),
        ({"grant_types": ["client_credentials"]}, True),
        ({"response_types": ["token"]}, True),
        ({"grant_types": ["implicit"], "response_types": ["code"]}, False),
        ({"grant_types": ["authorization_code"], "response_types": ["token"]}, False),
        (
            {"grant_types": ["authorization_code"], "response_types": ["code token"]},
            False,
        ),
        ({"grant_types": [], "response_types": ["code"]}, False),
    ],
)
def test_validate_response_types_grant_types(metadata, valid):
    """Per RFC 7591 §2.1, a response type needs its grant type."""
    claims = ClientMetadataClaims(metadata, {})
    if valid:
        claims.validate()
    else:
        with pytest.raises(InvalidClaimError, match="response type needs"):
            claims.validate()
