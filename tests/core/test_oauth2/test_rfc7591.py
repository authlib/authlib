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


@pytest.mark.parametrize(
    "uri",
    [
        "com.example.app:/oauth2redirect/example-provider",
        "com.example.app:callback",
        "com.example.app://callback",
        "myapp://callback",
    ],
)
def test_validate_redirect_uris_private_use_scheme(uri):
    """Per RFC 8252 §7.1, native apps can use a private-use URI scheme. The
    host can be omitted when the scheme contains a period."""
    claims = ClientMetadataClaims({"redirect_uris": [uri]}, {})
    claims.validate()


@pytest.mark.parametrize(
    "uri",
    [
        "myapp:/callback",
        "javascript:alert(1)",
        "https:/callback",
        "com.example.app:/callback#fragment",
        "http://[not-an-ip]/cb",
    ],
)
def test_validate_redirect_uris_without_host(uri):
    """Per RFC 8252 §8.4, a URI without a host needs a period in its scheme."""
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


@pytest.mark.parametrize(
    "server_metadata,metadata,key",
    [
        (
            {"token_endpoint_auth_methods_supported": ["private_key_jwt"]},
            {},
            "token_endpoint_auth_method",
        ),
        ({"grant_types_supported": ["client_credentials"]}, {}, "grant_types"),
        ({"response_types_supported": ["id_token"]}, {}, "response_types"),
        (
            {"response_types_supported": ["id_token"]},
            {"grant_types": ["authorization_code"]},
            "response_types",
        ),
        (
            {"grant_types_supported": ["implicit"]},
            {"response_types": ["code id_token"]},
            "grant_types",
        ),
    ],
)
def test_unsupported_default_value(server_metadata, metadata, key):
    """Per RFC 7591 §2, an omitted metadata has a default value, which the
    server must support."""
    options = ClientMetadataClaims.get_claims_options(server_metadata)
    claims = ClientMetadataClaims(metadata, {}, options)
    with pytest.raises(
        InvalidClaimError, match="the default value of the omitted"
    ) as exc_info:
        claims.validate()

    assert exc_info.value.claim == key


@pytest.mark.parametrize(
    "server_metadata,metadata",
    [
        (
            {
                "token_endpoint_auth_methods_supported": ["client_secret_basic"],
                "grant_types_supported": ["authorization_code"],
                "response_types_supported": ["code"],
            },
            {},
        ),
        (
            {
                "grant_types_supported": ["client_credentials"],
                "response_types_supported": ["id_token"],
            },
            {"grant_types": ["client_credentials"]},
        ),
        (
            {"token_endpoint_auth_methods_supported": ["private_key_jwt"]},
            {"token_endpoint_auth_method": "private_key_jwt"},
        ),
        (
            {
                "grant_types_supported": ["implicit"],
                "response_types_supported": ["id_token token"],
            },
            {"response_types": ["id_token token"]},
        ),
        (
            {
                "grant_types_supported": ["client_credentials"],
                "response_types_supported": ["id_token"],
            },
            {"grant_types": ["client_credentials"], "response_types": []},
        ),
        (
            {
                "grant_types_supported": ["implicit"],
                "response_types_supported": ["id_token"],
            },
            {"grant_types": [], "response_types": ["id_token"]},
        ),
    ],
)
def test_supported_default_value(server_metadata, metadata):
    """Supported or unused default values pass. Per RFC 7591 §2.1, the code
    response type goes with the authorization_code grant type. A client
    without this grant type does not get the default code response type, and
    a client without the code response type does not get the default
    authorization_code grant type."""
    options = ClientMetadataClaims.get_claims_options(server_metadata)
    claims = ClientMetadataClaims(metadata, {}, options)
    claims.validate()


def test_substituted_default_value():
    """A claims class can set its own value in place of a default value. The
    server metadata does not need to support the default value then."""

    class SubstituteClaims(ClientMetadataClaims):
        def validate_token_endpoint_auth_method(self):
            self.setdefault("token_endpoint_auth_method", "private_key_jwt")

        def validate_grant_types(self):
            self.setdefault("grant_types", ["client_credentials"])

    options = ClientMetadataClaims.get_claims_options(
        {
            "token_endpoint_auth_methods_supported": ["private_key_jwt"],
            "grant_types_supported": ["client_credentials"],
            "response_types_supported": ["id_token"],
        }
    )
    claims = SubstituteClaims({}, {}, options)
    claims.validate()
    assert claims["token_endpoint_auth_method"] == "private_key_jwt"


def test_default_value_with_validate_hook():
    """The default value is checked with the validate hook of the claims
    options too."""
    options = {
        "token_endpoint_auth_method": {
            "validate": lambda claims, value: value == "private_key_jwt"
        }
    }
    claims = ClientMetadataClaims({}, {}, options)
    with pytest.raises(InvalidClaimError, match="the default value of the omitted"):
        claims.validate()


def test_default_value_with_values_option():
    """The default value is checked like a sent value, with the values option
    of joserfc."""
    options = {"grant_types": {"values": ["authorization_code", "client_credentials"]}}
    claims = ClientMetadataClaims({}, {}, options)
    claims.validate()
