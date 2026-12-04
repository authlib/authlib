import pytest
from joserfc.errors import InvalidClaimError

from authlib.oidc.registration import ClientMetadataClaims


def test_request_uris():
    claims = ClientMetadataClaims(
        {"request_uris": ["https://client.test/request_uris"]}, {}
    )
    claims.validate()

    claims = ClientMetadataClaims({"request_uris": ["invalid"]}, {})
    with pytest.raises(InvalidClaimError):
        claims.validate()


@pytest.mark.parametrize(
    "uris,metadata,valid",
    [
        (["https://client.test/request"], {}, True),
        (["http://client.test/request"], {"request_object_signing_alg": "RS256"}, True),
        (["http://client.test/request"], {"require_signed_request_object": True}, True),
        (["http://client.test/request"], {}, False),
        (["http://localhost/request"], {}, False),
        (["http://client.test/request"], {"request_object_signing_alg": "none"}, False),
        (["https://client.test/request", "http://client.test/request"], {}, False),
    ],
)
def test_request_uris_https(uris, metadata, valid, monkeypatch):
    """request_uris must use https unless Request Objects are signed."""
    monkeypatch.delenv("AUTHLIB_INSECURE_TRANSPORT", raising=False)
    metadata = {"request_uris": uris, **metadata}
    claims = ClientMetadataClaims(metadata, {})
    if valid:
        claims.validate()
    else:
        with pytest.raises(InvalidClaimError):
            claims.validate()


def test_request_uris_insecure_transport(monkeypatch):
    """AUTHLIB_INSECURE_TRANSPORT allows http request_uris for development."""
    monkeypatch.setenv("AUTHLIB_INSECURE_TRANSPORT", "1")
    claims = ClientMetadataClaims({"request_uris": ["http://localhost/request"]}, {})
    claims.validate()


def test_initiate_login_uri():
    claims = ClientMetadataClaims(
        {"initiate_login_uri": "https://client.test/initiate_login_uri"}, {}
    )
    claims.validate()

    claims = ClientMetadataClaims({"initiate_login_uri": "invalid"}, {})
    with pytest.raises(InvalidClaimError):
        claims.validate()


@pytest.mark.parametrize("field", ["initiate_login_uri", "sector_identifier_uri"])
@pytest.mark.parametrize(
    "uri",
    ["http://client.test/path", "http://localhost/path", "javascript://client.test/"],
)
def test_https_uri_required(field, uri):
    """Per OpenID Connect Registration §2, these URLs use the https scheme."""
    claims = ClientMetadataClaims({field: uri}, {})
    with pytest.raises(InvalidClaimError):
        claims.validate()


@pytest.mark.parametrize("field", ["initiate_login_uri", "sector_identifier_uri"])
def test_https_uri_insecure_transport(field, monkeypatch):
    """AUTHLIB_INSECURE_TRANSPORT allows http for development."""
    monkeypatch.setenv("AUTHLIB_INSECURE_TRANSPORT", "1")
    claims = ClientMetadataClaims({field: "http://localhost/path"}, {})
    claims.validate()


def test_sector_identifier_uri_without_fetcher():
    """Without a fetcher, only the form of the URI is checked."""
    claims = ClientMetadataClaims(
        {
            "sector_identifier_uri": "https://client.test/sector.json",
            "redirect_uris": ["https://client.test/cb"],
        },
        {},
    )
    claims.validate()


def test_sector_identifier_uri_document(monkeypatch):
    """Per OpenID Connect Registration §5, every redirect_uri must be listed
    in the sector identifier document."""
    document = ["https://client.test/cb", "https://other.test/cb"]
    monkeypatch.setattr(
        ClientMetadataClaims,
        "fetch_sector_identifier_document",
        lambda self, uri: document,
    )
    metadata = {
        "sector_identifier_uri": "https://client.test/sector.json",
        "redirect_uris": ["https://client.test/cb"],
    }
    ClientMetadataClaims(metadata, {}).validate()

    # A redirect_uri missing from the document rejects the registration.
    document.remove("https://client.test/cb")
    with pytest.raises(InvalidClaimError):
        ClientMetadataClaims(metadata, {}).validate()

    # With no redirect_uris to check, an empty document is fine.
    ClientMetadataClaims(
        {"sector_identifier_uri": "https://client.test/sector.json"}, {}
    ).validate()


@pytest.mark.parametrize(
    "document",
    [
        {"redirect_uris": ["https://client.test/cb"]},
        ["https://client.test/cb", 123],
        "https://client.test/cb",
    ],
)
def test_sector_identifier_uri_bad_document(monkeypatch, document):
    """A document that is not a list of URIs rejects the registration."""
    monkeypatch.setattr(
        ClientMetadataClaims,
        "fetch_sector_identifier_document",
        lambda self, uri: document,
    )
    claims = ClientMetadataClaims(
        {
            "sector_identifier_uri": "https://client.test/sector.json",
            "redirect_uris": ["https://client.test/cb"],
        },
        {},
    )
    with pytest.raises(InvalidClaimError):
        claims.validate()


def test_sector_identifier_uri_fetch_error(monkeypatch):
    """A document that cannot be fetched rejects the registration."""

    def fetch(self, uri):
        raise ValueError("network error")

    monkeypatch.setattr(ClientMetadataClaims, "fetch_sector_identifier_document", fetch)
    claims = ClientMetadataClaims(
        {
            "sector_identifier_uri": "https://client.test/sector.json",
            "redirect_uris": ["https://client.test/cb"],
        },
        {},
    )
    with pytest.raises(InvalidClaimError):
        claims.validate()


def test_token_endpoint_auth_signing_alg():
    claims = ClientMetadataClaims({"token_endpoint_auth_signing_alg": "RSA256"}, {})
    claims.validate()

    # The value none MUST NOT be used.
    claims = ClientMetadataClaims({"token_endpoint_auth_signing_alg": "none"}, {})
    with pytest.raises(InvalidClaimError):
        claims.validate()


def test_id_token_signed_response_alg():
    claims = ClientMetadataClaims({"id_token_signed_response_alg": "RSA256"}, {})
    claims.validate()


def test_default_max_age():
    claims = ClientMetadataClaims({"default_max_age": 1234}, {})
    claims.validate()

    # The value none MUST NOT be used.
    claims = ClientMetadataClaims({"default_max_age": "invalid"}, {})
    with pytest.raises(InvalidClaimError):
        claims.validate()


@pytest.mark.parametrize("value", [0, 1.5])
def test_default_max_age_valid(value):
    """A non-negative number of seconds is accepted."""
    ClientMetadataClaims({"default_max_age": value}, {}).validate()


@pytest.mark.parametrize("value", [-1, float("nan"), float("inf")])
def test_default_max_age_invalid_number(value):
    """A negative or non-finite number is not a number of seconds."""
    claims = ClientMetadataClaims({"default_max_age": value}, {})
    with pytest.raises(InvalidClaimError):
        claims.validate()


@pytest.mark.parametrize(
    "metadata,valid",
    [
        ({"grant_types": ["implicit"], "response_types": ["id_token"]}, True),
        ({"grant_types": ["implicit"], "response_types": ["id_token token"]}, True),
        (
            {
                "grant_types": ["authorization_code", "implicit"],
                "response_types": ["code id_token"],
            },
            True,
        ),
        ({"response_types": ["id_token"]}, True),
        ({"grant_types": ["authorization_code"], "response_types": ["code"]}, True),
        (
            {"grant_types": ["authorization_code"], "response_types": ["id_token"]},
            False,
        ),
        (
            {
                "grant_types": ["authorization_code"],
                "response_types": ["code id_token"],
            },
            False,
        ),
    ],
)
def test_response_types_grant_types(metadata, valid):
    """Per OpenID Connect Registration §2, a response type needs the grant
    types of its words."""
    claims = ClientMetadataClaims(metadata, {})
    if valid:
        claims.validate()
    else:
        with pytest.raises(InvalidClaimError, match="response type needs"):
            claims.validate()


@pytest.mark.parametrize(
    "server_metadata,alg,valid",
    [
        ({}, "RS256", True),
        ({}, "ES256", True),
        ({}, "HS256", True),
        ({}, "PS256", False),
        ({}, "none", False),
        ({"issuer": "https://provider.test"}, "PS256", False),
        ({"userinfo_signing_alg_values_supported": ["PS256"]}, "PS256", True),
        ({"userinfo_signing_alg_values_supported": ["PS256"]}, "RS256", False),
        ({"userinfo_signing_alg_values_supported": []}, "RS256", False),
        ({"userinfo_signing_alg_values_supported": []}, None, True),
    ],
)
def test_userinfo_signed_response_alg_options(server_metadata, alg, valid):
    """Without userinfo_signing_alg_values_supported, registration accepts the
    joserfc recommended signing algorithms that UserInfoEndpoint supports."""
    options = ClientMetadataClaims.get_claims_options(server_metadata)
    data = {} if alg is None else {"userinfo_signed_response_alg": alg}
    claims = ClientMetadataClaims(data, {}, options)
    if valid:
        claims.validate()
    else:
        with pytest.raises(InvalidClaimError):
            claims.validate()
