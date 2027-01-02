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
    "metadata,valid",
    [
        # Omitted or empty redirect_uris is accepted regardless of application_type.
        ({"application_type": "web", "grant_types": ["implicit"]}, True),
        (
            {
                "application_type": "web",
                "grant_types": ["implicit"],
                "redirect_uris": [],
            },
            True,
        ),
        ({"application_type": "native"}, True),
        ({"application_type": "native", "redirect_uris": []}, True),
        # Web client with implicit grant requires https and forbids localhost.
        (
            {
                "application_type": "web",
                "grant_types": ["implicit"],
                "redirect_uris": ["https://client.test/cb"],
            },
            True,
        ),
        (
            {
                "application_type": "web",
                "grant_types": ["implicit"],
                "redirect_uris": ["https://localhost.client.test/cb"],
            },
            True,
        ),
        (
            {
                "grant_types": ["implicit"],
                "redirect_uris": ["http://client.test/cb"],
            },
            False,
        ),
        (
            {
                "application_type": "web",
                "grant_types": ["implicit"],
                "redirect_uris": ["https://localhost/cb"],
            },
            False,
        ),
        (
            {
                "application_type": "web",
                "grant_types": ["implicit"],
                "redirect_uris": ["https://localhost./cb"],
            },
            False,
        ),
        (
            {
                "application_type": "web",
                "grant_types": ["implicit"],
                "redirect_uris": ["https://localhost /cb"],
            },
            False,
        ),
        (
            {
                "application_type": "web",
                "grant_types": ["implicit"],
                "redirect_uris": ["https://localhost:8443/cb"],
            },
            False,
        ),
        (
            {
                "application_type": "web",
                "grant_types": ["implicit"],
                "redirect_uris": ["https://LOCALHOST/cb"],
            },
            False,
        ),
        (
            {
                "application_type": "web",
                "grant_types": ["implicit"],
                "redirect_uris": ["com.example.app:/cb"],
            },
            False,
        ),
        (
            {
                "application_type": "web",
                "grant_types": ["implicit"],
                "redirect_uris": ["https:///cb"],
            },
            False,
        ),
        (
            {
                "application_type": "web",
                "grant_types": ["implicit"],
                "redirect_uris": ["https://[::1/cb"],
            },
            False,
        ),
        (
            {
                "application_type": "web",
                "grant_types": ["authorization_code", "implicit"],
                "redirect_uris": ["https://client.test/cb", "http://client.test/cb"],
            },
            False,
        ),
        # Implicit / hybrid response_types also trigger the web implicit rules.
        (
            {
                "application_type": "web",
                "response_types": ["id_token"],
                "redirect_uris": ["http://client.test/cb"],
            },
            False,
        ),
        (
            {
                "application_type": "web",
                "response_types": ["id_token token"],
                "redirect_uris": ["http://client.test/cb"],
            },
            False,
        ),
        (
            {
                "application_type": "web",
                "response_types": ["code id_token"],
                "redirect_uris": ["https://localhost/cb"],
            },
            False,
        ),
        (
            {
                "application_type": "web",
                "response_types": ["code token"],
                "redirect_uris": ["http://client.test/cb"],
            },
            False,
        ),
        (
            {
                "application_type": "web",
                "response_types": ["code id_token token"],
                "redirect_uris": ["https://localhost/cb"],
            },
            False,
        ),
        (
            {
                "application_type": "web",
                "response_types": ["token"],
                "redirect_uris": ["http://client.test/cb"],
            },
            False,
        ),
        # Web client without implicit grant is not restricted by this rule.
        (
            {
                "application_type": "web",
                "redirect_uris": ["http://client.test/cb", "https://localhost/cb"],
            },
            True,
        ),
        (
            {
                "application_type": "web",
                "grant_types": ["authorization_code"],
                "response_types": ["code"],
                "redirect_uris": ["http://client.test/cb"],
            },
            True,
        ),
        # Native clients allow custom schemes, https (RFC 8252 §7.2), and http loopback.
        (
            {
                "application_type": "native",
                "redirect_uris": [
                    "com.example.app:/oauth2redirect",
                    "https://app.client.test/cb",
                    "https://localhost/cb",
                    "http://localhost/cb",
                    "http://localhost:8080/cb",
                    "http://127.0.0.1/cb",
                    "http://127.0.0.1:8080/cb",
                    "http://[::1]/cb",
                    "http://[::1]:8080/cb",
                ],
            },
            True,
        ),
        (
            {
                "application_type": "native",
                "grant_types": ["implicit"],
                "redirect_uris": ["http://localhost:8080/cb"],
            },
            True,
        ),
        # Native clients reject non-loopback or malformed http redirect_uris.
        (
            {
                "application_type": "native",
                "redirect_uris": ["http://client.test/cb"],
            },
            False,
        ),
        (
            {
                "application_type": "native",
                "redirect_uris": ["HTTP://client.test/cb"],
            },
            False,
        ),
        (
            {
                "application_type": "native",
                "redirect_uris": ["http://192.168.1.1/cb"],
            },
            False,
        ),
        (
            {
                "application_type": "native",
                "redirect_uris": ["http://localhost.client.test/cb"],
            },
            False,
        ),
        (
            {
                "application_type": "native",
                "redirect_uris": ["http://localhost@client.test/cb"],
            },
            False,
        ),
        (
            {
                "application_type": "native",
                "redirect_uris": ["http:///cb"],
            },
            False,
        ),
        (
            {
                "application_type": "native",
                "redirect_uris": ["http://[::1/cb"],
            },
            False,
        ),
        (
            {
                "application_type": "native",
                "redirect_uris": ["com.example.app:/cb", "http://client.test/cb"],
            },
            False,
        ),
        # Invalid redirect_uris types are rejected by CLAIM_TYPES.
        (
            {
                "application_type": "native",
                "redirect_uris": "com.example.app:/cb",
            },
            False,
        ),
        (
            {
                "application_type": "native",
                "redirect_uris": ["com.example.app:/cb", 123],
            },
            False,
        ),
    ],
)
def test_application_type_redirect_uris(metadata, valid, monkeypatch):
    """Per OpenID Connect Registration §2 and RFC 8252 §7.2, redirect_uris
    must conform to the client's application_type."""
    monkeypatch.delenv("AUTHLIB_INSECURE_TRANSPORT", raising=False)
    claims = ClientMetadataClaims(metadata, {})
    if valid:
        claims.validate()
    else:
        with pytest.raises(InvalidClaimError) as exc_info:
            claims.validate()
        assert exc_info.value.claim == "redirect_uris"


def test_application_type_redirect_uris_insecure_transport(monkeypatch):
    """AUTHLIB_INSECURE_TRANSPORT allows http redirect_uris for development,
    but still rejects non-http(s) schemes, missing hosts, and localhost for
    web implicit clients."""
    monkeypatch.setenv("AUTHLIB_INSECURE_TRANSPORT", "1")

    ClientMetadataClaims(
        {
            "application_type": "web",
            "grant_types": ["implicit"],
            "redirect_uris": ["http://client.test/cb"],
        },
        {},
    ).validate()

    ClientMetadataClaims(
        {
            "application_type": "native",
            "redirect_uris": ["http://client.test/cb"],
        },
        {},
    ).validate()

    for metadata in (
        {
            "application_type": "web",
            "grant_types": ["implicit"],
            "redirect_uris": ["https://localhost/cb"],
        },
        {
            "application_type": "web",
            "grant_types": ["implicit"],
            "redirect_uris": ["com.example.app:/cb"],
        },
        {
            "application_type": "web",
            "grant_types": ["implicit"],
            "redirect_uris": ["https:///cb"],
        },
        {
            "application_type": "native",
            "redirect_uris": ["http:///cb"],
        },
    ):
        with pytest.raises(InvalidClaimError) as exc_info:
            ClientMetadataClaims(metadata, {}).validate()
        assert exc_info.value.claim == "redirect_uris"
