import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from authlib.oauth1 import ClientAuth
from authlib.oauth1.rfc5849.rsa import sign_sha1
from authlib.oauth1.rfc5849.rsa import verify_sha1
from authlib.oauth1.rfc5849.signature import normalize_base_string_uri


@pytest.mark.parametrize(
    "uri, expected",
    [
        # Default ports MUST be excluded (RFC 5849 section 3.4.1.2).
        ("http://example.com:80/r%20v/X?id=123", "http://example.com/r%20v/X"),
        ("https://www.example.net:443/?q=1", "https://www.example.net/"),
        # Default ports MUST also be excluded for IPv6 hosts, whose
        # bracketed address itself contains colons.
        ("http://[::1]:80/a", "http://[::1]/a"),
        ("https://[::1]:443/a", "https://[::1]/a"),
        ("http://[2001:db8::1]:80/a", "http://[2001:db8::1]/a"),
        # Non-default ports MUST be included.
        ("http://example.com:8080/a", "http://example.com:8080/a"),
        ("http://[::1]:8080/a", "http://[::1]:8080/a"),
        # No port at all: nothing to exclude, brackets stay intact.
        ("http://[::1]/a", "http://[::1]/a"),
        # Scheme and host MUST be lowercase.
        ("HTTP://EXAMPLE.COM/a", "http://example.com/a"),
        # An empty path becomes "/".
        ("http://example.com", "http://example.com/"),
    ],
)
def test_normalize_base_string_uri(uri, expected):
    assert normalize_base_string_uri(uri) == expected


def test_normalize_base_string_uri_uses_host_header():
    uri = "http://www.example.net:8080/?q=1"
    assert normalize_base_string_uri(uri, host="www.example.net:8080") == (
        "http://www.example.net:8080/"
    )
    assert normalize_base_string_uri(uri, host="www.example.net") == (
        "http://www.example.net/"
    )
    # An explicit IPv6 Host header with the default port is excluded too.
    assert normalize_base_string_uri("http://[::1]/a", host="[::1]:80") == (
        "http://[::1]/a"
    )


def test_normalize_base_string_uri_requires_scheme_and_netloc():
    with pytest.raises(ValueError):
        normalize_base_string_uri("/relative/path")


def test_client_cannot_sign_malformed_request():
    """A client that signs a malformed request gets a ValueError."""
    client = ClientAuth("client-id", "client-secret")
    with pytest.raises(ValueError, match=r"Found invalid characters: \{'\$'\}"):
        client.prepare("GET", "https://provider.test/?$top=1", {}, b"")

    client = ClientAuth("client-id", "client-secret", signature_type="QUERY")
    headers = {"Authorization": "Basic Y2xpZW50OnNlY3JldA=="}
    with pytest.raises(ValueError, match="Malformed authorization header"):
        client.prepare("GET", "https://provider.test/", headers, b"")


def test_rsa_sha1_rejects_a_key_that_is_not_rsa():
    """RSA-SHA1 raises ValueError with an EC key."""
    private_key = ec.generate_private_key(ec.SECP256R1())
    private_pem = private_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    public_pem = private_key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )

    with pytest.raises(ValueError, match="RSA private key"):
        sign_sha1(b"msg", private_pem)

    with pytest.raises(ValueError, match="RSA public key"):
        verify_sha1(b"sig", b"msg", public_pem)
