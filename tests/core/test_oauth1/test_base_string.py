import pytest

from authlib.oauth1 import ClientAuth
from authlib.oauth1 import OAuth1Request
from authlib.oauth1.rfc5849.signature import SIGNATURE_TYPE_BODY
from authlib.oauth1.rfc5849.signature import SIGNATURE_TYPE_HEADER
from authlib.oauth1.rfc5849.signature import SIGNATURE_TYPE_QUERY
from authlib.oauth1.rfc5849.signature import construct_base_string
from authlib.oauth1.rfc5849.signature import generate_signature_base_string

CALLBACK = "https://client.test/?next=%2Fhome"
SIGNED_CALLBACK = (
    "oauth_callback%3Dhttps%253A%252F%252Fclient.test%252F%253Fnext%253D%25252Fhome"
)


def test_base_string_keeps_percent_encoded_values():
    """Per RFC 5849 §3.4.1.3.1, the parameters are decoded only once."""
    base_string = construct_base_string(
        "POST", "https://provider.test/initiate", [("oauth_callback", CALLBACK)]
    )
    assert base_string == (
        f"POST&https%3A%2F%2Fprovider.test%2Finitiate&{SIGNED_CALLBACK}"
    )


@pytest.mark.parametrize(
    "signature_type",
    [SIGNATURE_TYPE_HEADER, SIGNATURE_TYPE_QUERY, SIGNATURE_TYPE_BODY],
)
def test_client_signs_percent_encoded_values(signature_type):
    """The client signs the same value as the one it sends."""
    auth = ClientAuth(
        "client", "secret", redirect_uri=CALLBACK, signature_type=signature_type
    )
    uri, headers, body = auth.prepare("POST", "https://provider.test/initiate", {}, "")
    request = OAuth1Request("POST", uri, body, headers)
    assert request.redirect_uri == CALLBACK
    assert SIGNED_CALLBACK in generate_signature_base_string(request)
