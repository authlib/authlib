from authlib.oauth1 import OAuth1Request


def test_request_without_headers():
    """The headers of OAuth1Request are optional."""
    request = OAuth1Request("GET", "https://provider.test/?oauth_token=token")
    assert request.headers == {}
    assert request.token == "token"
