import time

import pytest

from authlib.oauth1 import AuthorizationServer
from authlib.oauth1 import ClientAuth
from authlib.oauth1 import ClientMixin
from authlib.oauth1 import OAuth1Request
from authlib.oauth1 import ResourceProtector
from authlib.oauth1 import TemporaryCredential
from authlib.oauth1.rfc5849 import client_auth
from authlib.oauth1.rfc5849.errors import InvalidRequestError
from authlib.oauth1.rfc5849.errors import InvalidSignatureError

TOKEN_URL = "https://provider.test/token"
INITIATE_URL = "https://provider.test/initiate"
RESOURCE_URL = "https://provider.test/user"


class Client(ClientMixin):
    def get_client_secret(self):
        return "secret"


class ServerMixin:
    def __init__(self):
        self.nonces = set()

    def get_client_by_id(self, client_id):
        return Client()

    def exists_nonce(self, nonce, request):
        exists = nonce in self.nonces
        self.nonces.add(nonce)
        return exists


class Server(ServerMixin, AuthorizationServer):
    def __init__(self):
        super().__init__()
        self.temporary_credential = TemporaryCredential(
            client_id="client",
            oauth_token="temporary",
            oauth_token_secret="temporary-secret",
            oauth_verifier="verifier",
        )

    def create_oauth1_request(self, request):
        return OAuth1Request(*request)

    def handle_response(self, status_code, payload, headers):
        return status_code, dict(payload)

    def create_temporary_credential(self, request):
        return self.temporary_credential

    def get_temporary_credential(self, request):
        return self.temporary_credential

    def delete_temporary_credential(self, request):
        self.temporary_credential = None

    def create_token_credential(self, request):
        return TemporaryCredential(oauth_token="token", oauth_token_secret="secret")


class Protector(ServerMixin, ResourceProtector):
    def get_token_credential(self, request):
        return TemporaryCredential(oauth_token="token", oauth_token_secret="secret")


def sign(method, url, client_secret="secret", **kwargs):
    auth = ClientAuth("client", client_secret, **kwargs)
    uri, headers, _ = auth.prepare(method, url, {}, b"")
    return method, uri, None, headers


def sign_token_request(**kwargs):
    kwargs = {
        "token": "temporary",
        "token_secret": "temporary-secret",
        "verifier": "verifier",
        **kwargs,
    }
    return sign("POST", TOKEN_URL, **kwargs)


def test_invalid_signature_keeps_the_temporary_credential():
    """A request with an invalid signature does not cancel the authorization."""
    server = Server()
    status, body = server.create_token_response(
        sign_token_request(token_secret="invalid")
    )
    assert status == 401
    assert body["error"] == "invalid_signature"

    status, body = server.create_token_response(sign_token_request())
    assert status == 200
    assert body["oauth_token"] == "token"
    assert server.temporary_credential is None


def test_missing_verifier_keeps_the_temporary_credential():
    """A request without a verifier does not cancel the authorization."""
    server = Server()
    status, body = server.create_token_response(sign_token_request(verifier=None))
    assert status == 400
    assert body["error"] == "missing_required_parameter"
    assert server.temporary_credential is not None


def test_invalid_verifier_deletes_the_temporary_credential():
    """A client has only one attempt to send the right verifier."""
    server = Server()
    status, body = server.create_token_response(sign_token_request(verifier="invalid"))
    assert status == 400
    assert body["error"] == "invalid_request"
    assert server.temporary_credential is None


def test_invalid_signature_does_not_disclose_the_verifier():
    """The server checks the verifier only when the signature is valid."""
    server = Server()
    for verifier in ("verifier", "invalid"):
        _, body = server.create_token_response(
            sign_token_request(token_secret="invalid", verifier=verifier)
        )
        assert body["error"] == "invalid_signature"


def test_invalid_signature_does_not_store_the_nonce():
    """Only requests with a valid signature are added to the used nonces."""
    server = Server()
    server.create_token_response(sign_token_request(token_secret="invalid"))
    assert not server.nonces

    server.create_temporary_credentials_response(
        sign("POST", INITIATE_URL, client_secret="invalid", redirect_uri="oob")
    )
    assert not server.nonces

    protector = Protector()
    with pytest.raises(InvalidSignatureError):
        protector.validate_request(
            *sign("GET", RESOURCE_URL, token="token", token_secret="invalid")
        )
    assert not protector.nonces


@pytest.mark.parametrize("delta", [-600, 600])
def test_timestamp_too_far_from_the_server_clock(monkeypatch, delta):
    """Timestamps outside of the accepted period are rejected."""
    timestamp = str(int(time.time()) + delta)
    monkeypatch.setattr(client_auth, "generate_timestamp", lambda: timestamp)
    request = sign("GET", RESOURCE_URL, token="token", token_secret="secret")

    with pytest.raises(InvalidRequestError, match="oauth_timestamp"):
        Protector().validate_request(*request)


@pytest.mark.parametrize("delta", [-200, 200])
def test_timestamp_close_to_the_server_clock(monkeypatch, delta):
    """A small difference between the clocks is accepted."""
    timestamp = str(int(time.time()) + delta)
    monkeypatch.setattr(client_auth, "generate_timestamp", lambda: timestamp)
    request = sign("GET", RESOURCE_URL, token="token", token_secret="secret")

    assert Protector().validate_request(*request).client_id == "client"
