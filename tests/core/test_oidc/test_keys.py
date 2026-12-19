import pytest
from joserfc.errors import MissingKeyError

from authlib.oauth2.rfc6749 import ClientMixin
from authlib.oidc.core.keys import ClientAlgorithmMixin
from authlib.oidc.core.keys import OpenIDClientKeysMixin
from authlib.oidc.core.keys import server_signing_key

SECRET = "a-client-secret-of-32-bytes-long"


class Client(ClientMixin):
    client_metadata = {"id_token_signed_response_alg": "ES256"}

    def __init__(self, secret=None):
        self.secret = secret

    def get_client_secret(self):
        return self.secret


def test_client_secret_from_client_model():
    """Per OpenID Connect Core §10.1, the modules of OpenID Connect use the
    client secret."""
    assert OpenIDClientKeysMixin().resolve_client_secret(Client(SECRET)) == SECRET


def test_server_signing_key_uses_client_secret_for_hmac():
    """Per OpenID Connect Core §10.1, HMAC algorithms use the client
    secret."""
    component = OpenIDClientKeysMixin()
    key = server_signing_key(component, "HS256", Client(SECRET))
    assert key.raw_value == SECRET.encode()
    assert server_signing_key(component, "none", Client(SECRET)) is None

    with pytest.raises(MissingKeyError, match="get_client_secret"):
        server_signing_key(component, "HS256", Client())


class AlgorithmComponent(ClientAlgorithmMixin):
    CLIENT_ALGORITHM_METADATA = "id_token_signed_response_alg"
    DEFAULT_ALGORITHM = "RS256"


def test_client_algorithm_from_metadata():
    """The algorithm comes from the client metadata of the module."""
    assert AlgorithmComponent().get_client_algorithm(Client()) == "ES256"


def test_client_algorithm_from_attribute():
    """Without client_metadata, the algorithm is read as an attribute."""

    class AttributeClient:
        id_token_signed_response_alg = "PS256"

    assert AlgorithmComponent().get_client_algorithm(AttributeClient()) == "PS256"


def test_client_algorithm_default():
    """Without the metadata, the algorithm is the default of the module."""
    assert AlgorithmComponent().get_client_algorithm(object()) == "RS256"
    assert ClientAlgorithmMixin().get_client_algorithm(Client()) is None
