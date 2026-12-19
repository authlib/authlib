from flask import Flask
from joserfc.jwk import ECKey
from joserfc.jwk import KeySet

from authlib.integrations.flask_oauth2 import AuthorizationServer

from .models import Client

KEY = ECKey.generate_key("P-256", parameters={"kid": "flask"}, private=True)


def test_resolve_jwks_with_init_app():
    """The keys passed to init_app are the keys of the server."""
    server = AuthorizationServer()
    assert server.resolve_jwks() is None

    server.init_app(Flask(__name__), resolve_jwks=lambda: KEY)
    assert server.resolve_jwks() is KEY


def test_client_keys_from_metadata():
    """The SQLAlchemy client mixin reads the keys from the jwks metadata."""
    client = Client(client_id="client-id")
    client.set_client_metadata({})
    assert client.get_jwks() is None

    client.set_client_metadata({"jwks": KeySet([KEY]).as_dict(private=False)})
    assert client.get_jwks().get_by_kid("flask").as_dict() == KEY.as_dict(private=False)
