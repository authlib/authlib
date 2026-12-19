import pytest
from joserfc import jwt
from joserfc.errors import MissingKeyError
from joserfc.jwk import ECKey
from joserfc.jwk import KeySet
from joserfc.jwk import OctKey
from joserfc.jwk import RSAKey

from authlib.deprecate import overrides
from authlib.oauth2.rfc6749 import AuthorizationServer
from authlib.oauth2.rfc6749 import ClientMixin
from authlib.oauth2.rfc6749 import TokenEndpoint
from authlib.oauth2.rfc6749.grants import AuthorizationCodeGrant
from authlib.oauth2.rfc6749.keys import ClientKeysMixin
from authlib.oauth2.rfc6749.keys import ServerKeysMixin
from authlib.oauth2.rfc6749.keys import client_key_resolver
from authlib.oidc.backchannel import BackchannelLogoutSender

EC_KEY = ECKey.generate_key("P-256", parameters={"kid": "ec"}, private=True)
OTHER_EC_KEY = ECKey.generate_key("P-256", parameters={"kid": "other"}, private=True)
RSA_KEY = RSAKey.generate_key(2048, parameters={"kid": "rsa"}, private=True)
SECRET = "a-client-secret-of-32-bytes-long"


class Client(ClientMixin):
    def __init__(self, jwks=None, secret=None):
        self.jwks = jwks
        self.secret = secret

    def get_jwks(self):
        return self.jwks

    def get_client_secret(self):
        return self.secret


def server_with_keys(keys):
    """Return an authorization server that publishes these keys."""

    class MyAuthorizationServer(AuthorizationServer):
        def resolve_jwks(self):
            return keys

    return MyAuthorizationServer()


def test_signing_key_for_algorithm():
    """The signing key is the only key that can sign with the algorithm."""
    server = server_with_keys(KeySet([EC_KEY, RSA_KEY]))
    assert server.resolve_signing_key("ES256") is EC_KEY
    assert server.resolve_signing_key("PS256") is RSA_KEY


def test_signing_key_ignores_public_keys():
    """A public key cannot sign."""
    public_key = ECKey.import_key(EC_KEY.as_dict(private=False))
    server = server_with_keys(KeySet([public_key, OTHER_EC_KEY]))
    assert server.resolve_signing_key("ES256") is OTHER_EC_KEY


def test_signing_key_respects_key_alg_and_use():
    """A key designed for another algorithm or for encryption cannot sign."""
    es384_key = ECKey.generate_key("P-256", parameters={"alg": "ES384"}, private=True)
    encryption_key = ECKey.generate_key(
        "P-256", parameters={"use": "enc"}, private=True
    )
    server = server_with_keys(KeySet([es384_key, encryption_key, EC_KEY]))
    assert server.resolve_signing_key("ES256") is EC_KEY


def test_signing_key_missing():
    """Without a key for the algorithm, the error says so."""
    with pytest.raises(MissingKeyError, match="resolve_jwks"):
        AuthorizationServer().resolve_signing_key("ES256")

    with pytest.raises(MissingKeyError, match="No key can sign with 'ES256'"):
        server_with_keys(RSA_KEY).resolve_signing_key("ES256")


def test_signing_key_ambiguous():
    """With several keys for the algorithm, the error tells what to do."""
    server = server_with_keys(KeySet([EC_KEY, OTHER_EC_KEY]))
    with pytest.raises(MissingKeyError, match="resolve_signing_key"):
        server.resolve_signing_key("ES256")


def test_defaults_without_keys():
    """By default, the server and the clients have no keys, and the clients
    have no secret."""
    assert AuthorizationServer().resolve_jwks() is None
    assert ClientMixin().get_jwks() is None
    assert ClientMixin().get_client_secret() is None


class Component(ServerKeysMixin, ClientKeysMixin):
    def __init__(self, server=None):
        self.server = server


def test_component_uses_server_and_client_keys():
    """A module uses the keys of its server and of the client."""

    class MyAuthorizationServer(AuthorizationServer):
        def resolve_jwks(self):
            return KeySet([EC_KEY, OTHER_EC_KEY])

        def resolve_signing_key(self, alg):
            return OTHER_EC_KEY

    component = Component(MyAuthorizationServer())
    client = Client(jwks=RSA_KEY, secret=SECRET)
    assert component.resolve_jwks().keys == [EC_KEY, OTHER_EC_KEY]
    assert component.resolve_signing_key("ES256") is OTHER_EC_KEY
    assert component.resolve_client_jwks(client) is RSA_KEY


def test_component_ignores_client_secret():
    """By default, a module does not use the client secret."""
    assert Component().resolve_client_secret(Client(secret=SECRET)) is None


def test_component_overrides_resolve_jwks():
    """When a module overrides resolve_jwks, it signs with these keys."""

    class MyComponent(Component):
        def resolve_jwks(self):
            return EC_KEY

    component = MyComponent(server_with_keys(OTHER_EC_KEY))
    assert component.resolve_signing_key("ES256") is EC_KEY


def test_component_overrides_resolve_jwks_without_keys():
    """When a module overrides resolve_jwks and has no key, the error says
    so."""

    class MyComponent(Component):
        def resolve_jwks(self):
            return None

    with pytest.raises(MissingKeyError, match="No key can sign with 'ES256'"):
        MyComponent().resolve_signing_key("ES256")


def test_component_without_server():
    """Without a server, the error tells to pass it."""
    with pytest.raises(NotImplementedError, match="'server' parameter"):
        Component().resolve_jwks()

    with pytest.raises(NotImplementedError, match="'server' parameter"):
        Component().resolve_signing_key("ES256")


def test_client_key_resolver():
    """The JWTs of a client are verified with its keys for an asymmetric
    algorithm, and with the secret of the module for an HMAC algorithm."""
    public_key = ECKey.import_key(EC_KEY.as_dict(private=False))

    class MyComponent(Component):
        def resolve_client_secret(self, client):
            return SECRET

    resolve_key = client_key_resolver(MyComponent(), Client(jwks=public_key))
    token = jwt.encode({"alg": "ES256", "kid": "ec"}, {"sub": "a"}, EC_KEY)
    assert jwt.decode(token, resolve_key).claims == {"sub": "a"}

    token = jwt.encode({"alg": "HS256"}, {"sub": "a"}, OctKey.import_key(SECRET))
    assert jwt.decode(token, resolve_key).claims == {"sub": "a"}


def test_client_key_resolver_without_keys():
    """Without keys or secret, the JWT of the client is rejected. A JWT
    signed with an HMAC algorithm is never verified with the client keys."""
    resolve_key = client_key_resolver(Component(), Client(secret=SECRET))
    token = jwt.encode({"alg": "ES256"}, {"sub": "a"}, EC_KEY)
    with pytest.raises(MissingKeyError, match="No public key"):
        jwt.decode(token, resolve_key)

    secret_key = OctKey.import_key(SECRET)
    resolve_key = client_key_resolver(Component(), Client(jwks=secret_key))
    token = jwt.encode({"alg": "HS256"}, {"sub": "a"}, secret_key)
    with pytest.raises(MissingKeyError, match="No client secret"):
        jwt.decode(token, resolve_key)


def test_server_given_at_registration():
    """The modules registered on the server, or on one of its endpoints, get
    the server."""
    server = AuthorizationServer()
    client_auth = Component()
    server.register_client_auth_method("custom", client_auth)
    assert client_auth.server is server

    token_generator = Component()
    server.register_token_generator("default", token_generator)
    assert token_generator.server is server

    endpoint = TokenEndpoint(server)
    token_format = Component()
    endpoint.register_token_format(token_format)
    assert token_format.server is server


def test_server_given_by_hand_is_kept():
    """A server passed by hand is not replaced at registration."""
    other_server = AuthorizationServer()
    client_auth = Component(other_server)
    AuthorizationServer().register_client_auth_method("custom", client_auth)
    assert client_auth.server is other_server


def test_server_given_to_grant_extensions():
    """The grant extensions get the server at registration."""
    server = AuthorizationServer()
    extension = Component()
    server.register_grant(AuthorizationCodeGrant, [extension])
    assert extension.server is server


def test_overrides_sees_instance_methods():
    """A deprecated method set on an object still counts as an override."""
    component = Component()
    assert not overrides(component, "resolve_jwks", Component)
    component.resolve_jwks = lambda: EC_KEY
    assert overrides(component, "resolve_jwks", Component)


def test_server_given_to_backchannel_sender():
    """The back-channel logout sender takes the server as a parameter."""
    server = AuthorizationServer()
    assert BackchannelLogoutSender(server=server).server is server
