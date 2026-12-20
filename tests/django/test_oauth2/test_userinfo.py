import json
from types import SimpleNamespace

from joserfc import jwt
from joserfc.jwk import RSAKey

from authlib.integrations.django_oauth2 import AuthorizationServer
from authlib.integrations.django_oauth2 import BearerTokenValidator
from authlib.integrations.django_oauth2 import ResourceProtector
from authlib.integrations.django_oauth2 import token_authenticated
from authlib.oauth2.rfc6750 import InvalidTokenError
from authlib.oidc.core import UserInfo
from authlib.oidc.core import UserInfoEndpoint

from .models import Client
from .models import OAuth2Token


class MyUserInfoEndpoint(UserInfoEndpoint):
    def get_token_client(self, token):
        return SimpleNamespace(client_id=token.client_id, client_metadata={})

    def get_token_user(self, token):
        return token.user

    def generate_user_info(self, user, scope, claims):
        return UserInfo(sub=str(user.pk), name=user.username).filter(scope, claims)


def register_userinfo_endpoint(server, resource_protector=None):
    resource_protector = resource_protector or ResourceProtector()
    resource_protector.register_token_validator(BearerTokenValidator(OAuth2Token))
    server.register_endpoint(MyUserInfoEndpoint(resource_protector=resource_protector))


def test_userinfo(factory, server, token, user):
    """The UserInfo endpoint works with the Django resource protector."""
    token.scope = "openid profile"
    token.save()
    register_userinfo_endpoint(server)

    request = factory.get("/oauth/userinfo", HTTP_AUTHORIZATION="Bearer a1")
    resp = server.create_endpoint_response("userinfo", request)
    assert resp.status_code == 200
    assert json.loads(resp.content) == {"sub": str(user.pk), "name": "foo"}


def test_userinfo_invalid_token(factory, server):
    """The UserInfo endpoint refuses an unknown access token."""
    register_userinfo_endpoint(server)

    request = factory.get("/oauth/userinfo", HTTP_AUTHORIZATION="Bearer unknown")
    resp = server.create_endpoint_response("userinfo", request)
    assert resp.status_code == 401
    assert json.loads(resp.content)["error"] == "invalid_token"


def test_token_authenticated_signal(factory, server, token):
    """A UserInfo request sends the 'token_authenticated' signal."""
    token.scope = "openid"
    token.save()
    register_userinfo_endpoint(server)
    tokens = []

    def on_token_authenticated(sender, token, **kwargs):
        tokens.append(token.access_token)

    request = factory.get("/oauth/userinfo", HTTP_AUTHORIZATION="Bearer a1")
    token_authenticated.connect(on_token_authenticated)
    try:
        server.create_endpoint_response("userinfo", request)
    finally:
        token_authenticated.disconnect(on_token_authenticated)

    assert tokens == ["a1"]


def test_acquire_token_override(factory, server, token):
    """The endpoint applies the checks added in 'acquire_token'."""
    token.scope = "openid"
    token.save()

    class MyResourceProtector(ResourceProtector):
        def acquire_token(self, request, scopes=None, **kwargs):
            super().acquire_token(request, scopes, **kwargs)
            raise InvalidTokenError()

    register_userinfo_endpoint(server, MyResourceProtector())

    request = factory.get("/oauth/userinfo", HTTP_AUTHORIZATION="Bearer a1")
    resp = server.create_endpoint_response("userinfo", request)
    assert resp.status_code == 401
    assert json.loads(resp.content)["error"] == "invalid_token"


def test_server_without_keys():
    """Without resolve_jwks, the Django server has no keys."""
    assert AuthorizationServer(Client, OAuth2Token).resolve_jwks() is None


def test_signed_userinfo_with_server_keys(factory, token, user):
    """The keys passed to the Django server sign the UserInfo responses."""
    key = RSAKey.generate_key(2048, parameters={"kid": "django"}, private=True)
    server = AuthorizationServer(Client, OAuth2Token, resolve_jwks=lambda: key)
    token.scope = "openid profile"
    token.save()

    class SignedUserInfoEndpoint(MyUserInfoEndpoint):
        def get_issuer(self):
            return "https://provider.test"

        def get_token_client(self, token):
            return SimpleNamespace(
                get_client_id=lambda: token.client_id,
                client_metadata={"userinfo_signed_response_alg": "RS256"},
            )

    resource_protector = ResourceProtector()
    resource_protector.register_token_validator(BearerTokenValidator(OAuth2Token))
    server.register_endpoint(
        SignedUserInfoEndpoint(resource_protector=resource_protector)
    )

    request = factory.get("/oauth/userinfo", HTTP_AUTHORIZATION="Bearer a1")
    resp = server.create_endpoint_response("userinfo", request)
    assert resp.status_code == 200
    assert jwt.decode(resp.content, key).header["kid"] == "django"
