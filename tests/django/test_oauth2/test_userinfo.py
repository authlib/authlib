import json
from types import SimpleNamespace

from authlib.integrations.django_oauth2 import BearerTokenValidator
from authlib.integrations.django_oauth2 import ResourceProtector
from authlib.oidc.core import UserInfo
from authlib.oidc.core import UserInfoEndpoint

from .models import OAuth2Token


class MyUserInfoEndpoint(UserInfoEndpoint):
    def get_token_client(self, token):
        return SimpleNamespace(client_id=token.client_id, client_metadata={})

    def get_token_user(self, token):
        return token.user

    def generate_user_info(self, user, scope, claims):
        return UserInfo(sub=str(user.pk), name=user.username).filter(scope, claims)


def register_userinfo_endpoint(server):
    resource_protector = ResourceProtector()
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
