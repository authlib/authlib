from types import SimpleNamespace

from authlib.oauth2.rfc6749 import OAuth2Request
from authlib.oauth2.rfc6749 import ResourceProtector
from authlib.oauth2.rfc6749 import TokenValidator
from authlib.oidc.core import UserInfo
from authlib.oidc.core import UserInfoEndpoint


class MyTokenValidator(TokenValidator):
    def authenticate_token(self, token_string):
        return SimpleNamespace(
            access_token=token_string,
            get_client=lambda: SimpleNamespace(client_metadata={}),
            get_user=lambda: "user-id",
            get_scope=lambda: "openid",
        )

    def validate_token(self, token, scopes, request):
        assert token.access_token == "access-token"
        assert scopes == ["openid"]


class MyUserInfoEndpoint(UserInfoEndpoint):
    def generate_user_info(self, user, scope, claims):
        return UserInfo(sub=user)


def test_base_resource_protector():
    """The UserInfo endpoint works with the base resource protector."""
    resource_protector = ResourceProtector()
    resource_protector.register_token_validator(MyTokenValidator())
    endpoint = MyUserInfoEndpoint(resource_protector=resource_protector)

    request = OAuth2Request(
        "GET",
        "https://provider.test/oauth/userinfo",
        headers={"Authorization": "Bearer access-token"},
    )
    response = endpoint(request)
    assert response.status_code == 200
    assert response.body == {"sub": "user-id"}
