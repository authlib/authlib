"""An annotated OpenID Connect provider, as an application would write it.

ty checks this module, pytest does not run it. It fails when the annotations of
Authlib refuse the code of the documentation.
"""

from typing import Any
from typing import assert_type

from django.http import HttpResponse
from flask import Response

from authlib.integrations.django_oauth2 import (
    AuthorizationServer as DjangoAuthorizationServer,
)
from authlib.integrations.django_oauth2 import (
    ResourceProtector as DjangoResourceProtector,
)
from authlib.integrations.flask_oauth2 import (
    AuthorizationServer as FlaskAuthorizationServer,
)
from authlib.integrations.flask_oauth2 import (
    ResourceProtector as FlaskResourceProtector,
)
from authlib.oauth2.rfc6749 import AuthorizationServer
from authlib.oauth2.rfc6749 import ClientMixin
from authlib.oauth2.rfc6749 import OAuth2Request
from authlib.oauth2.rfc6749 import TokenMixin
from authlib.oauth2.rfc6749 import grants
from authlib.oauth2.rfc6750 import BearerTokenValidator
from authlib.oauth2.rfc7009 import RevocationEndpoint
from authlib.oauth2.rfc7591 import ClientRegistrationEndpoint
from authlib.oauth2.rfc7592 import ClientConfigurationEndpoint
from authlib.oauth2.rfc8628 import DeviceAuthorizationEndpoint
from authlib.oauth2.rfc9068 import JWTBearerTokenGenerator
from authlib.oidc.core import AuthorizationCodeMixin
from authlib.oidc.core import OpenIDCode
from authlib.oidc.core import OpenIDHybridGrant
from authlib.oidc.core import UserInfo
from authlib.oidc.core import UserInfoEndpoint


class User:
    id: int
    name: str


class Client(ClientMixin):
    client_id: str
    client_metadata: dict[str, Any]


class AuthorizationCode(AuthorizationCodeMixin):
    user_id: int

    def __init__(self, **kwargs: Any):
        self.__dict__.update(kwargs)


class Token(TokenMixin):
    user_id: int
    auth_time: int | None


def find_user(user_id: int) -> User | None:
    return None


def create_authorization_code(
    code: str, request: OAuth2Request[Client, User]
) -> AuthorizationCode:
    return AuthorizationCode(
        code=code,
        client_id=request.client.client_id,
        redirect_uri=request.payload.redirect_uri,
        scope=request.scope,
        user_id=request.user.id,
        nonce=request.payload.data.get("nonce"),
        auth_time=request.auth_time,
        acr=request.acr,
        amr=" ".join(request.amr or []),
        claims_request=request.claims_request,
    )


class AuthorizationCodeGrant(
    grants.AuthorizationCodeGrant[Client, User, AuthorizationCode]
):
    def save_authorization_code(
        self, code: str, request: OAuth2Request[Client, User]
    ) -> AuthorizationCode:
        return create_authorization_code(code, request)

    def query_authorization_code(
        self, code: str, client: Client
    ) -> AuthorizationCode | None:
        return None

    def delete_authorization_code(self, authorization_code: AuthorizationCode) -> None:
        pass

    def authenticate_user(self, authorization_code: AuthorizationCode) -> User | None:
        return find_user(authorization_code.user_id)


class RefreshTokenGrant(grants.RefreshTokenGrant[Client, User, Token]):
    def authenticate_refresh_token(self, refresh_token: str) -> Token | None:
        return None

    def authenticate_user(self, refresh_token: Token) -> User | None:
        return find_user(refresh_token.user_id)

    def revoke_old_credential(self, refresh_token: Token) -> None:
        pass


class OpenIDCodeExtension(OpenIDCode[Client, User, AuthorizationCode]):
    def get_client_claims(self, client: Client) -> dict[str, Any]:
        return {"iss": "https://provider.test"}

    def get_authorization_code_claims(
        self, authorization_code: AuthorizationCode
    ) -> dict[str, Any]:
        return super().get_authorization_code_claims(authorization_code)

    def get_client_sub(self, client: Client, sub: str) -> str:
        if client.client_metadata.get("subject_type") == "pairwise":
            return f"{client.client_id}:{sub}"

        return sub

    def exists_nonce(self, nonce: str, request: OAuth2Request[Client, User]) -> bool:
        return False

    def generate_user_info(
        self, user: User, scope: str, claims: dict[str, Any] | None
    ) -> UserInfo:
        return UserInfo(sub=str(user.id), name=user.name).filter(scope, claims)


class HybridGrant(OpenIDHybridGrant[Client, User]):
    def save_authorization_code(
        self, code: str, request: OAuth2Request[Client, User]
    ) -> AuthorizationCode:
        return create_authorization_code(code, request)


class TokenGenerator(JWTBearerTokenGenerator[Client, User]):
    def get_auth_time(self, request: OAuth2Request[Client, User] | None) -> int | None:
        if request is None:
            return None

        if request.authorization_code:
            code: AuthorizationCode = request.authorization_code
            return code.get_auth_time()

        if request.refresh_token:
            refresh_token: Token = request.refresh_token
            return refresh_token.auth_time

        return None


def register_grants(server: AuthorizationServer[Client, User]) -> None:
    server.register_grant(
        AuthorizationCodeGrant, [OpenIDCodeExtension(require_nonce=True)]
    )
    server.register_grant(RefreshTokenGrant)
    server.register_grant(HybridGrant)
    server.register_token_generator("default", TokenGenerator("https://provider.test"))


class Registration(ClientRegistrationEndpoint[Client]):
    pass


class Configuration(ClientConfigurationEndpoint[Client]):
    pass


class Revocation(RevocationEndpoint[Client, User, Token]):
    pass


class DeviceAuthorization(DeviceAuthorizationEndpoint[Client, User]):
    pass


class TokenValidator(BearerTokenValidator[Token]):
    pass


def register_endpoints(server: AuthorizationServer[Client, User]) -> None:
    server.register_endpoint(Registration)
    server.register_endpoint(Configuration)
    server.register_endpoint(Revocation)
    server.register_endpoint(DeviceAuthorization)
    server.register_endpoint(UserInfoEndpoint[Client, User]())


def use_integrations() -> None:
    flask_protector = FlaskResourceProtector()
    flask_protector.register_token_validator(TokenValidator())
    django_protector = DjangoResourceProtector()
    django_protector.register_token_validator(TokenValidator())


def check_framework_responses(
    flask_server: FlaskAuthorizationServer[Client, User],
    django_server: DjangoAuthorizationServer[Client, User],
) -> None:
    assert_type(flask_server.create_token_response(), Response)
    assert_type(flask_server.create_endpoint_response("revocation"), Response)
    assert_type(flask_server.create_endpoint_response("end_session"), Response | None)
    assert_type(django_server.create_authorization_response(), HttpResponse)
    register_endpoints(flask_server)


def check_request_attributes(request: OAuth2Request[Client, User]) -> None:
    assert_type(request.client, Client | Any)
    assert_type(request.user, User | Any)
    assert_type(request.scope, str | None)
    # A wrong attribute of the application models is still an error.
    _ = request.client.unknown  # ty: ignore[missing-union-attribute]
    _ = request.user.unknown  # ty: ignore[missing-union-attribute]


def check_grant_types() -> None:
    assert_type(AuthorizationCodeGrant.GRANT_TYPE, str)
    assert_type(grants.ClientCredentialsGrant.GRANT_TYPE, str)
