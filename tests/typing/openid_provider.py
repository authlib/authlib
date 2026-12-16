"""An annotated OpenID Connect provider, as an application would write it.

ty checks this module, pytest does not run it. It fails when the annotations of
Authlib refuse the code of the documentation.
"""

from typing import Any
from typing import assert_type

from authlib.oauth2.rfc6749 import AuthorizationServer
from authlib.oauth2.rfc6749 import ClientMixin
from authlib.oauth2.rfc6749 import OAuth2Request
from authlib.oauth2.rfc6749 import TokenMixin
from authlib.oauth2.rfc6749 import grants
from authlib.oauth2.rfc9068 import JWTBearerTokenGenerator
from authlib.oidc.core import AuthorizationCodeMixin
from authlib.oidc.core import OpenIDCode
from authlib.oidc.core import OpenIDHybridGrant
from authlib.oidc.core import UserInfo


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
            return request.authorization_code.get_auth_time()

        if request.refresh_token:
            return request.refresh_token.auth_time

        return None


def register_grants(server: AuthorizationServer[Client, User]) -> None:
    server.register_grant(
        AuthorizationCodeGrant, [OpenIDCodeExtension(require_nonce=True)]
    )
    server.register_grant(RefreshTokenGrant)
    server.register_grant(HybridGrant)
    server.register_token_generator("default", TokenGenerator("https://provider.test"))


def check_request_attributes(request: OAuth2Request[Client, User]) -> None:
    assert_type(request.client, Client | Any)
    assert_type(request.user, User | Any)
    assert_type(request.scope, str | None)
    # A wrong attribute of the application models is still an error.
    _ = request.client.unknown  # ty: ignore[missing-union-attribute]
    _ = request.user.unknown  # ty: ignore[missing-union-attribute]
