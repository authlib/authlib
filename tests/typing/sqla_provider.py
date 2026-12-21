"""An OpenID Connect provider on the SQLAlchemy mixins, with settings that
come from the configuration of the application. ty checks this file. It is
not run."""

from typing import Any
from typing import assert_type

from sqlalchemy.orm import DeclarativeBase
from sqlalchemy.orm import Session

from authlib.integrations.sqla_oauth2 import OAuth2AuthorizationCodeMixin
from authlib.integrations.sqla_oauth2 import OAuth2ClientMixin
from authlib.integrations.sqla_oauth2 import OAuth2TokenMixin
from authlib.integrations.sqla_oauth2 import SQLAlchemyBearerTokenValidator
from authlib.integrations.sqla_oauth2 import SQLAlchemyRevocationEndpoint
from authlib.integrations.sqla_oauth2 import create_revocation_endpoint
from authlib.oauth2.rfc6749 import grants
from authlib.oauth2.rfc7636 import CodeChallenge
from authlib.oidc.core import ClientSecretJWTAuthentication
from authlib.oidc.core import OpenIDCode


class Base(DeclarativeBase):
    pass


class User:
    id: int


class Client(Base, OAuth2ClientMixin):
    __tablename__ = "client"


class AuthorizationCode(Base, OAuth2AuthorizationCodeMixin):
    __tablename__ = "authorization_code"


class Token(Base, OAuth2TokenMixin):
    __tablename__ = "token"


class AuthorizationCodeGrant(
    grants.AuthorizationCodeGrant[Client, User, AuthorizationCode]
):
    pass


class OpenIDCodeExtension(OpenIDCode[Client, User, AuthorizationCode]):
    def __init__(self, id_token_lifetime: int):
        super().__init__(require_nonce=True)
        self.DEFAULT_EXPIRES_IN = id_token_lifetime

    def get_client_claims(self, client: Client) -> dict[str, Any]:
        return {"iss": "https://provider.test"}


class ConfiguredCodeChallenge(CodeChallenge):
    def __init__(self, methods: list[str]):
        super().__init__()
        self.SUPPORTED_CODE_CHALLENGE_METHOD = methods


class ConfiguredClientSecretJWT(ClientSecretJWTAuthentication):
    def __init__(self, algorithms: list[str]):
        super().__init__()
        self.ALGORITHMS = algorithms


db_session = Session()


class RevocationEndpoint(SQLAlchemyRevocationEndpoint[Client, User, Token]):
    session = db_session
    token_model = Token


class BearerTokenValidator(SQLAlchemyBearerTokenValidator[Token]):
    session = db_session
    token_model = Token


def check_sqlalchemy_classes(endpoint: RevocationEndpoint) -> None:
    assert_type(endpoint.query_token("a1", "access_token"), Token | None)
    assert_type(BearerTokenValidator().authenticate_token("a1"), Token | None)
    factory_endpoint = create_revocation_endpoint(db_session, Token)
    assert_type(
        factory_endpoint,
        type[SQLAlchemyRevocationEndpoint[Any, Any, Token]],
    )
