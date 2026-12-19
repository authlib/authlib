import base64

from flask import Flask
from flask import current_app
from flask import request
from joserfc.jwk import OctKey

from authlib.common.encoding import to_bytes
from authlib.common.encoding import to_unicode
from authlib.common.security import generate_token
from authlib.integrations.flask_oauth2 import AuthorizationServer
from authlib.integrations.sqla_oauth2 import create_query_client_func
from authlib.integrations.sqla_oauth2 import create_save_token_func
from authlib.oauth2 import OAuth2Error
from authlib.oauth2.form_post import FormPost
from authlib.oauth2.multiple_response_types import MultipleResponseTypes
from authlib.oauth2.rfc7523 import client_secret_jwt_sign
from authlib.oidc.core import ClientSecretJWTAuthentication
from authlib.oidc.prompt_create import PromptValues
from tests.util import HMAC_SECRET

from .models import AuthorizationSession
from .models import Client
from .models import Token
from .models import User
from .models import db


def use_hmac_secret(monkeypatch):
    """Make HMAC_SECRET the secret of every client, for the JWTs signed with
    an HMAC algorithm."""
    monkeypatch.setattr(Client, "get_client_secret", lambda self: HMAC_SECRET)


class SupportedPromptValues(PromptValues):
    """PromptValues with all the prompt values, including 'create'."""

    def get_server_metadata(self):
        return {
            "prompt_values_supported": [
                "none",
                "login",
                "consent",
                "select_account",
                "create",
            ]
        }


def token_generator(
    client, grant_type, user=None, scope=None, expires_in=None, request=None
):
    token = f"{client.client_id[0]}-{grant_type}"
    if user:
        token = f"{token}.{user.get_user_id()}"
    return f"{token}.{generate_token(32)}"


def create_authorization_server(app, lazy=False):
    query_client = create_query_client_func(db.session, Client)
    save_token = create_save_token_func(db.session, Token)

    def resolve_jwks():
        return app.config.get("OAUTH2_JWT_KEY")

    if lazy:
        server = AuthorizationServer()
        server.init_app(app, query_client, save_token, resolve_jwks)
    else:
        server = AuthorizationServer(app, query_client, save_token, resolve_jwks)

    @app.route("/oauth/authorize", methods=["GET", "POST"])
    def authorize():
        user_id = request.values.get("user_id")
        if user_id:
            end_user = db.session.get(User, int(user_id))
        else:
            end_user = None

        session_class = current_app.config.get(
            "AUTHORIZATION_SESSION", AuthorizationSession
        )
        try:
            if session_class:
                grant = server.get_consent_grant(session=session_class(end_user))
            else:
                grant = server.get_consent_grant(end_user=end_user)
        except OAuth2Error as error:
            return server.handle_error_response(request, error)

        if request.method == "GET":
            return grant.prompt or "ok"

        return server.create_authorization_response(grant=grant, grant_user=end_user)

    @app.route("/oauth/token", methods=["GET", "POST"])
    def issue_token():
        return server.create_token_response()

    return server


def create_flask_app():
    app = Flask(__name__)
    app.debug = True
    app.testing = True
    app.secret_key = "testing"
    app.config.update(
        {
            "SQLALCHEMY_TRACK_MODIFICATIONS": False,
            "SQLALCHEMY_DATABASE_URI": "sqlite://",
            "OAUTH2_ERROR_URIS": [
                ("invalid_client", "https://client.test/error#invalid_client")
            ],
        }
    )
    return app


def create_basic_header(username, password):
    text = f"{username}:{password}"
    auth = to_unicode(base64.b64encode(to_bytes(text)))
    return {"Authorization": "Basic " + auth}


def create_bearer_header(token):
    return {"Authorization": "Bearer " + token}


class FormPostResponseModes(MultipleResponseTypes):
    def get_server_metadata(self):
        return {"response_modes_supported": ["query", "fragment", "form_post"]}


def register_form_post(server):
    server.register_extension(FormPostResponseModes([FormPost()]))


ASSERTION_TYPE = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"


def use_client_secret_jwt(server, client, audience):
    """Authenticate the client with client_secret_jwt, and return the list
    of the checked jti."""
    jtis = []

    class ClientSecretJWTAuth(ClientSecretJWTAuthentication):
        def get_audiences(self):
            return [audience]

        def validate_jti(self, claims, jti):
            if jti in jtis:
                return False

            jtis.append(jti)
            return True

    server.register_client_auth_method("client_secret_jwt", ClientSecretJWTAuth())
    client.client_secret = HMAC_SECRET
    client.set_client_metadata(
        {**client.client_metadata, "token_endpoint_auth_method": "client_secret_jwt"}
    )
    db.session.add(client)
    db.session.commit()
    assertion = client_secret_jwt_sign(
        OctKey.import_key(HMAC_SECRET),
        client_id=client.client_id,
        token_endpoint=audience,
    )
    return jtis, {
        "client_assertion_type": ASSERTION_TYPE,
        "client_assertion": assertion,
    }
