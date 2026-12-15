from collections.abc import Callable
from collections.abc import Mapping
from typing import Any
from typing import cast

from flask import Response
from flask import json
from flask import request as flask_req
from joserfc.jwk import Key
from joserfc.jwk import KeySet
from werkzeug.utils import import_string

from authlib.common.security import generate_token
from authlib.oauth2 import AuthorizationServer as _AuthorizationServer
from authlib.oauth2.rfc6749 import OAuth2Error
from authlib.oauth2.rfc6749 import OAuth2Request
from authlib.oauth2.rfc6749._typevars import ClientT
from authlib.oauth2.rfc6749._typevars import UserT
from authlib.oauth2.rfc6750 import BearerTokenGenerator

from .requests import FlaskJsonRequest
from .requests import FlaskOAuth2Request
from .signals import client_authenticated
from .signals import token_revoked


class AuthorizationServer(_AuthorizationServer[ClientT, UserT, Response]):
    """Flask implementation of :class:`authlib.oauth2.rfc6749.AuthorizationServer`.
    Initialize it with ``query_client``, ``save_token`` methods and Flask
    app instance::

        def query_client(client_id):
            return Client.query.filter_by(client_id=client_id).first()


        def save_token(token, request):
            if request.user:
                user_id = request.user.id
            else:
                user_id = None
            client = request.client
            tok = Token(client_id=client.client_id, user_id=user.id, **token)
            db.session.add(tok)
            db.session.commit()


        server = AuthorizationServer(app, query_client, save_token)
        # or initialize lazily
        server = AuthorizationServer()
        server.init_app(app, query_client, save_token)

    To sign JWTs, like ID tokens, pass a ``resolve_jwks`` function that
    returns the keys of the server. See
    :meth:`~authlib.oauth2.rfc6749.AuthorizationServer.resolve_jwks`::

        def resolve_jwks():
            return KeySet.import_key_set(load_private_jwks())


        server = AuthorizationServer(app, query_client, save_token, resolve_jwks)
    """

    _query_client: Callable[[str], ClientT | None]
    _save_token: Callable[[dict[str, Any], OAuth2Request[ClientT, UserT]], object]

    def __init__(
        self,
        app: Any = None,
        query_client: Callable[[str], ClientT | None] | None = None,
        save_token: Callable[[dict[str, Any], OAuth2Request[ClientT, UserT]], object]
        | None = None,
        resolve_jwks: Callable[[], Any] | None = None,
    ):
        super().__init__()
        if query_client is not None:
            self._query_client = query_client

        if save_token is not None:
            self._save_token = save_token

        self._resolve_jwks = resolve_jwks
        self._error_uris: Any = None
        if app is not None:
            self.init_app(app)

    def init_app(
        self,
        app: Any,
        query_client: Callable[[str], ClientT | None] | None = None,
        save_token: Callable[[dict[str, Any], OAuth2Request[ClientT, UserT]], object]
        | None = None,
        resolve_jwks: Callable[[], Any] | None = None,
    ) -> None:
        """Initialize later with Flask app instance."""
        if query_client is not None:
            self._query_client = query_client
        if save_token is not None:
            self._save_token = save_token
        if resolve_jwks is not None:
            self._resolve_jwks = resolve_jwks
        self.load_config(app.config)

    def load_config(self, config: Mapping[str, Any]) -> None:
        self.register_token_generator(
            "default", self.create_bearer_token_generator(config)
        )
        self.scopes_supported = config.get("OAUTH2_SCOPES_SUPPORTED")
        self._error_uris = config.get("OAUTH2_ERROR_URIS")

    def query_client(self, client_id: str) -> ClientT | None:
        return self._query_client(client_id)

    def save_token(
        self, token: dict[str, Any], request: OAuth2Request[ClientT, UserT]
    ) -> object:
        return self._save_token(token, request)

    def resolve_jwks(self) -> Key | KeySet | None:
        if self._resolve_jwks is None:
            return None

        return self._resolve_jwks()

    def get_error_uri(self, request: Any, error: OAuth2Error) -> str | None:
        if self._error_uris:
            uris = dict(self._error_uris)
            return uris.get(error.error)

    def create_oauth2_request(
        self, request: Any
    ) -> "FlaskOAuth2Request[ClientT, UserT]":
        if request is None:
            request = flask_req
        return FlaskOAuth2Request(request)

    def create_json_request(self, request: Any) -> FlaskJsonRequest:
        if request is None:
            request = flask_req
        return FlaskJsonRequest(request)

    def handle_response(
        self,
        status: int | None,
        body: dict[str, Any] | str | None,
        headers: list[tuple[str, str]],
    ) -> Response:
        if isinstance(body, dict):
            body = json.dumps(body)

        response = Response(body, status=status, headers=headers)
        # Per RFC 9110 §15.3.5, a 204 response has no content.
        if status == 204:
            response.headers.pop("Content-Type", None)

        return response

    def send_signal(self, name: str, *args: Any, **kwargs: Any) -> None:
        if name == "after_authenticate_client":
            client_authenticated.send(self, *args, **kwargs)
        elif name == "after_revoke_token":
            token_revoked.send(self, *args, **kwargs)

    def create_bearer_token_generator(
        self, config: Mapping[str, Any]
    ) -> BearerTokenGenerator[ClientT, UserT]:
        """Create a generator function for generating ``token`` value. This
        method will create a Bearer Token generator with
        :class:`authlib.oauth2.rfc6750.BearerToken`.

        Configurable settings:

        1. OAUTH2_ACCESS_TOKEN_GENERATOR: Boolean or import string, default is True.
        2. OAUTH2_REFRESH_TOKEN_GENERATOR: Boolean or import string, default is False.
        3. OAUTH2_TOKEN_EXPIRES_IN: Dict or import string, default is None.

        By default, it will not generate ``refresh_token``, which can be turn on by
        configure ``OAUTH2_REFRESH_TOKEN_GENERATOR``.

        Here are some examples of the token generator::

            OAUTH2_ACCESS_TOKEN_GENERATOR = "your_project.generators.gen_token"

            # and in module `your_project.generators`, you can define:


            def gen_token(client, grant_type, user, scope, expires_in, request):
                # generate token according to these parameters
                token = create_random_token()
                return f"{client.id}-{user.id}-{token}"

        Here is an example of ``OAUTH2_TOKEN_EXPIRES_IN``::

            OAUTH2_TOKEN_EXPIRES_IN = {
                "authorization_code": 864000,
                "urn:ietf:params:oauth:grant-type:jwt-bearer": 3600,
            }
        """
        conf = config.get("OAUTH2_ACCESS_TOKEN_GENERATOR", True)
        access_token_generator = cast(
            Callable[..., str], create_token_generator(conf, 42)
        )

        conf = config.get("OAUTH2_REFRESH_TOKEN_GENERATOR", False)
        refresh_token_generator = create_token_generator(conf, 48)

        expires_conf = config.get("OAUTH2_TOKEN_EXPIRES_IN")
        expires_generator = create_token_expires_in_generator(expires_conf)
        return BearerTokenGenerator(
            access_token_generator, refresh_token_generator, expires_generator
        )


def create_token_expires_in_generator(
    expires_in_conf: Any = None,
) -> Callable[[Any, str], int]:
    if isinstance(expires_in_conf, str):
        return import_string(expires_in_conf)

    data: dict[str, int] = {}
    data.update(BearerTokenGenerator.GRANT_TYPES_EXPIRES_IN)
    if isinstance(expires_in_conf, dict):
        data.update(expires_in_conf)

    def expires_in(client: Any, grant_type: str) -> int:
        return data.get(grant_type, BearerTokenGenerator.DEFAULT_EXPIRES_IN)

    return expires_in


def create_token_generator(
    token_generator_conf: Any, length: int = 42
) -> Callable[..., str] | None:
    if callable(token_generator_conf):
        return token_generator_conf

    if isinstance(token_generator_conf, str):
        return import_string(token_generator_conf)
    elif token_generator_conf is True:

        def token_generator(*args: Any, **kwargs: Any) -> str:
            return generate_token(length)

        return token_generator
