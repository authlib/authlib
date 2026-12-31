"""Starlette/FastAPI OAuth 2.0 authorization server integration."""

import importlib
import json
from collections.abc import Callable
from collections.abc import Mapping
from typing import Any
from typing import cast

from starlette.responses import Response

from authlib.common.security import generate_token
from authlib.oauth2.aio import AuthorizationServer as _AuthorizationServer
from authlib.oauth2.aio._utils import maybe_await
from authlib.oauth2.aio.rfc6750 import BearerTokenGenerator
from authlib.oauth2.rfc6749 import OAuth2Request
from authlib.oauth2.rfc6749._typevars import ClientT
from authlib.oauth2.rfc6749._typevars import UserT
from authlib.oauth2.rfc6749.errors import OAuth2Error
from authlib.oauth2.rfc6749.requests import JsonRequest

from .requests import StarletteJsonRequest
from .requests import StarletteOAuth2Request


def import_string(path: str) -> Any:
    module_path, name = path.rsplit(".", 1)
    module = importlib.import_module(module_path)
    return getattr(module, name)


class AuthorizationServer(_AuthorizationServer[ClientT, UserT, Response]):
    """Starlette/FastAPI implementation of the asynchronous OAuth 2.0
    authorization server.

    Usage::

        server = AuthorizationServer(query_client, save_token)
        server.register_grant(AuthorizationCodeGrant)


        @app.post("/oauth/token")
        async def token(request: Request):
            return await server.create_token_response(request)
    """

    _query_client: Callable[[str], Any]
    _save_token: Callable[[dict[str, Any], OAuth2Request[Any, Any]], Any]

    def __init__(
        self,
        app: Any = None,
        query_client: Callable[[str], Any] | None = None,
        save_token: Callable[[dict[str, Any], Any], Any] | None = None,
        resolve_jwks: Callable[[], Any] | None = None,
        config: Mapping[str, Any] | None = None,
    ):
        # Also accept AuthorizationServer(query_client, save_token[, resolve_jwks])
        # since the Starlette integration does not need the app object.
        if app is not None and not hasattr(app, "routes"):
            first: Any = app
            second: Any = query_client
            third: Any = save_token
            if query_client is None:
                query_client = cast(Callable[[str], Any], first)
                app = None
            elif save_token is None and resolve_jwks is None:
                query_client = cast(Callable[[str], Any], first)
                save_token = cast(Callable[[dict[str, Any], Any], Any], second)
                app = None
            elif resolve_jwks is None:
                query_client = cast(Callable[[str], Any], first)
                save_token = cast(Callable[[dict[str, Any], Any], Any], second)
                resolve_jwks = cast(Callable[[], Any], third)
                app = None

        super().__init__()
        if query_client is not None:
            self._query_client = query_client
        if save_token is not None:
            self._save_token = save_token
        self._resolve_jwks = resolve_jwks
        self._error_uris: Any = None
        if config is not None:
            self.load_config(config)
        elif app is not None and isinstance(getattr(app, "config", None), Mapping):
            self.load_config(app.config)  # type: ignore[arg-type]
        else:
            self.load_config({})

    def init_app(
        self,
        app: Any = None,
        query_client: Callable[[str], Any] | None = None,
        save_token: Callable[[dict[str, Any], Any], Any] | None = None,
        resolve_jwks: Callable[[], Any] | None = None,
        config: Mapping[str, Any] | None = None,
    ) -> None:
        if query_client is not None:
            self._query_client = query_client
        if save_token is not None:
            self._save_token = save_token
        if resolve_jwks is not None:
            self._resolve_jwks = resolve_jwks
        if (
            config is None
            and app is not None
            and isinstance(getattr(app, "config", None), Mapping)
        ):
            config = app.config
        self.load_config(config or {})

    def load_config(self, config: Mapping[str, Any]) -> None:
        self.config = dict(config)
        self.register_token_generator(
            "default", self.create_bearer_token_generator(config)
        )
        self.scopes_supported = config.get("OAUTH2_SCOPES_SUPPORTED")
        self._error_uris = config.get("OAUTH2_ERROR_URIS")

    async def query_client(self, client_id: str) -> ClientT | None:
        return await maybe_await(self._query_client(client_id))

    async def save_token(
        self, token: dict[str, Any], request: OAuth2Request[ClientT, UserT]
    ) -> object:
        return await maybe_await(self._save_token(token, request))

    async def resolve_jwks(self) -> Any:
        if self._resolve_jwks is None:
            return None
        return await maybe_await(self._resolve_jwks())

    async def get_error_uri(self, request: Any, error: OAuth2Error) -> str | None:
        if self._error_uris:
            uris = dict(self._error_uris)
            return uris.get(error.error)
        return None

    async def create_oauth2_request(
        self, request: Any
    ) -> StarletteOAuth2Request[ClientT, UserT]:
        if isinstance(request, OAuth2Request):
            return request
        if hasattr(request, "query_params") and hasattr(request, "method"):
            return await StarletteOAuth2Request.from_request(request)
        raise TypeError("Expected a Starlette/FastAPI Request or an OAuth2Request.")

    async def create_json_request(self, request: Any) -> StarletteJsonRequest:
        if isinstance(request, JsonRequest):
            return request
        if hasattr(request, "query_params") and hasattr(request, "method"):
            return await StarletteJsonRequest.from_request(request)
        raise TypeError("Expected a Starlette/FastAPI Request or a JsonRequest.")

    async def handle_response(
        self,
        status: int | None,
        body: dict[str, Any] | str | None,
        headers: list[tuple[str, str]],
    ) -> Response:
        if isinstance(body, dict):
            body = json.dumps(body)
        response = Response(
            content=body,
            status_code=status if status is not None else 200,
            headers=dict(headers),
        )
        if status == 204 and "content-type" in response.headers:
            del response.headers["content-type"]
        return response

    async def send_signal(self, name: str, *args: Any, **kwargs: Any) -> None:
        """Signals are not built into Starlette; override to add your own."""

    def create_bearer_token_generator(
        self, config: Mapping[str, Any]
    ) -> BearerTokenGenerator[ClientT, UserT]:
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
) -> Callable[[Any, str], Any]:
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
    if token_generator_conf is True:

        def token_generator(*args: Any, **kwargs: Any) -> str:
            return generate_token(length)

        return token_generator
    return None
