import sys
from collections.abc import Callable
from typing import Any
from typing import overload

from flask import Flask
from werkzeug.local import LocalProxy

from ..base_client import BaseOAuth
from ..base_client import OAuthError
from ..base_client.registry import CustomAppT
from .apps import FlaskOAuth1App
from .apps import FlaskOAuth2App
from .integration import FlaskIntegration
from .integration import token_update

if sys.version_info >= (3, 13):
    from typing import TypeVar
else:
    from typing_extensions import TypeVar

#: The OAuth 2.0 applications of a registry.
AppT = TypeVar("AppT", default=FlaskOAuth2App)
#: The OAuth 1.0 applications of a registry.
OAuth1AppT = TypeVar("OAuth1AppT", default=FlaskOAuth1App)


class OAuth(BaseOAuth[AppT, OAuth1AppT]):
    oauth1_client_cls = FlaskOAuth1App
    oauth2_client_cls = FlaskOAuth2App
    framework_integration_cls = FlaskIntegration

    def __init__(
        self,
        app: Flask | None = None,
        cache: Any = None,
        fetch_token: Callable[..., Any] | None = None,
        update_token: Callable[..., Any] | None = None,
    ):
        super().__init__(
            cache=cache, fetch_token=fetch_token, update_token=update_token
        )
        self.app = app
        if app:
            self.init_app(app)

    def init_app(
        self,
        app: Flask,
        cache: Any = None,
        fetch_token: Callable[..., Any] | None = None,
        update_token: Callable[..., Any] | None = None,
    ) -> None:
        """Initialize lazy for Flask app. This is usually used for Flask application
        factory pattern.
        """
        self.app = app
        if cache is not None:
            self.cache = cache

        if fetch_token:
            self.fetch_token = fetch_token
        if update_token:
            self.update_token = update_token

        app.extensions = getattr(app, "extensions", {})
        app.extensions["authlib.integrations.flask_client"] = self

    def create_client(self, name: str) -> AppT | Any:
        if not self.app:
            raise RuntimeError("OAuth is not init with Flask app.")
        return super().create_client(name)

    @overload
    def register(
        self,
        name: str,
        overwrite: bool = False,
        *,
        client_cls: type[CustomAppT],
        **kwargs: Any,
    ) -> CustomAppT: ...

    @overload
    def register(
        self,
        name: str,
        overwrite: bool = False,
        *,
        request_token_url: str,
        **kwargs: Any,
    ) -> OAuth1AppT: ...

    @overload
    def register(
        self, name: str, overwrite: bool = False, **kwargs: Any
    ) -> AppT | Any: ...

    def register(self, name: str, overwrite: bool = False, **kwargs: Any) -> Any:
        self._registry[name] = (overwrite, kwargs)
        self._clients.pop(name, None)
        if self.app:
            return self.create_client(name)
        return LocalProxy(lambda: self.create_client(name))


__all__ = [
    "OAuth",
    "FlaskIntegration",
    "FlaskOAuth1App",
    "FlaskOAuth2App",
    "token_update",
    "OAuthError",
]
