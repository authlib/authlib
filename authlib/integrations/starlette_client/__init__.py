import sys
from collections.abc import Callable
from typing import Any

from ..base_client import BaseOAuth
from ..base_client import OAuthError
from .apps import StarletteOAuth1App
from .apps import StarletteOAuth2App
from .integration import StarletteIntegration

if sys.version_info >= (3, 13):
    from typing import TypeVar
else:
    from typing_extensions import TypeVar

#: The OAuth 2.0 applications of a registry.
AppT = TypeVar("AppT", default=StarletteOAuth2App)
#: The OAuth 1.0 applications of a registry.
OAuth1AppT = TypeVar("OAuth1AppT", default=StarletteOAuth1App)


class OAuth(BaseOAuth[AppT, OAuth1AppT]):
    oauth1_client_cls = StarletteOAuth1App
    oauth2_client_cls = StarletteOAuth2App
    framework_integration_cls = StarletteIntegration

    def __init__(
        self,
        config: Any = None,
        cache: Any = None,
        fetch_token: Callable[..., Any] | None = None,
        update_token: Callable[..., Any] | None = None,
    ):
        super().__init__(
            cache=cache, fetch_token=fetch_token, update_token=update_token
        )
        self.config = config


__all__ = [
    "OAuth",
    "OAuthError",
    "StarletteIntegration",
    "StarletteOAuth1App",
    "StarletteOAuth2App",
]
