import sys

from ..base_client import BaseOAuth
from ..base_client import OAuthError
from .apps import DjangoOAuth1App
from .apps import DjangoOAuth2App
from .integration import DjangoIntegration
from .integration import token_update

if sys.version_info >= (3, 13):
    from typing import TypeVar
else:
    from typing_extensions import TypeVar

#: The OAuth 2.0 applications of a registry.
AppT = TypeVar("AppT", default=DjangoOAuth2App)
#: The OAuth 1.0 applications of a registry.
OAuth1AppT = TypeVar("OAuth1AppT", default=DjangoOAuth1App)


class OAuth(BaseOAuth[AppT, OAuth1AppT]):
    oauth1_client_cls = DjangoOAuth1App
    oauth2_client_cls = DjangoOAuth2App
    framework_integration_cls = DjangoIntegration


__all__ = [
    "OAuth",
    "DjangoOAuth1App",
    "DjangoOAuth2App",
    "DjangoIntegration",
    "token_update",
    "OAuthError",
]
