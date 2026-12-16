import functools
import sys
from collections.abc import Callable
from collections.abc import Iterable
from collections.abc import Mapping
from typing import Any
from typing import ClassVar
from typing import Generic
from typing import overload

from .framework_integration import FrameworkIntegration

if sys.version_info >= (3, 13):
    from typing import TypeVar
else:
    from typing_extensions import TypeVar

__all__ = ["BaseOAuth"]

#: The remote applications of a registry.
AppT = TypeVar("AppT", default=Any)
#: The OAuth 1.0 remote applications of a registry.
OAuth1AppT = TypeVar("OAuth1AppT", default=Any)
#: A remote application registered with its own ``client_cls``.
CustomAppT = TypeVar("CustomAppT")


OAUTH_CLIENT_PARAMS = (
    "client_id",
    "client_secret",
    "request_token_url",
    "request_token_params",
    "access_token_url",
    "access_token_params",
    "refresh_token_url",
    "refresh_token_params",
    "authorize_url",
    "authorize_params",
    "api_base_url",
    "client_kwargs",
    "server_metadata_url",
    "issuer",
    "encode_client_credentials",
)

_BOOLEAN_PARAMS = {"encode_client_credentials"}
_BOOLEAN_VALUES = {"true": True, "1": True, "false": False, "0": False}


class BaseOAuth(Generic[AppT, OAuth1AppT]):
    """Registry for oauth clients.

    Create an instance for registry::

        oauth = OAuth()
    """

    oauth1_client_cls: type[Any]
    oauth2_client_cls: type[Any]
    framework_integration_cls: ClassVar[type[FrameworkIntegration]] = (
        FrameworkIntegration
    )

    def __init__(
        self,
        cache: Any = None,
        fetch_token: Callable[..., Any] | None = None,
        update_token: Callable[..., Any] | None = None,
    ):
        self._registry: dict[str, tuple[bool, dict[str, Any]]] = {}
        self._clients: dict[str, Any] = {}
        self.cache = cache
        self.fetch_token = fetch_token
        self.update_token = update_token

    def create_client(self, name: str) -> AppT | Any:
        """Create or get the given named OAuth client. For instance, the
        OAuth registry has ``.register`` a twitter client, developers may
        access the client with::

            client = oauth.create_client("twitter")

        :param: name: Name of the remote application
        :return: OAuth remote app
        """
        if name in self._clients:
            return self._clients[name]

        if name not in self._registry:
            return None

        overwrite, config = self._registry[name]
        kwargs = dict(config)
        client_cls = kwargs.pop("client_cls", None)
        if client_cls and client_cls.OAUTH_APP_CONFIG:
            kwargs = {**client_cls.OAUTH_APP_CONFIG, **kwargs}

        kwargs = self.generate_client_kwargs(name, overwrite, **kwargs)
        framework = self.framework_integration_cls(name, self.cache)
        if client_cls:
            client = client_cls(framework, name, **kwargs)
        elif kwargs.get("request_token_url"):
            client = self.oauth1_client_cls(framework, name, **kwargs)
        else:
            client = self.oauth2_client_cls(framework, name, **kwargs)

        self._clients[name] = client
        return client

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
        """Registers a new remote application.

        :param name: Name of the remote application.
        :param overwrite: Overwrite existing config with framework settings.
        :param kwargs: Parameters for :class:`RemoteApp`.

        Find parameters for the given remote app class. When a remote app is
        registered, it can be accessed with *named* attribute::

            oauth.register('twitter', client_id='', ...)
            oauth.twitter.get('timeline')

        Registering the same name again replaces the remote application.
        """
        self._registry[name] = (overwrite, kwargs)
        self._clients.pop(name, None)
        return self.create_client(name)

    def remove_client(self, name: str) -> None:
        """Remove a registered remote application::

            oauth.remove_client("twitter")

        :param name: Name of the remote application.
        :raises KeyError: if no remote application has this name.
        """
        del self._registry[name]
        self._clients.pop(name, None)

    def generate_client_kwargs(
        self, name: str, overwrite: bool, **kwargs: Any
    ) -> dict[str, Any]:
        fetch_token = kwargs.pop("fetch_token", None)
        update_token = kwargs.pop("update_token", None)

        config = self.load_config(name, OAUTH_CLIENT_PARAMS)
        if config:
            kwargs = _config_client(config, kwargs, overwrite)

        if not fetch_token and self.fetch_token:
            fetch_token = functools.partial(self.fetch_token, name)

        kwargs["fetch_token"] = fetch_token

        if not kwargs.get("request_token_url"):
            if not update_token and self.update_token:
                update_token = functools.partial(self.update_token, name)

            kwargs["update_token"] = update_token
        return kwargs

    def load_config(self, name: str, params: Iterable[str]) -> Mapping[str, Any] | None:
        return self.framework_integration_cls.load_config(self, name, params)

    def __getattr__(self, key: str) -> AppT | Any:
        try:
            return object.__getattribute__(self, key)
        except AttributeError as exc:
            if key in self._registry:
                return self.create_client(key)
            raise AttributeError(f"No such client: {key}") from exc


def _config_client(
    config: Mapping[str, Any], kwargs: dict[str, Any], overwrite: bool
) -> dict[str, Any]:
    for k in OAUTH_CLIENT_PARAMS:
        v = config.get(k, None)
        if k in _BOOLEAN_PARAMS:
            v = _to_bool(k, v)

        if k not in kwargs:
            if v is not None:
                kwargs[k] = v

        elif overwrite and (v or v is False):
            if isinstance(kwargs[k], dict):
                kwargs[k] = {**kwargs[k], **v}
            else:
                kwargs[k] = v
    return kwargs


def _to_bool(key: str, value: Any) -> Any:
    """Read a boolean from a configuration value, as Starlette does."""
    if not isinstance(value, str):
        return value

    try:
        return _BOOLEAN_VALUES[value.lower()]
    except KeyError as error:
        raise ValueError(
            f"Config {key!r} has value {value!r}. Not a valid bool."
        ) from error
