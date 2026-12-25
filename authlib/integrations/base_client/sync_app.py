import logging
import time
from collections.abc import Callable
from collections.abc import Iterable
from collections.abc import Mapping
from typing import Any
from typing import ClassVar
from typing import Generic

from authlib.common._typing import ResponseResultT
from authlib.common._typing import URLObject
from authlib.common.security import generate_token
from authlib.common.urls import urlparse
from authlib.consts import default_user_agent
from authlib.oauth2.rfc6749 import OAuth2Token
from authlib.oauth2.rfc6749.util import scope_to_list
from authlib.oauth2.rfc8414.well_known import (
    get_well_known_url as get_oauth_well_known_url,
)
from authlib.oidc.discovery.well_known import (
    get_well_known_url as get_oidc_well_known_url,
)

from .errors import MismatchingIssuerError
from .errors import MismatchingStateError
from .errors import MissingRequestTokenError
from .errors import MissingTokenError
from .framework_integration import FrameworkIntegration

log = logging.getLogger(__name__)


class BaseApp(Generic[ResponseResultT]):
    """A remote application. Its type argument is what the methods that send
    a request return: a response, or a coroutine of the response."""

    client_cls: Any = None
    OAUTH_APP_CONFIG: ClassVar[dict[str, Any] | None] = None

    def request(
        self,
        method: str,
        url: str,
        token: Mapping[str, Any] | None = None,
        **kwargs: Any,
    ) -> ResponseResultT:
        raise NotImplementedError()

    def get(self, url: str, **kwargs: Any) -> ResponseResultT:
        """Invoke GET http request.

        If ``api_base_url`` configured, shortcut is available::

            client.get("users/lepture")
        """
        return self.request("GET", url, **kwargs)

    def post(self, url: str, **kwargs: Any) -> ResponseResultT:
        """Invoke POST http request.

        If ``api_base_url`` configured, shortcut is available::

            client.post("timeline", json={"text": "Hi"})
        """
        return self.request("POST", url, **kwargs)

    def patch(self, url: str, **kwargs: Any) -> ResponseResultT:
        """Invoke PATCH http request.

        If ``api_base_url`` configured, shortcut is available::

            client.patch("profile", json={"name": "Hsiaoming Yang"})
        """
        return self.request("PATCH", url, **kwargs)

    def put(self, url: str, **kwargs: Any) -> ResponseResultT:
        """Invoke PUT http request.

        If ``api_base_url`` configured, shortcut is available::

            client.put("profile", json={"name": "Hsiaoming Yang"})
        """
        return self.request("PUT", url, **kwargs)

    def delete(self, url: str, **kwargs: Any) -> ResponseResultT:
        """Invoke DELETE http request.

        If ``api_base_url`` configured, shortcut is available::

            client.delete("posts/123")
        """
        return self.request("DELETE", url, **kwargs)


class _RequestMixin:
    _fetch_token: Callable[..., Any] | None
    api_base_url: str | None

    def _get_requested_token(self, request: Any) -> Any:
        if self._fetch_token and request:
            return self._fetch_token(request)

    def _send_token_request(
        self,
        session: Any,
        method: str,
        url: str,
        token: Mapping[str, Any] | None,
        kwargs: dict[str, Any],
    ) -> Any:
        request = kwargs.pop("request", None)
        withhold_token = kwargs.get("withhold_token")
        if self.api_base_url and not url.startswith(("https://", "http://")):
            url = urlparse.urljoin(self.api_base_url, url)

        if withhold_token:
            return session.request(method, url, **kwargs)

        if token is None:
            token = self._get_requested_token(request)

        if token is None:
            raise MissingTokenError()

        session.token = token
        return session.request(method, url, **kwargs)


class OAuth1Base:
    client_cls: Any = None

    def __init__(
        self,
        framework: FrameworkIntegration,
        name: str | None = None,
        fetch_token: Callable[..., Any] | None = None,
        client_id: str | None = None,
        client_secret: Any = None,
        request_token_url: str | None = None,
        request_token_params: Mapping[str, Any] | None = None,
        access_token_url: str | None = None,
        access_token_params: Mapping[str, Any] | None = None,
        authorize_url: str | None = None,
        authorize_params: Mapping[str, Any] | None = None,
        api_base_url: str | None = None,
        client_kwargs: dict[str, Any] | None = None,
        user_agent: str | None = None,
        **kwargs: Any,
    ):
        self.framework = framework
        self.name = name
        self.client_id = client_id
        self.client_secret = client_secret
        self.request_token_url = request_token_url
        self.request_token_params = request_token_params
        self.access_token_url = access_token_url
        self.access_token_params = access_token_params
        self.authorize_url = authorize_url
        self.authorize_params = authorize_params
        self.api_base_url = api_base_url
        self.client_kwargs: dict[str, Any] = client_kwargs or {}

        self._fetch_token = fetch_token
        self._user_agent = user_agent or default_user_agent
        self._kwargs = kwargs

    def _get_oauth_client(self) -> Any:
        session = self.client_cls(
            self.client_id, self.client_secret, **self.client_kwargs
        )
        session.headers["User-Agent"] = self._user_agent
        return session


class OAuth1Mixin(_RequestMixin, OAuth1Base, Generic[ResponseResultT]):
    def request(
        self,
        method: str,
        url: str,
        token: Mapping[str, Any] | None = None,
        **kwargs: Any,
    ) -> ResponseResultT:
        with self._get_oauth_client() as session:
            return self._send_token_request(session, method, url, token, kwargs)

    def create_authorization_url(
        self, redirect_uri: str | URLObject | None = None, **kwargs: Any
    ) -> dict[str, Any]:
        """Generate the authorization url and state for HTTP redirect.

        :param redirect_uri: Callback or redirect URI for authorization.
        :param kwargs: Extra parameters to include.
        :return: dict
        """
        if not self.authorize_url:
            raise RuntimeError('Missing "authorize_url" value')

        if self.authorize_params:
            kwargs.update(self.authorize_params)

        with self._get_oauth_client() as client:
            client.redirect_uri = redirect_uri
            params = self.request_token_params or {}
            request_token = client.fetch_request_token(self.request_token_url, **params)
            log.debug(f"Fetch request token: {request_token!r}")
            url = client.create_authorization_url(self.authorize_url, **kwargs)
            state = request_token["oauth_token"]
        return {"url": url, "request_token": request_token, "state": state}

    def fetch_access_token(
        self, request_token: Mapping[str, Any] | None = None, **kwargs: Any
    ) -> dict[str, Any]:
        """Fetch access token in one step.

        :param request_token: A previous request token for OAuth 1.
        :param kwargs: Extra parameters to fetch access token.
        :return: A token dict.
        """
        with self._get_oauth_client() as client:
            if request_token is None:
                raise MissingRequestTokenError()
            # merge request token with verifier
            token: dict[str, Any] = {}
            token.update(request_token)
            token.update(kwargs)
            client.token = token
            params = self.access_token_params or {}
            token = client.fetch_access_token(self.access_token_url, **params)
        return token


class OAuth2Base:
    client_cls: Any = None

    def __init__(
        self,
        framework: FrameworkIntegration,
        name: str | None = None,
        fetch_token: Callable[..., Any] | None = None,
        update_token: Callable[..., Any] | None = None,
        client_id: str | None = None,
        client_secret: Any = None,
        access_token_url: str | None = None,
        access_token_params: Mapping[str, Any] | None = None,
        authorize_url: str | None = None,
        authorize_params: Mapping[str, Any] | None = None,
        api_base_url: str | None = None,
        client_kwargs: dict[str, Any] | None = None,
        server_metadata_url: str | None = None,
        compliance_fix: Callable[[Any], Any] | None = None,
        client_auth_methods: Iterable[Any] | None = None,
        user_agent: str | None = None,
        **kwargs: Any,
    ):
        self.framework = framework
        self.name = name
        self.client_id = client_id
        self.client_secret = client_secret
        self.access_token_url = access_token_url
        self.access_token_params = access_token_params
        self.authorize_url = authorize_url
        self.authorize_params = authorize_params
        self.api_base_url = api_base_url
        self.client_kwargs: dict[str, Any] = client_kwargs or {}

        self.compliance_fix = compliance_fix
        self.client_auth_methods = client_auth_methods
        self._fetch_token = fetch_token
        self._update_token = update_token
        self._user_agent = user_agent or default_user_agent

        self._server_metadata_url = server_metadata_url
        self._register_kwargs = kwargs
        self.server_metadata: dict[str, Any] = dict(kwargs)

    def _on_update_token(
        self,
        token: OAuth2Token,
        refresh_token: str | None = None,
        access_token: str | None = None,
    ) -> Any:
        raise NotImplementedError()

    def _get_session(self) -> Any:
        session = self.client_cls(**self.client_kwargs)
        session.headers["User-Agent"] = self._user_agent
        return session

    def _update_server_metadata(self, metadata: dict[str, Any]) -> None:
        """Merge the fetched server metadata document.

        The issuer of the document must be the issuer given to register, or
        else an issuer that the metadata URL is built from.
        """
        issuer = metadata.get("issuer")
        if expected := self._register_kwargs.get("issuer"):
            valid = issuer == expected
        else:
            assert self._server_metadata_url is not None
            valid = _is_metadata_url_issuer(self._server_metadata_url, issuer)

        if not valid:
            raise MismatchingIssuerError(
                description=(
                    f"The issuer {issuer!r} of the server metadata does not "
                    f"match {expected or self._server_metadata_url!r}. If the "
                    "provider uses another issuer, pass it to register."
                ),
            )

        metadata["_loaded_at"] = time.time()
        self.server_metadata.update(metadata)

    def _get_oauth_client(self) -> Any:
        """Create the HTTP client from the application settings.

        The fetched server metadata only provides the token endpoint.
        """
        client_kwargs = {**self.client_kwargs, **self._register_kwargs}
        token_endpoint = self.access_token_url or self.server_metadata.get(
            "token_endpoint"
        )
        if token_endpoint:
            client_kwargs["token_endpoint"] = token_endpoint

        if self.access_token_params is not None:
            client_kwargs["access_token_params"] = self.access_token_params

        session = self.client_cls(
            client_id=self.client_id,
            client_secret=self.client_secret,
            update_token=self._on_update_token,
            **client_kwargs,
        )
        if self.client_auth_methods:
            for f in self.client_auth_methods:
                session.register_client_auth_method(f)

        if self.compliance_fix:
            self.compliance_fix(session)

        session.headers["User-Agent"] = self._user_agent
        return session

    @staticmethod
    def _format_state_params(
        state_data: Mapping[str, Any] | None, params: dict[str, Any]
    ) -> dict[str, Any]:
        if state_data is None or state_data.get("flow") != "authorize":
            raise MismatchingStateError()

        code_verifier = state_data.get("code_verifier")
        if code_verifier:
            params["code_verifier"] = code_verifier

        redirect_uri = state_data.get("redirect_uri")
        if redirect_uri:
            params["redirect_uri"] = redirect_uri
        return params

    @staticmethod
    def _default_request_object_audience(
        metadata: dict[str, Any], kwargs: dict[str, Any]
    ) -> None:
        """Use the issuer of the server as the audience of a request object."""
        if (
            kwargs.get("request_object_key") is not None
            and "request_object_audience" not in kwargs
            and metadata.get("issuer")
        ):
            kwargs["request_object_audience"] = metadata["issuer"]

    @staticmethod
    def _create_oauth2_authorization_url(
        client: Any, authorization_endpoint: str, **kwargs: Any
    ) -> dict[str, Any]:
        rv: dict[str, Any] = {}
        if client.code_challenge_method:
            code_verifier = kwargs.get("code_verifier")
            if not code_verifier:
                code_verifier = generate_token(48)
                kwargs["code_verifier"] = code_verifier
            rv["code_verifier"] = code_verifier
            log.debug(f"Using code_verifier: {code_verifier!r}")

        scopes = scope_to_list(kwargs.get("scope", client.scope))
        if scopes and "openid" in scopes:
            # this is an OpenID Connect service
            nonce = kwargs.get("nonce")
            if not nonce:
                nonce = generate_token(20)
                kwargs["nonce"] = nonce
            rv["nonce"] = nonce

        url, state = client.create_authorization_url(authorization_endpoint, **kwargs)
        rv["url"] = url
        rv["state"] = state
        return rv


class OAuth2Mixin(_RequestMixin, OAuth2Base, Generic[ResponseResultT]):
    def _on_update_token(
        self,
        token: OAuth2Token,
        refresh_token: str | None = None,
        access_token: str | None = None,
    ) -> None:
        if callable(self._update_token):
            self._update_token(
                token,
                refresh_token=refresh_token,
                access_token=access_token,
            )
        self.framework.update_token(
            token,
            refresh_token=refresh_token,
            access_token=access_token,
        )

    def request(
        self,
        method: str,
        url: str,
        token: Mapping[str, Any] | None = None,
        **kwargs: Any,
    ) -> ResponseResultT:
        self.load_server_metadata()
        with self._get_oauth_client() as session:
            return self._send_token_request(session, method, url, token, kwargs)

    def load_server_metadata(self) -> dict[str, Any]:
        if self._server_metadata_url and "_loaded_at" not in self.server_metadata:
            with self._get_session() as session:
                resp = session.request(
                    "GET", self._server_metadata_url, withhold_token=True
                )
                resp.raise_for_status()
                metadata = resp.json()

            self._update_server_metadata(metadata)

        return self.server_metadata

    def create_authorization_url(
        self, redirect_uri: str | URLObject | None = None, **kwargs: Any
    ) -> dict[str, Any]:
        """Generate the authorization url and state for HTTP redirect.

        :param redirect_uri: Callback or redirect URI for authorization.
        :param kwargs: Extra parameters to include.
        :return: dict
        """
        metadata = self.load_server_metadata()
        authorization_endpoint = self.authorize_url or metadata.get(
            "authorization_endpoint"
        )

        if not authorization_endpoint:
            raise RuntimeError('Missing "authorize_url" value')

        if self.authorize_params:
            kwargs.update(self.authorize_params)

        self._default_request_object_audience(metadata, kwargs)
        with self._get_oauth_client() as client:
            if redirect_uri is not None:
                client.redirect_uri = redirect_uri
            return self._create_oauth2_authorization_url(
                client, authorization_endpoint, **kwargs
            )

    def fetch_access_token(
        self, redirect_uri: str | URLObject | None = None, **kwargs: Any
    ) -> OAuth2Token:
        """Fetch access token in the final step.

        :param redirect_uri: Callback or Redirect URI that is used in
                             previous :meth:`authorize_redirect`.
        :param kwargs: Extra parameters to fetch access token.
        :return: A token dict.
        """
        metadata = self.load_server_metadata()
        token_endpoint = self.access_token_url or metadata.get("token_endpoint")
        with self._get_oauth_client() as client:
            if redirect_uri is not None:
                client.redirect_uri = redirect_uri
            return client.fetch_token(token_endpoint, **kwargs)


def _is_metadata_url_issuer(url: str, issuer: object) -> bool:
    """Tell if the metadata URL is built from the issuer.

    Any issuer is accepted when the URL has no well-known path.
    """
    if "/.well-known/" not in urlparse.urlsplit(url).path:
        return True

    if not isinstance(issuer, str):
        return False

    return url in (
        get_oidc_well_known_url(issuer, external=True),
        get_oauth_well_known_url(issuer, external=True),
        get_oauth_well_known_url(issuer, external=True, suffix="openid-configuration"),
    )
