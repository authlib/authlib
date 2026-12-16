from collections.abc import Callable
from collections.abc import Iterable
from collections.abc import Mapping
from typing import Any
from typing import ClassVar
from typing import cast

from requests import PreparedRequest
from requests import Response
from requests import Session
from requests.auth import AuthBase

from authlib.common._typing import URLObject
from authlib.common.errors import AuthlibBaseError
from authlib.oauth2.auth import ClientAuth
from authlib.oauth2.auth import TokenAuth
from authlib.oauth2.client import OAuth2Client
from authlib.oauth2.client import _AuthMethod
from authlib.oauth2.client import _Scope
from authlib.oauth2.rfc6749 import OAuth2Token

from ..base_client import InvalidTokenError
from ..base_client import MissingTokenError
from ..base_client import OAuthError
from ..base_client import UnsupportedTokenTypeError
from .utils import update_session_configure

__all__ = ["OAuth2Session", "OAuth2Auth"]


class OAuth2Auth(AuthBase, TokenAuth):
    """Sign requests for OAuth 2.0, currently only bearer token is supported."""

    def ensure_active_token(self) -> Any:
        if self.client and not self.client.ensure_active_token(self.token):
            raise InvalidTokenError()

    def __call__(self, r: PreparedRequest) -> PreparedRequest:
        self.ensure_active_token()
        request = cast(Any, r)
        try:
            request.url, request.headers, request.body = self.prepare(
                request.url, request.headers, request.body
            )
        except KeyError as error:
            description = f"Unsupported token_type: {str(error)}"
            raise UnsupportedTokenTypeError(description=description) from error
        return r


class OAuth2ClientAuth(AuthBase, ClientAuth):
    """Attaches OAuth Client Authentication to the given Request object."""

    def __call__(self, r: PreparedRequest) -> PreparedRequest:
        request = cast(Any, r)
        request.url, request.headers, request.body = self.prepare(
            request.method, request.url, request.headers, request.body
        )
        return r


class OAuth2Session(OAuth2Client[OAuth2Token, Response], Session):
    """Construct a new OAuth 2 client requests session.

    :param client_id: Client ID, which you get from client registration.
    :param client_secret: Client Secret, which you get from registration.
    :param authorization_endpoint: URL of the authorization server's
        authorization endpoint.
    :param token_endpoint: URL of the authorization server's token endpoint.
    :param token_endpoint_auth_method: client authentication method for
        token endpoint.
    :param revocation_endpoint: URL of the authorization server's OAuth 2.0
        revocation endpoint.
    :param revocation_endpoint_auth_method: client authentication method for
        revocation endpoint.
    :param encode_client_credentials: Encode the client ID and secret before
        they are sent with ``client_secret_basic``, as RFC 6749 §2.3.1
        requires. Set it to ``False`` for a server that does not decode them.
    :param scope: Scope that you needed to access user resources.
    :param state: Shared secret to prevent CSRF attack.
    :param redirect_uri: Redirect URI you registered as callback.
    :param code_challenge_method: PKCE method, ``S256`` or ``plain``.
    :param token: A dict of token attributes such as ``access_token``,
        ``token_type`` and ``expires_at``.
    :param token_placement: The place to put token in HTTP request. Available
        values: "header", "body", "uri".
    :param update_token: A function for you to update token. It accept a
        :class:`OAuth2Token` as parameter.
    :param leeway: Time window in seconds before the actual expiration of the
        authentication token, that the token is considered expired and will
        be refreshed.
    :param default_timeout: If settled, every requests will have a default timeout.
    :param headers: HTTP headers to send with every request of the session.
    :param access_token_params: Extra parameters for ``fetch_token``, such as
        ``audience``. They are also sent when a new token is fetched
        automatically, but not when a token is refreshed with a refresh token.
    """

    client_auth_class: ClassVar[type[ClientAuth]] = OAuth2ClientAuth
    token_auth_class: ClassVar[type[TokenAuth]] = OAuth2Auth
    oauth_error_class: ClassVar[type[AuthlibBaseError]] = OAuthError
    SESSION_REQUEST_PARAMS: ClassVar[Iterable[str]] = (
        "allow_redirects",
        "timeout",
        "cookies",
        "files",
        "proxies",
        "hooks",
        "stream",
        "verify",
        "cert",
        "json",
    )

    def __init__(
        self,
        client_id: str | None = None,
        client_secret: Any = None,
        token_endpoint_auth_method: _AuthMethod | None = None,
        revocation_endpoint_auth_method: _AuthMethod | None = None,
        scope: _Scope | None = None,
        state: str | None = None,
        redirect_uri: str | URLObject | None = None,
        token: Mapping[str, Any] | None = None,
        token_placement: str = "header",
        update_token: Callable[..., object] | None = None,
        leeway: int = 60,
        default_timeout: Any = None,
        *,
        code_challenge_method: str | None = None,
        access_token_params: Mapping[str, Any] | None = None,
        encode_client_credentials: bool = True,
        **kwargs: Any,
    ):
        Session.__init__(self)
        self.default_timeout = default_timeout
        update_session_configure(self, kwargs)

        OAuth2Client.__init__(
            self,
            session=self,
            client_id=client_id,
            client_secret=client_secret,
            token_endpoint_auth_method=token_endpoint_auth_method,
            revocation_endpoint_auth_method=revocation_endpoint_auth_method,
            scope=scope,
            state=state,
            redirect_uri=redirect_uri,
            token=token,
            token_placement=token_placement,
            update_token=update_token,
            leeway=leeway,
            code_challenge_method=code_challenge_method,
            access_token_params=access_token_params,
            encode_client_credentials=encode_client_credentials,
            **kwargs,
        )

    def fetch_access_token(
        self, url: str | URLObject | None = None, **kwargs: Any
    ) -> OAuth2Token:
        """Alias for fetch_token."""
        return self.fetch_token(url, **kwargs)

    def request(  # ty: ignore[incompatible-method-override]
        self,
        method: str,
        url: str,
        withhold_token: bool = False,
        auth: Any = None,
        **kwargs: Any,
    ) -> Response:
        """Send request with auto refresh token feature (if available)."""
        if self.default_timeout:
            kwargs.setdefault("timeout", self.default_timeout)
        if not withhold_token and auth is None:
            if not self.token:
                token_endpoint = self.metadata.get("token_endpoint")
                grant_type = self.metadata.get("grant_type")
                if grant_type == "client_credentials" and token_endpoint:
                    self.fetch_token(
                        token_endpoint,
                        grant_type="client_credentials",
                    )
                else:
                    raise MissingTokenError()
            auth = cast(Any, self.token_auth)
        return super().request(method, url, auth=auth, **kwargs)
