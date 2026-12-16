from collections.abc import Callable
from collections.abc import Mapping
from typing import Any
from typing import ClassVar
from typing import cast

from requests import Response
from requests import Session

from authlib.oauth2.auth import TokenAuth
from authlib.oauth2.rfc6749 import OAuth2Token
from authlib.oauth2.rfc7521 import AssertionClient
from authlib.oauth2.rfc7523 import JWTBearerGrant

from .oauth2_session import OAuth2Auth
from .utils import update_session_configure


class AssertionAuth(OAuth2Auth):
    def ensure_active_token(self) -> Any:
        if self.client and (
            not self.token or self.token.is_expired(self.client.leeway)
        ):
            return self.client.refresh_token()


class AssertionSession(AssertionClient[OAuth2Token], Session):
    """Constructs a new Assertion Framework for OAuth 2.0 Authorization Grants
    per :rfc:`7521`.

    :param access_token_params: Extra parameters for the token request, such as
        ``resource`` (:rfc:`8707`). A list is sent as a repeated parameter. The
        other arguments, such as ``scope``, take precedence.
    :param headers: HTTP headers to send with every request of the session.
    """

    token_auth_class: ClassVar[type[TokenAuth] | None] = AssertionAuth
    JWT_BEARER_GRANT_TYPE: ClassVar[str | None] = JWTBearerGrant.GRANT_TYPE
    ASSERTION_METHODS: ClassVar[dict[Any, Callable[..., str | bytes]]] = {
        JWT_BEARER_GRANT_TYPE: JWTBearerGrant.sign,
    }
    DEFAULT_GRANT_TYPE: ClassVar[str | None] = JWT_BEARER_GRANT_TYPE

    def __init__(
        self,
        token_endpoint: str,
        issuer: str,
        subject: str | None,
        audience: str | list[str] | None = None,
        grant_type: str | None = None,
        claims: dict[str, Any] | None = None,
        token_placement: str = "header",
        scope: str | None = None,
        client_id: str | None = None,
        default_timeout: Any = None,
        leeway: int = 60,
        access_token_params: Mapping[str, Any] | None = None,
        **kwargs: Any,
    ):
        Session.__init__(self)
        self.default_timeout = default_timeout
        update_session_configure(self, kwargs)
        AssertionClient.__init__(
            self,
            session=self,
            token_endpoint=token_endpoint,
            issuer=issuer,
            subject=subject,
            audience=audience,
            grant_type=grant_type,
            claims=claims,
            token_placement=token_placement,
            scope=scope,
            client_id=client_id,
            leeway=leeway,
            access_token_params=access_token_params,
            **kwargs,
        )

    def request(  # ty: ignore[incompatible-method-override]
        self,
        method: str,
        url: str,
        withhold_token: bool = False,
        auth: Any = None,
        **kwargs: Any,
    ) -> Response:
        """Send request with auto refresh token feature."""
        if self.default_timeout:
            kwargs.setdefault("timeout", self.default_timeout)
        if not withhold_token and auth is None:
            auth = cast(Any, self.token_auth)
        return super().request(method, url, auth=auth, **kwargs)
