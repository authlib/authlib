from collections.abc import Callable
from collections.abc import Mapping
from typing import TYPE_CHECKING
from typing import Any
from typing import Generic
from typing import cast

from authlib.common._typing import TokenResultT
from authlib.common.encoding import to_native
from authlib.common.errors import AuthlibBaseError
from authlib.oauth2.auth import TokenAuth
from authlib.oauth2.base import OAuth2Error
from authlib.oauth2.client import _load_token_response
from authlib.oauth2.rfc6749 import OAuth2Token


class AssertionClient(Generic[TokenResultT]):
    """Constructs a new Assertion Framework for OAuth 2.0 Authorization Grants
    per :rfc:`7521`. Its type argument is what :meth:`refresh_token` returns: a
    token, or a coroutine of a token.

    :param access_token_params: Extra parameters for the token request, such as
        ``resource`` (:rfc:`8707`). A list is sent as a repeated parameter. The
        other arguments, such as ``scope``, take precedence.
    """

    if TYPE_CHECKING:
        DEFAULT_GRANT_TYPE: str
    else:
        DEFAULT_GRANT_TYPE = None

    ASSERTION_METHODS: dict[Any, Callable[..., str | bytes]] = {}
    token_auth_class: type[TokenAuth] | None = None
    oauth_error_class: type[AuthlibBaseError] = OAuth2Error

    def __init__(
        self,
        session: Any,
        token_endpoint: str,
        issuer: str,
        subject: str | None,
        audience: str | list[str] | None = None,
        grant_type: str | None = None,
        claims: dict[str, Any] | None = None,
        token_placement: str = "header",
        scope: str | None = None,
        client_id: str | None = None,
        leeway: int = 60,
        access_token_params: Mapping[str, Any] | None = None,
        **kwargs: Any,
    ):
        self.session = session

        if audience is None:
            audience = token_endpoint

        self.token_endpoint = token_endpoint

        if grant_type is None:
            grant_type = self.DEFAULT_GRANT_TYPE

        self.grant_type = grant_type

        # https://tools.ietf.org/html/rfc7521#section-5.1
        self.issuer = issuer
        self.subject = subject
        self.audience = audience
        self.claims = claims
        self.scope = scope
        self.client_id = client_id
        self.access_token_params: dict[str, Any] = dict(access_token_params or {})
        if self.token_auth_class is not None:
            self.token_auth = self.token_auth_class(None, token_placement, self)
        self._kwargs = kwargs
        self.leeway = leeway

    @property
    def token(self) -> OAuth2Token | None:
        return self.token_auth.token

    @token.setter
    def token(self, token: Mapping[str, Any] | None) -> None:
        self.token_auth.set_token(token)

    def refresh_token(self) -> TokenResultT:
        """Using Assertions as Authorization Grants to refresh token as
        described in :rfc:`7521#section-4.1`.
        """
        generate_assertion = self.ASSERTION_METHODS[self.grant_type]
        assertion = generate_assertion(
            issuer=self.issuer,
            subject=self.subject,
            audience=self.audience,
            claims=self.claims,
            **self._kwargs,
        )
        params = self.access_token_params.items()
        data = {
            **{key: value for key, value in params if value is not None},
            "assertion": to_native(assertion),
            "grant_type": self.grant_type,
        }
        if self.scope:
            data["scope"] = self.scope
        if self.client_id:
            data["client_id"] = self.client_id

        return self._refresh_token(data)

    def parse_response_token(self, resp: Any) -> OAuth2Token:
        token = _load_token_response(resp)
        if "error" in token:
            raise self.oauth_error_class(
                error=token["error"], description=token.get("error_description")
            )

        self.token = token
        return cast(OAuth2Token, self.token)

    def _refresh_token(self, data: dict[str, Any]) -> TokenResultT:
        resp = self.session.request(
            "POST", self.token_endpoint, data=data, withhold_token=True
        )

        return cast(TokenResultT, self.parse_response_token(resp))

    def __del__(self) -> None:
        if self.session:
            del self.session
