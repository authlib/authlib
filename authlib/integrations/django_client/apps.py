from typing import TYPE_CHECKING
from typing import Any
from typing import cast

from django.http import HttpRequest
from django.http import HttpResponseRedirect
from requests import Response

from authlib.common._typing import URLObject
from authlib.oauth2.rfc6749 import OAuth2Token

from ..base_client import BaseApp
from ..base_client import FrameworkIntegration
from ..base_client import OAuth1Mixin
from ..base_client import OAuth2Mixin
from ..base_client import OAuthError
from ..base_client import OpenIDMixin
from ..requests_client import OAuth1Session
from ..requests_client import OAuth2Session


def _get_session(request: HttpRequest) -> Any:
    """Return the session that the session middleware adds to the request."""
    return cast(Any, request).session


class DjangoAppMixin:
    if TYPE_CHECKING:
        # The OAuth mixins provide them.
        name: str | None
        framework: FrameworkIntegration

        def create_authorization_url(
            self, redirect_uri: str | URLObject | None = None, **kwargs: Any
        ) -> dict[str, Any]: ...

    def save_authorize_data(self, request: HttpRequest, **kwargs: Any) -> None:
        state = kwargs.pop("state", None)
        if state:
            kwargs["flow"] = "authorize"
            self.framework.set_state_data(_get_session(request), state, kwargs)
        else:
            raise RuntimeError("Missing state value")

    def authorize_redirect(
        self, request: HttpRequest, redirect_uri: str | None = None, **kwargs: Any
    ) -> HttpResponseRedirect:
        """Create a HTTP Redirect for Authorization Endpoint.

        :param request: HTTP request instance from Django view.
        :param redirect_uri: Callback or redirect URI for authorization.
        :param kwargs: Extra parameters to include.
        :return: A HTTP redirect response.
        """
        rv = self.create_authorization_url(redirect_uri, **kwargs)
        self.save_authorize_data(request, redirect_uri=redirect_uri, **rv)
        return HttpResponseRedirect(rv["url"])


class DjangoOAuth1App(DjangoAppMixin, OAuth1Mixin[Response], BaseApp[Response]):
    client_cls = OAuth1Session

    def authorize_access_token(
        self, request: HttpRequest, **kwargs: Any
    ) -> dict[str, Any]:
        """Fetch access token in one step.

        :param request: HTTP request instance from Django view.
        :return: A token dict.
        """
        params = request.GET.dict()
        state = params.get("oauth_token")
        if not state:
            raise OAuthError(description='Missing "oauth_token" parameter')

        data = self.framework.get_state_data(_get_session(request), state)
        if not data:
            raise OAuthError(description='Missing "request_token" in temporary data')

        params["request_token"] = data["request_token"]
        params.update(kwargs)
        self.framework.clear_state_data(_get_session(request), state)
        return self.fetch_access_token(**params)


class DjangoOAuth2App(
    DjangoAppMixin, OAuth2Mixin[Response], OpenIDMixin, BaseApp[Response]
):
    client_cls = OAuth2Session

    def logout_redirect(
        self,
        request: HttpRequest,
        post_logout_redirect_uri: str | None = None,
        id_token_hint: str | None = None,
        **kwargs: Any,
    ) -> HttpResponseRedirect:
        """Create a HTTP Redirect for End Session Endpoint (RP-Initiated Logout).

        :param request: HTTP request instance from Django view.
        :param post_logout_redirect_uri: URI to redirect after logout.
        :param id_token_hint: ID Token previously issued to the RP.
        :param kwargs: Extra parameters (state, client_id, logout_hint, ui_locales).
        :return: A HTTP redirect response.
        """
        result = self.create_logout_url(
            post_logout_redirect_uri=post_logout_redirect_uri,
            id_token_hint=id_token_hint,
            **kwargs,
        )
        if result.get("state"):
            self.framework.set_state_data(
                _get_session(request),
                result["state"],
                {
                    "flow": "logout",
                    "post_logout_redirect_uri": post_logout_redirect_uri,
                },
            )
        return HttpResponseRedirect(result["url"])

    def validate_logout_response(self, request: HttpRequest) -> dict[str, Any]:
        """Validate the state parameter from the logout callback.

        :param request: HTTP request instance from Django view.
        :return: The state data dict.
        :raises OAuthError: If state is missing or invalid.
        """
        state = request.GET.get("state")
        if not state:
            raise OAuthError(description='Missing "state" parameter')

        state_data = self.framework.get_state_data(_get_session(request), state)
        if not state_data or state_data.get("flow") != "logout":
            raise OAuthError(description='Invalid "state" parameter')

        self.framework.clear_state_data(_get_session(request), state)
        state_data.pop("flow")
        return state_data

    def authorize_access_token(
        self, request: HttpRequest, **kwargs: Any
    ) -> OAuth2Token:
        """Fetch access token in one step.

        :param request: HTTP request instance from Django view.
        :return: A token dict.
        """
        data = request.GET if request.method == "GET" else request.POST
        error = data.get("error")
        if error:
            description = data.get("error_description")
            uri = data.get("error_uri")
            raise OAuthError(error=error, description=description, uri=uri)

        params = {"code": data.get("code"), "state": data.get("state")}

        state_data = self.framework.get_state_data(
            _get_session(request), params.get("state")
        )
        params = self._format_state_params(state_data, params)
        self.framework.clear_state_data(_get_session(request), params.get("state"))

        claims_options = kwargs.pop("claims_options", None)
        claims_cls = kwargs.pop("claims_cls", None)
        leeway = kwargs.pop("leeway", 120)
        token = self.fetch_access_token(**params, **kwargs)

        if "id_token" in token and "nonce" in state_data:
            userinfo = self.parse_id_token(
                token,
                nonce=state_data["nonce"],
                claims_options=claims_options,
                claims_cls=claims_cls,
                leeway=leeway,
            )
            token["userinfo"] = userinfo
        return token
