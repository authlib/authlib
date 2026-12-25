from collections.abc import Callable
from collections.abc import Iterable
from collections.abc import Mapping
from collections.abc import MutableMapping
from typing import Any
from typing import Generic
from typing import Protocol
from typing import cast

from authlib.common._typing import ResponseResultT
from authlib.common._typing import TokenResultT
from authlib.common._typing import URLObject
from authlib.common.encoding import to_unicode
from authlib.common.errors import AuthlibBaseError
from authlib.common.security import generate_token
from authlib.common.urls import url_decode

from .auth import ClientAuth
from .auth import TokenAuth
from .base import MissingTokenError
from .base import OAuth2Error
from .rfc6749 import OAuth2Token
from .rfc6749.parameters import parse_authorization_code_response
from .rfc6749.parameters import parse_implicit_response
from .rfc6749.parameters import prepare_grant_uri
from .rfc6749.parameters import prepare_token_request
from .rfc7009 import prepare_revoke_token_request
from .rfc7636 import create_s256_code_challenge
from .rfc9101 import sign_request_object

# Per RFC 7636 §4.2, with "plain" the code_challenge is the code_verifier.
_CODE_CHALLENGE_METHODS: dict[str, Callable[[str], str]] = {
    "S256": create_s256_code_challenge,
    "plain": lambda code_verifier: code_verifier,
}

#: The name of a client authentication method, or a function that
#: authenticates the request.
_AuthMethod = str | Callable[..., Any]
_Scope = str | list[str] | tuple[str, ...] | set[str]


class _NamedAuthMethod(Protocol):
    """A client authentication method with its name, such as
    :class:`~authlib.oauth2.rfc7523.ClientSecretJWT`."""

    @property
    def name(self) -> str: ...

    def __call__(
        self,
        auth: Any,
        method: str,
        uri: str,
        headers: Any,
        body: Any,
        /,
    ) -> Any: ...


DEFAULT_HEADERS = {
    "Accept": "application/json",
    "Content-Type": "application/x-www-form-urlencoded;charset=UTF-8",
}


def _load_token_response(resp: Any) -> dict[str, Any]:
    """Return the JSON object of a token endpoint response.

    Raise the HTTP error of the response when its body is not a JSON object,
    such as a rate-limit page from a gateway.
    """
    if resp.status_code >= 500:
        resp.raise_for_status()

    try:
        token = resp.json()
    except ValueError:
        token = None

    if not isinstance(token, dict):
        resp.raise_for_status()
        raise ValueError(
            f"Token endpoint response is not a JSON object (HTTP {resp.status_code})."
        )
    return token


# Per RFC 8707 §2 and RFC 8693 §2.1, these parameters can be repeated.
_REPEATABLE_PARAMETERS = {"resource", "audience"}


def _form_data(body: str) -> dict[str, Any]:
    """Decode a form body into a dict for requests and httpx.

    Repeatable parameters keep all their values. For other parameters, the
    last value wins.
    """
    data: dict[str, Any] = {}
    for key, value in url_decode(body):
        if key in _REPEATABLE_PARAMETERS:
            data.setdefault(key, []).append(value)
        else:
            data[key] = value

    return data


class OAuth2Client(Generic[TokenResultT, ResponseResultT]):
    """Construct a new OAuth 2 protocol client. Its type arguments are what
    the methods return: a token and a response, or coroutines of them.

    :param session: Requests session object to communicate with
                    authorization server.
    :param client_id: Client ID, which you get from client registration.
    :param client_secret: Client Secret, which you get from registration.
    :param token_endpoint_auth_method: client authentication method for
        token endpoint.
    :param revocation_endpoint_auth_method: client authentication method for
        revocation endpoint.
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
    :param access_token_params: Extra parameters for ``fetch_token``, such as
        ``audience``. They are also sent when a new token is fetched
        automatically, but not when a token is refreshed with a refresh token.
        The keyword arguments of ``fetch_token`` take precedence.
    :param encode_client_credentials: Encode the client ID and secret before
        they are sent with ``client_secret_basic``, as RFC 6749 §2.3.1
        requires. Set it to ``False`` for a server that does not decode them.
    """

    client_auth_class: type[ClientAuth] = ClientAuth
    token_auth_class: type[TokenAuth] = TokenAuth
    oauth_error_class: type[AuthlibBaseError] = OAuth2Error

    EXTRA_AUTHORIZE_PARAMS: Iterable[str] = (
        "response_mode",
        "nonce",
        "prompt",
        "login_hint",
    )
    SESSION_REQUEST_PARAMS: Iterable[str] = []

    def __init__(
        self,
        session: Any,
        client_id: str | None = None,
        client_secret: Any = None,
        token_endpoint_auth_method: _AuthMethod | None = None,
        revocation_endpoint_auth_method: _AuthMethod | None = None,
        scope: _Scope | None = None,
        state: str | None = None,
        redirect_uri: str | URLObject | None = None,
        code_challenge_method: str | None = None,
        token: Mapping[str, Any] | None = None,
        token_placement: str = "header",
        update_token: Callable[..., Any] | None = None,
        leeway: int = 60,
        access_token_params: Mapping[str, Any] | None = None,
        encode_client_credentials: bool = True,
        **metadata: Any,
    ):
        self.session = session
        self.client_id = client_id
        self.client_secret = client_secret
        self.state = state

        if token_endpoint_auth_method is None:
            if client_secret:
                token_endpoint_auth_method = "client_secret_basic"
            else:
                token_endpoint_auth_method = "none"

        self.token_endpoint_auth_method = token_endpoint_auth_method

        if revocation_endpoint_auth_method is None:
            if client_secret:
                revocation_endpoint_auth_method = "client_secret_basic"
            else:
                revocation_endpoint_auth_method = "none"

        self.revocation_endpoint_auth_method = revocation_endpoint_auth_method
        self.encode_client_credentials = encode_client_credentials

        self.scope = scope
        self.redirect_uri = redirect_uri
        self.code_challenge_method = code_challenge_method
        self.access_token_params: dict[str, Any] = dict(access_token_params or {})

        self.token_auth = self.token_auth_class(token, token_placement, self)
        self.update_token = update_token

        token_updater = metadata.pop("token_updater", None)
        if token_updater:
            raise ValueError(
                "update token has been redesigned, checkout the documentation"
            )

        self.metadata = metadata

        self.compliance_hook: dict[str, set[Callable[..., Any]]] = {
            "access_token_response": set(),
            "refresh_token_request": set(),
            "refresh_token_response": set(),
            "revoke_token_request": set(),
            "introspect_token_request": set(),
        }
        self._auth_methods: dict[str, Callable[..., Any]] = {}

        self.leeway = leeway

    def register_client_auth_method(
        self, auth: tuple[str, Callable[..., Any]] | _NamedAuthMethod
    ) -> None:
        """Extend client authenticate for token endpoint.

        :param auth: an instance to sign the request
        """
        if isinstance(auth, tuple):
            self._auth_methods[auth[0]] = auth[1]
        else:
            self._auth_methods[auth.name] = auth

    def client_auth(self, auth_method: _AuthMethod) -> ClientAuth:
        if isinstance(auth_method, str) and auth_method in self._auth_methods:
            auth_method = self._auth_methods[auth_method]
        auth = self.client_auth_class(
            client_id=self.client_id,
            client_secret=self.client_secret,
            auth_method=auth_method,
        )
        auth.encode_client_credentials = self.encode_client_credentials
        return auth

    @property
    def redirect_uri(self) -> str | None:
        return self._redirect_uri

    @redirect_uri.setter
    def redirect_uri(self, uri: str | URLObject | None) -> None:
        self._redirect_uri = to_unicode(uri)

    @property
    def token(self) -> OAuth2Token | None:
        return self.token_auth.token

    @token.setter
    def token(self, token: Mapping[str, Any] | None) -> None:
        self.token_auth.set_token(token)

    def _require_token(self) -> OAuth2Token:
        """Return the token of the client.

        :raises MissingTokenError: if the client has no token
        """
        token = self.token
        if not token:
            raise MissingTokenError()

        return token

    def create_authorization_url(
        self,
        url: str | URLObject,
        state: str | None = None,
        code_verifier: str | None = None,
        *,
        request_object_key: Any = None,
        request_object_alg: str | None = None,
        request_object_expires_in: int = 300,
        request_object_audience: str | list[str] | None = None,
        request_object_header: Mapping[str, Any] | None = None,
        **kwargs: Any,
    ) -> tuple[str, str]:
        """Generate an authorization URL and state.

        :param url: Authorization endpoint url, must be HTTPS.
        :param state: An optional state string for CSRF protection. If not
                      given it will be generated for you.
        :param code_verifier: An optional code_verifier for code challenge.
        :param request_object_key: A key to sign the authorization request
            parameters in a JWT, sent as the ``request`` parameter
            (:rfc:`RFC9101 <9101>`). Use the client secret with an HMAC
            algorithm, and a private key otherwise.
            The URL then only holds ``client_id``, ``response_type``,
            ``scope``, ``state`` and ``request``. The server only reads the
            parameters of the request object.
        :param request_object_alg: The algorithm that signs the request
            object. It is chosen from the type of the key when not given.
        :param request_object_expires_in: Lifetime of the request object in
            seconds, default is 300.
        :param request_object_audience: The ``aud`` claim of the request
            object, usually the issuer of the authorization server.
        :param request_object_header: Extra header parameters of the request
            object, such as ``{"typ": "oauth-authz-req+jwt"}``.
        :param kwargs: Extra parameters to include.
        :return: authorization_url, state
        """
        url = to_unicode(url)
        if state is None:
            state = generate_token()

        response_type = self.metadata.get("response_type", "code")
        response_type = kwargs.pop("response_type", response_type)
        if "redirect_uri" in kwargs:
            kwargs["redirect_uri"] = to_unicode(kwargs["redirect_uri"])
        else:
            kwargs["redirect_uri"] = self.redirect_uri

        if "scope" not in kwargs:
            kwargs["scope"] = self.scope

        method = self.code_challenge_method
        if method and method not in _CODE_CHALLENGE_METHODS:
            raise ValueError(f"Unsupported code_challenge_method {method!r}.")

        if code_verifier and method and "code" in response_type.split():
            kwargs["code_challenge"] = _CODE_CHALLENGE_METHODS[method](code_verifier)
            kwargs["code_challenge_method"] = method

        for k in self.EXTRA_AUTHORIZE_PARAMS:
            if k not in kwargs and k in self.metadata:
                kwargs[k] = self.metadata[k]

        if request_object_key is not None:
            # The request object holds all the parameters. Only the
            # parameters that OAuth 2.0 and OpenID Connect require stay in
            # the URL (RFC9101 section 5, OpenID Connect Core section 6.1).
            request_object = sign_request_object(
                request_object_key,
                cast(str, self.client_id),
                {"response_type": response_type, "state": state, **kwargs},
                alg=request_object_alg,
                audience=request_object_audience,
                header=request_object_header,
                expires_in=request_object_expires_in,
            )
            kwargs = {
                key: value
                for key, value in kwargs.items()
                if key == "scope" and value is not None
            }
            kwargs["request"] = request_object

        uri = prepare_grant_uri(
            url,
            client_id=cast(str, self.client_id),
            response_type=response_type,
            state=state,
            **kwargs,
        )
        return uri, state

    def fetch_token(
        self,
        url: str | URLObject | None = None,
        body: str = "",
        method: str = "POST",
        headers: MutableMapping[str, str] | None = None,
        auth: Any = None,
        grant_type: str | None = None,
        state: str | None = None,
        **kwargs: Any,
    ) -> TokenResultT:
        """Generic method for fetching an access token from the token endpoint.

        :param url: Access Token endpoint URL, if not configured,
                    ``authorization_response`` is used to extract token from
                    its fragment (implicit way).
        :param body: Optional application/x-www-form-urlencoded body to add the
                     include in the token request. Prefer kwargs over body.
        :param method: The HTTP method used to make the request. Defaults
                       to POST, but may also be GET. Other methods should
                       be added as needed.
        :param headers: Dict to default request headers with.
        :param auth: An auth tuple or method as accepted by requests.
        :param grant_type: Use specified grant_type to fetch token.
        :param state: Optional "state" value to fetch token.
        :param kwargs: Extra parameters for the token request. ``scope`` can be
                       a list. ``resource`` and ``audience`` can be a list,
                       sent as a repeated parameter.
        :return: A :class:`OAuth2Token` object (a dict too).
        """
        state = state or self.state
        kwargs = {**self.access_token_params, **kwargs}
        default_grant_type = kwargs.pop("grant_type", None)
        grant_type = grant_type or default_grant_type
        # implicit  grant_type
        authorization_response = to_unicode(kwargs.pop("authorization_response", None))
        if "redirect_uri" in kwargs:
            kwargs["redirect_uri"] = to_unicode(kwargs["redirect_uri"])

        if authorization_response and "#" in authorization_response:
            token = self.token_from_fragment(authorization_response, state)
            return cast(TokenResultT, token)

        session_kwargs = self._extract_session_request_params(kwargs)

        if authorization_response:
            grant_type = "authorization_code"
            params = parse_authorization_code_response(
                authorization_response,
                state=state,
            )
            kwargs["code"] = params["code"]

        if grant_type is None:
            grant_type = self.metadata.get("grant_type")

        if grant_type is None:
            grant_type = _guess_grant_type(kwargs)
            self.metadata["grant_type"] = grant_type
        elif grant_type == "client_credentials":
            self.metadata["grant_type"] = grant_type

        body = self._prepare_token_endpoint_body(body, grant_type, **kwargs)

        if auth is None:
            auth = self.client_auth(self.token_endpoint_auth_method)

        if headers is None:
            headers = DEFAULT_HEADERS

        if url is None:
            url = self.metadata.get("token_endpoint")
        elif grant_type == "client_credentials" and not self.metadata.get(
            "token_endpoint"
        ):
            self.metadata["token_endpoint"] = to_unicode(url)

        return self._fetch_token(
            to_unicode(url),
            body=body,
            auth=auth,
            method=method,
            headers=headers,
            **session_kwargs,
        )

    def token_from_fragment(
        self, authorization_response: str, state: str | None = None
    ) -> OAuth2Token:
        token = parse_implicit_response(authorization_response, state)
        if "error" in token:
            raise self.oauth_error_class(
                error=token["error"], description=token.get("error_description")
            )
        self.token = token
        return cast(OAuth2Token, self.token)

    def refresh_token(
        self,
        url: str | URLObject | None = None,
        refresh_token: str | None = None,
        body: str = "",
        auth: Any = None,
        headers: MutableMapping[str, str] | None = None,
        **kwargs: Any,
    ) -> TokenResultT:
        """Fetch a new access token using a refresh token.

        :param url: Refresh Token endpoint, must be HTTPS.
        :param refresh_token: The refresh_token to use.
        :param body: Optional application/x-www-form-urlencoded body to add the
                     include in the token request. Prefer kwargs over body.
        :param auth: An auth tuple or method as accepted by requests.
        :param headers: Dict to default request headers with.
        :param kwargs: Extra parameters for the token request. ``scope`` can be
                       a list. ``resource`` and ``audience`` can be a list,
                       sent as a repeated parameter.
        :return: A :class:`OAuth2Token` object (a dict too).
        """
        session_kwargs = self._extract_session_request_params(kwargs)
        refresh_token = refresh_token or self._require_token().get("refresh_token")
        if "scope" not in kwargs and self.scope:
            kwargs["scope"] = self.scope
        body = prepare_token_request(
            "refresh_token", body, refresh_token=refresh_token, **kwargs
        )

        if headers is None:
            headers = DEFAULT_HEADERS.copy()

        if url is None:
            url = self.metadata.get("token_endpoint")

        url = to_unicode(url)
        for hook in self.compliance_hook["refresh_token_request"]:
            url, headers, body = hook(url, headers, body)

        if auth is None:
            auth = self.client_auth(self.token_endpoint_auth_method)

        return self._refresh_token(
            url,
            refresh_token=refresh_token,
            body=body,
            headers=headers,
            auth=auth,
            **session_kwargs,
        )

    def ensure_active_token(self, token: OAuth2Token | None = None) -> Any:
        if token is None:
            token = self._require_token()
        if not token.is_expired(leeway=self.leeway):
            return True
        refresh_token = token.get("refresh_token")
        url = self.metadata.get("token_endpoint")
        if refresh_token and url:
            self.refresh_token(url, refresh_token=refresh_token)
            return True
        elif self.metadata.get("grant_type") == "client_credentials":
            access_token = token["access_token"]
            new_token = self.fetch_token(url, grant_type="client_credentials")
            if self.update_token:
                self.update_token(new_token, access_token=access_token)
            return True

        return False

    def revoke_token(
        self,
        url: str | URLObject,
        token: str | None = None,
        token_type_hint: str | None = None,
        body: str | None = None,
        auth: Any = None,
        headers: MutableMapping[str, str] | None = None,
        **kwargs: Any,
    ) -> ResponseResultT:
        """Revoke token method defined via :rfc:`7009`.

        :param url: Revoke Token endpoint, must be HTTPS.
        :param token: The token to be revoked.
        :param token_type_hint: The type of the token that to be revoked.
                                It can be "access_token" or "refresh_token".
        :param body: Optional application/x-www-form-urlencoded body to add the
                     include in the token request. Prefer kwargs over body.
        :param auth: An auth tuple or method as accepted by requests.
        :param headers: Dict to default request headers with.
        :return: Revocation Response
        """
        if auth is None:
            auth = self.client_auth(self.revocation_endpoint_auth_method)
        return self._handle_token_hint(
            "revoke_token_request",
            url,
            token=token,
            token_type_hint=token_type_hint,
            body=body,
            auth=auth,
            headers=headers,
            **kwargs,
        )

    def introspect_token(
        self,
        url: str | URLObject,
        token: str | None = None,
        token_type_hint: str | None = None,
        body: str | None = None,
        auth: Any = None,
        headers: MutableMapping[str, str] | None = None,
        **kwargs: Any,
    ) -> ResponseResultT:
        """Implementation of OAuth 2.0 Token Introspection defined via :rfc:`7662`.

        :param url: Introspection Endpoint, must be HTTPS.
        :param token: The token to be introspected.
        :param token_type_hint: The type of the token that to be revoked.
                                It can be "access_token" or "refresh_token".
        :param body: Optional application/x-www-form-urlencoded body to add the
                     include in the token request. Prefer kwargs over body.
        :param auth: An auth tuple or method as accepted by requests.
        :param headers: Dict to default request headers with.
        :return: Introspection Response
        """
        if auth is None:
            auth = self.client_auth(self.token_endpoint_auth_method)
        return self._handle_token_hint(
            "introspect_token_request",
            url,
            token=token,
            token_type_hint=token_type_hint,
            body=body,
            auth=auth,
            headers=headers,
            **kwargs,
        )

    def register_compliance_hook(
        self, hook_type: str, hook: Callable[..., Any]
    ) -> None:
        """Register a hook for request/response tweaking.

        Available hooks are:

        * access_token_response: invoked before token parsing.
        * refresh_token_request: invoked before refreshing token.
        * refresh_token_response: invoked before refresh token parsing.
        * protected_request: invoked before making a request.
        * revoke_token_request: invoked before revoking a token.
        * introspect_token_request: invoked before introspecting a token.
        """
        if hook_type == "protected_request":
            self.token_auth.hooks.add(hook)
            return

        if hook_type not in self.compliance_hook:
            raise ValueError(
                "Hook type %s is not in %s.", hook_type, self.compliance_hook
            )
        self.compliance_hook[hook_type].add(hook)

    def parse_response_token(self, resp: Any) -> OAuth2Token:
        token = _load_token_response(resp)
        if "error" in token:
            raise self.oauth_error_class(
                error=token["error"], description=token.get("error_description")
            )
        self.token = token
        return cast(OAuth2Token, self.token)

    def _fetch_token(
        self,
        url: str,
        body: str = "",
        headers: MutableMapping[str, str] | None = None,
        auth: Any = None,
        method: str = "POST",
        **kwargs: Any,
    ) -> TokenResultT:
        if method.upper() == "POST":
            resp = self.session.post(
                url, data=_form_data(body), headers=headers, auth=auth, **kwargs
            )
        else:
            if "?" in url:
                url = "&".join([url, body])
            else:
                url = "?".join([url, body])
            resp = self.session.request(
                method, url, headers=headers, auth=auth, **kwargs
            )

        for hook in self.compliance_hook["access_token_response"]:
            resp = hook(resp)

        return cast(TokenResultT, self.parse_response_token(resp))

    def _refresh_token(
        self,
        url: str,
        refresh_token: str | None = None,
        body: str = "",
        headers: MutableMapping[str, str] | None = None,
        auth: Any = None,
        **kwargs: Any,
    ) -> TokenResultT:
        resp: Any = self._http_post(
            url, body=body, auth=auth, headers=headers, **kwargs
        )

        for hook in self.compliance_hook["refresh_token_response"]:
            resp = hook(resp)

        token = self.parse_response_token(resp)
        if "refresh_token" not in token:
            cast(OAuth2Token, self.token)["refresh_token"] = refresh_token

        if callable(self.update_token):
            self.update_token(self.token, refresh_token=refresh_token)

        return cast(TokenResultT, self.token)

    def _handle_token_hint(
        self,
        hook: str,
        url: str | URLObject,
        token: str | None = None,
        token_type_hint: str | None = None,
        body: str | None = None,
        auth: Any = None,
        headers: MutableMapping[str, str] | None = None,
        **kwargs: Any,
    ) -> ResponseResultT:
        url = to_unicode(url)
        if token is None:
            current_token = self._require_token()
            token = current_token.get("refresh_token") or current_token.get(
                "access_token"
            )

        if body is None:
            body = ""

        body, headers = prepare_revoke_token_request(
            cast(str, token),
            token_type_hint,
            body,
            headers,
        )

        for compliance_hook in self.compliance_hook[hook]:
            url, headers, body = compliance_hook(url, headers, body)

        if auth is None:
            auth = self.client_auth(self.revocation_endpoint_auth_method)

        session_kwargs = self._extract_session_request_params(kwargs)
        return self._http_post(url, body, auth=auth, headers=headers, **session_kwargs)

    def _prepare_token_endpoint_body(
        self, body: str, grant_type: str, **kwargs: Any
    ) -> str:
        if grant_type == "authorization_code":
            if "redirect_uri" not in kwargs:
                kwargs["redirect_uri"] = self.redirect_uri
            return prepare_token_request(grant_type, body, **kwargs)

        if "scope" not in kwargs and self.scope:
            kwargs["scope"] = self.scope
        return prepare_token_request(grant_type, body, **kwargs)

    def _extract_session_request_params(self, kwargs: dict[str, Any]) -> dict[str, Any]:
        """Extract parameters for session object from the passing ``**kwargs``."""
        rv = {}
        for k in self.SESSION_REQUEST_PARAMS:
            if k in kwargs:
                rv[k] = kwargs.pop(k)
        return rv

    def _http_post(
        self,
        url: str,
        body: str = "",
        auth: Any = None,
        headers: MutableMapping[str, str] | None = None,
        **kwargs: Any,
    ) -> ResponseResultT:
        return self.session.post(
            url, data=_form_data(body), headers=headers, auth=auth, **kwargs
        )

    def __del__(self) -> None:
        del self.session


def _guess_grant_type(kwargs: Mapping[str, Any]) -> str:
    if "code" in kwargs:
        grant_type = "authorization_code"
    elif "username" in kwargs and "password" in kwargs:
        grant_type = "password"
    else:
        grant_type = "client_credentials"
    return grant_type
