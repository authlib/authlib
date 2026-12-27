from collections.abc import Callable
from collections.abc import Mapping
from collections.abc import Sequence
from functools import partial
from typing import Any
from typing import Generic
from typing import Literal
from typing import TypeVar
from typing import cast
from typing import get_origin
from typing import overload

from joserfc.errors import MissingKeyError
from joserfc.jwk import Key
from joserfc.jwk import KeySet

from authlib._joserfc_helpers import select_signing_key
from authlib.common.errors import ContinueIteration
from authlib.common.hooks import Hookable
from authlib.deprecate import call_with_accepted_arguments
from authlib.deprecate import deprecate
from authlib.deprecate import deprecate_missing_arguments
from authlib.oauth2.base import invalid_error_characters

from ._typevars import ClientT
from ._typevars import ResponseT
from ._typevars import UserT
from .authenticate_client import ClientAuthentication
from .authenticate_client import _ClientAuthMethod
from .endpoint import Endpoint
from .endpoint import EndpointRequest
from .endpoint import _ServerEndpoint
from .errors import InvalidRequestError
from .errors import InvalidScopeError
from .errors import OAuth2Error
from .errors import UnsupportedGrantTypeError
from .errors import UnsupportedResponseTypeError
from .grants.base import AuthorizationEndpointMixin
from .grants.base import BaseGrant
from .grants.base import TokenEndpointMixin
from .grants.base import validate_no_repeated_parameter
from .models import AuthorizationSessionMixin
from .models import ClientMixin
from .requests import JsonRequest
from .requests import OAuth2Request
from .responses import AuthorizationResponse
from .responses import JsonResponse
from .responses import OAuth2Response
from .responses import _encode_redirect
from .token_endpoint import TokenEndpoint
from .util import bind_server
from .util import scope_to_list

_TokenGenerator = Callable[..., dict[str, Any]]
_GrantExtension = Callable[[Any], object]
_G = TypeVar(
    "_G", bound=AuthorizationEndpointMixin[Any, Any] | TokenEndpointMixin[Any, Any]
)


class AuthorizationServer(Hookable, Generic[ClientT, UserT, ResponseT]):
    """Authorization server that handles Authorization Endpoint and Token
    Endpoint. Its type arguments are the client and user models, such as
    ``AuthorizationServer[Client, User]``. The framework integrations add
    a third one, the response type of the framework.

    :param scopes_supported: A list of supported scopes by this authorization server.
    """

    #: Per RFC 9700 §4.11.2, the server must authenticate the user before it
    #: redirects them. When the request of an anonymous user has an error
    #: for the redirect URI, :meth:`get_consent_grant` returns the grant with
    #: the ``"login"`` interaction instead of raising it. The error is raised
    #: after the login. An error raised before a grant is found, such as
    #: ``unsupported_response_type`` or an error of a request object, is
    #: deferred too. Silent requests, such as the OpenID Connect
    #: ``prompt=none``, are not concerned.
    defer_anonymous_errors = True

    def __init__(self, scopes_supported: Sequence[str] | None = None):
        super().__init__()
        self.scopes_supported: Sequence[str] | None = scopes_supported
        self._token_generators: dict[str, _TokenGenerator] = {}
        self._client_auth: ClientAuthentication[ClientT] | None = None
        self._authorization_grants: list[
            tuple[
                type[AuthorizationEndpointMixin[ClientT, UserT]],
                Sequence[_GrantExtension] | None,
            ]
        ] = []
        self._token_grants: list[
            tuple[
                type[TokenEndpointMixin[ClientT, UserT]],
                Sequence[_GrantExtension] | None,
            ]
        ] = []
        self._endpoints: dict[str | None, list[_ServerEndpoint[ClientT, UserT]]] = {}
        self._extensions: list[
            Callable[[AuthorizationServer[ClientT, UserT]], object]
        ] = []
        self._authorization_parameters: dict[str, type] = {}
        deprecate_missing_arguments("method", self.generate_token, ["request"])

    def query_client(self, client_id: str) -> ClientT | None:
        """Query OAuth client by client_id. The client model class MUST
        implement the methods described by
        :class:`~authlib.oauth2.rfc6749.ClientMixin`.
        """
        raise NotImplementedError()

    def save_token(
        self, token: dict[str, Any], request: OAuth2Request[ClientT, UserT]
    ) -> object:
        """Define function to save the generated token into database."""
        raise NotImplementedError()

    def get_server_metadata(self) -> dict[str, Any]:
        """Return the metadata that the server publishes, per :rfc:`8414`.
        The server reads these values from it:

        - ``token_endpoint_auth_methods_supported``
        - ``revocation_endpoint_auth_methods_supported``
        - ``introspection_endpoint_auth_methods_supported``
        - ``code_challenge_methods_supported``

        They replace the default methods of the grants, of the endpoints and
        of :class:`~authlib.oauth2.rfc7636.CodeChallenge`::

            def get_server_metadata(self):
                return {
                    "token_endpoint_auth_methods_supported": ["client_secret_post"],
                    "code_challenge_methods_supported": ["S256"],
                }

        The methods set on a subclass, such as ``TOKEN_ENDPOINT_AUTH_METHODS``,
        win over the metadata. Without a value in the metadata, the default
        methods apply. The published methods that are not registered on the
        server are ignored. This method is called during the requests.

        :return: a dict of server metadata
        """
        return {}

    def resolve_jwks(self) -> Key | KeySet | None:
        """Return every key that the server publishes, with their private
        part: the active key, the retired keys and the next keys. The server
        signs its JWTs with them, like the ID tokens, and verifies the JWTs
        that it issued before, like an ``id_token_hint``::

            def resolve_jwks(self):
                return KeySet.import_key_set(load_private_jwks())

        Return asymmetric keys only, with a ``kid`` each. Publish their
        public part at the ``jwks_uri`` of the server metadata, with
        ``as_dict(private=False)``. This method exports the secret of a
        symmetric key.

        By default, the server has no key.

        :return: a joserfc ``Key`` or ``KeySet``, or ``None``
        """
        return None

    def resolve_signing_key(self, alg: str) -> Key:
        """Return the key that signs the JWTs of the server with ``alg``.

        By default, it returns the key of :meth:`resolve_jwks` that can sign
        with ``alg``. When several keys can, for instance during a key
        rotation, it raises an error: override this method to return the
        active key::

            def resolve_signing_key(self, alg):
                return self.resolve_jwks().get_by_kid(load_active_kid(alg))

        :param alg: the algorithm of the JWT, like ``RS256``
        :return: a joserfc ``Key``
        :raises joserfc.errors.MissingKeyError: if no key or several keys can
            sign with ``alg``
        """
        jwks = self.resolve_jwks()
        if jwks is None:
            raise MissingKeyError(
                "The server has no key. Implement 'resolve_jwks' on the "
                "authorization server."
            )

        return select_signing_key(jwks, alg)

    def generate_token(
        self,
        grant_type: str,
        client: ClientT,
        user: UserT | None = None,
        scope: str | None = None,
        expires_in: int | None = None,
        include_refresh_token: bool = True,
        request: OAuth2Request[ClientT, UserT] | None = None,
    ) -> dict[str, Any]:
        """Generate the token dict.

        :param grant_type: current requested grant_type.
        :param client: the client that making the request.
        :param user: current authorized user.
        :param expires_in: if provided, use this value as expires_in.
        :param scope: current requested scope.
        :param include_refresh_token: should refresh_token be included.
        :param request: the current request.
        :return: Token dict
        """
        # generator for a specified grant type
        func = self._token_generators.get(grant_type)
        if not func:
            # default generator for all grant types
            func = self._token_generators.get("default")
        if not func:
            raise RuntimeError("No configured token generator")

        return call_with_accepted_arguments(
            func,
            ["request"],
            grant_type=grant_type,
            client=client,
            user=user,
            scope=scope,
            expires_in=expires_in,
            include_refresh_token=include_refresh_token,
            request=request,
        )

    def register_token_generator(self, grant_type: str, func: _TokenGenerator) -> None:
        """Register a function as token generator for the given ``grant_type``.
        Developers MUST register a default token generator with a special
        ``grant_type=default``::

            def generate_bearer_token(
                grant_type,
                client,
                user=None,
                scope=None,
                expires_in=None,
                include_refresh_token=True,
                request=None,
            ):
                token = {"token_type": "Bearer", "access_token": ...}
                if include_refresh_token:
                    token["refresh_token"] = ...
                ...
                return token


            authorization_server.register_token_generator(
                "default", generate_bearer_token
            )

        If you register a generator for a certain grant type, that generator will only works
        for the given grant type::

            authorization_server.register_token_generator(
                "client_credentials",
                generate_bearer_token,
            )

        The generator receives the current request as ``request``, or ``None``
        when the token is generated outside a request.

        :param grant_type: string name of the grant type
        :param func: a function to generate token
        """
        deprecate_missing_arguments("token generator", func, ["request"], stacklevel=5)
        bind_server(func, self)
        self._token_generators[grant_type] = func

    def authenticate_client(
        self,
        request: OAuth2Request[ClientT, UserT],
        methods: Sequence[str],
        endpoint: str = "token",
    ) -> ClientT:
        """Authenticate client via HTTP request information with the given
        methods, such as ``client_secret_basic``, ``client_secret_post``.
        """
        if self._client_auth is None:
            self._client_auth = ClientAuthentication(self.query_client)
        return self._client_auth(request, methods, endpoint)

    def register_client_auth_method(
        self, method: str, func: _ClientAuthMethod[ClientT]
    ) -> None:
        """Add more client auth method. The default methods are:

        * none: The client is a public client and does not have a client secret
        * client_secret_post: The client uses the HTTP POST parameters
        * client_secret_basic: The client uses HTTP Basic

        :param method: Name of the Auth method
        :param func: Function to authenticate the client

        The auth method accept two parameters: ``query_client`` and ``request``,
        an example for this method::

            def authenticate_client_via_custom(query_client, request):
                client_id = request.headers["X-Client-Id"]
                client = query_client(client_id)
                do_some_validation(client)
                return client


            authorization_server.register_client_auth_method(
                "custom", authenticate_client_via_custom
            )
        """
        if self._client_auth is None:
            self._client_auth = ClientAuthentication(self.query_client)

        bind_server(func, self)
        self._client_auth.register(method, func)

    def has_client_auth_method(self, method: str) -> bool:
        """Tell whether a client authentication method is registered.

        :param method: Name of the Auth method
        """
        if self._client_auth is None:
            self._client_auth = ClientAuthentication(self.query_client)

        return self._client_auth.has_method(method)

    def register_extension(
        self, extension: Callable[["AuthorizationServer[ClientT, UserT]"], object]
    ) -> None:
        extension(self)
        self._extensions.append(extension)

    def register_authorization_parameters(self, parameters: Mapping[str, type]) -> None:
        """Add authorization request parameters to all the grants. A server
        extension calls it with the parameters it introduces::

            server.register_authorization_parameters({"response_mode": str})

        :param parameters: a dict of parameter names and JSON types
        """
        self._authorization_parameters.update(parameters)

    @property
    def authorization_parameters(self) -> dict[str, type]:
        """The authorization request parameters known before a grant is
        chosen, with their JSON types: those of RFC 6749 and of the server
        extensions."""
        return {
            **AuthorizationEndpointMixin.AUTHORIZATION_PARAMETERS,
            **self._authorization_parameters,
        }

    def get_error_uri(self, request: Any, error: OAuth2Error) -> str | None:
        """Return a URI for the given error, framework may implement this method."""
        return None

    def set_error_response_mode(
        self,
        request: OAuth2Request[ClientT, UserT],
        grant: AuthorizationEndpointMixin[ClientT, UserT] | None,
        error: OAuth2Error,
    ) -> None:
        """Set the response mode of an error of an authorization request. The
        error uses the response mode of the grant.

        :param request: the authorization request
        :param grant: the grant of the request, or ``None`` when the error is
            raised by :meth:`get_authorization_grant` or its hooks
        :param error: the :class:`~authlib.oauth2.OAuth2Error` of the request
        """
        if error.response_mode is None:
            error.response_mode = getattr(grant, "response_mode", None)

    def send_signal(self, name: str, *args: Any, **kwargs: Any) -> None:
        """Framework integration can re-implement this method to support
        signal system.
        """
        raise NotImplementedError()

    def create_oauth2_request(self, request: Any) -> OAuth2Request[ClientT, UserT]:
        """This method MUST be implemented in framework integrations. It is
        used to create an OAuth2Request instance.

        :param request: the "request" instance in framework
        :return: OAuth2Request instance
        """
        raise NotImplementedError()

    def create_json_request(self, request: Any) -> JsonRequest:
        """This method MUST be implemented in framework integrations. It is
        used to create an HttpRequest instance.

        :param request: the "request" instance in framework
        :return: HttpRequest instance
        """
        raise NotImplementedError()

    def handle_response(
        self,
        status: int | None,
        body: dict[str, Any] | str | None,
        headers: list[tuple[str, str]],
    ) -> ResponseT:
        """Return HTTP response. Framework MUST implement this function."""
        raise NotImplementedError()

    def validate_requested_scope(self, scope: str | None) -> None:
        """Validate if requested scope is supported by Authorization Server.
        Developers CAN re-write this method to meet your needs.
        """
        if scope and self.scopes_supported:
            scopes = set(scope_to_list(scope))
            if not set(self.scopes_supported).issuperset(scopes):
                raise InvalidScopeError()

    def register_grant(
        self,
        grant_cls: type[BaseGrant[ClientT, UserT]],
        extensions: Sequence[_GrantExtension] | None = None,
    ) -> None:
        """Register a grant class into the endpoint registry. Developers
        can implement the grants in ``authlib.oauth2.rfc6749.grants`` and
        register with this method::

            class AuthorizationCodeGrant(grants.AuthorizationCodeGrant):
                def authenticate_user(self, authorization_code):
                    # ...

            authorization_server.register_grant(AuthorizationCodeGrant)

        :param grant_cls: a grant class.
        :param extensions: extensions for the grant class.
        """
        for extension in extensions or []:
            bind_server(extension, self)

        if hasattr(grant_cls, "check_authorization_endpoint"):
            authorization_grant_cls = cast(
                type[AuthorizationEndpointMixin[ClientT, UserT]], grant_cls
            )
            self._authorization_grants.append((authorization_grant_cls, extensions))
        if hasattr(grant_cls, "check_token_endpoint"):
            token_grant_cls = cast(type[TokenEndpointMixin[ClientT, UserT]], grant_cls)
            self._token_grants.append((token_grant_cls, extensions))

    def register_endpoint(
        self,
        endpoint: type[_ServerEndpoint[ClientT, UserT]]
        | _ServerEndpoint[ClientT, UserT],
    ) -> None:
        """Add extra endpoint to authorization server. e.g.
        RevocationEndpoint::

            authorization_server.register_endpoint(RevocationEndpoint)

        :param endpoint: An endpoint class or instance.
        """
        if isinstance(endpoint, type) or get_origin(endpoint) is not None:
            endpoint_cls = cast(
                Callable[
                    ["AuthorizationServer[ClientT, UserT]"],
                    _ServerEndpoint[ClientT, UserT],
                ],
                endpoint,
            )
            instance = endpoint_cls(self)
        else:
            instance = cast(_ServerEndpoint[ClientT, UserT], endpoint)
            instance.server = self

        endpoints = self._endpoints.setdefault(instance.ENDPOINT_NAME, [])
        if endpoints and isinstance(instance, TokenEndpoint):
            deprecate(
                f"Registering several '{instance.ENDPOINT_NAME}' endpoints is "
                "deprecated. To handle several token formats, register them on "
                "one endpoint with 'register_token_format'.",
                version="1.11.0",
                stacklevel=4,
            )

        endpoints.append(instance)

    def get_authorization_grant(
        self, request: OAuth2Request[ClientT, UserT]
    ) -> AuthorizationEndpointMixin[ClientT, UserT]:
        """Find the authorization grant for current request.

        :param request: OAuth2Request instance.
        :return: grant instance
        """
        for grant_cls, extensions in self._authorization_grants:
            if grant_cls.check_authorization_endpoint(request):
                return _create_grant(grant_cls, extensions, request, self)

        redirect_uri = None
        if client_id := request.payload.client_id:
            if client := self.query_client(client_id):
                request.client = client
                redirect_uri = _get_error_redirect_uri(request, client)

        response_type = request.payload.response_type
        if not response_type:
            raise InvalidRequestError(
                "Missing 'response_type' parameter.", redirect_uri=redirect_uri
            )

        description = (
            f"The response type '{response_type}' is not supported by the server."
        )
        if invalid_error_characters(response_type):
            description = "The response type is not supported by the server."

        raise UnsupportedResponseTypeError(
            response_type,
            description=description,
            redirect_uri=redirect_uri,
        )

    def get_consent_grant(
        self,
        request: Any = None,
        end_user: UserT | None = None,
        session: AuthorizationSessionMixin | None = None,
    ) -> AuthorizationEndpointMixin[ClientT, UserT]:
        """Validate current HTTP request for authorization page. This page
        is designed for resource owner to grant or deny the authorization.

        :param request: HTTP request instance
        :param end_user: the logged-in user, or ``None``
        :param session: an
            :class:`~authlib.oauth2.rfc6749.AuthorizationSessionMixin`. Its
            user replaces ``end_user``.
        :raises ValueError: if ``end_user`` is not the user of ``session``
        """
        request = self.create_oauth2_request(request)
        if session is not None:
            user = session.get_user()
            if end_user is not None and end_user != user:
                raise ValueError("'end_user' is not the user of the 'session'.")

            end_user = user

        grant = None
        try:
            request.user = end_user
            validate_no_repeated_parameter(request, self.authorization_parameters)

            grant = self.get_authorization_grant(request)
            grant.authorization_session = session
            grant.validate_no_multiple_request_parameter(request)
            _identify_request(grant, request, session)

            grant.validate_consent_request()
            grant.validate_interactions()
            if grant.interactions:
                _keep_request_time(request)

        except OAuth2Error as error:
            # REQUIRED if a "state" parameter was present in the client
            # authorization request.  The exact value received from the
            # client.
            error.state = request.payload.state
            self.set_error_response_mode(request, grant, error)
            if grant is None:
                grant = _create_error_grant(self, request, session)

            if self._is_deferred(request, grant, error):
                error.redirect_uri = None
                grant.interactions = ["login"]
                grant._deferred_error = error
                _keep_request_time(request)
                return grant

            if session is not None:
                session.end_request(request)

            _check_error_redirect(session, request, error)
            raise

        except Exception:
            if session is not None:
                session.end_request(request)

            raise

        return grant

    def _is_deferred(
        self,
        request: OAuth2Request[ClientT, UserT],
        grant: AuthorizationEndpointMixin[ClientT, UserT],
        error: OAuth2Error,
    ) -> bool:
        """Tell if an error must wait for the login of the user before it is
        redirected. Per RFC 9700 §4.11.2.

        :param request: the authorization request
        :param grant: the grant of the request. When the error is raised
            before a grant is found, it is a grant that only keeps the error.
        :param error: the :class:`~authlib.oauth2.OAuth2Error` of the request
        """
        return (
            self.defer_anonymous_errors
            and error.redirect_uri is not None
            and not request.user
            and not grant.silent
        )

    def get_token_grant(
        self, request: OAuth2Request[ClientT, UserT]
    ) -> TokenEndpointMixin[ClientT, UserT]:
        """Find the token grant for current request.

        :param request: OAuth2Request instance.
        :return: grant instance
        """
        for grant_cls, extensions in self._token_grants:
            if grant_cls.check_token_endpoint(request):
                return _create_grant(grant_cls, extensions, request, self)
        raise UnsupportedGrantTypeError(request.payload.grant_type)

    def validate_endpoint_request(
        self, name: str, request: Any = None
    ) -> EndpointRequest[ClientT, UserT]:
        """Validate endpoint request and return the validated request object.

        Use this for interactive endpoints where you need to handle UI
        between validation and response creation.

        :param name: Endpoint name
        :param request: HTTP request instance
        :returns: Validated EndpointRequest object
        :raises OAuth2Error: If validation fails
        :raises RuntimeError: If endpoint not found

        The returned request has the type of the endpoint request, such as
        :class:`~authlib.oidc.rpinitiated.EndSessionRequest`. Check it with
        ``isinstance`` to read its own attributes. Example::

            req = server.validate_endpoint_request("end_session")
            assert isinstance(req, EndSessionRequest)
            if req.needs_confirmation:
                return render_template("confirm_logout.html", ...)
            return server.create_endpoint_response("end_session", req)
        """
        if name not in self._endpoints:
            raise RuntimeError(f"There is no '{name}' endpoint.")

        endpoint = cast(Endpoint[ClientT, UserT], self._endpoints[name][0])
        request = endpoint.create_endpoint_request(request)
        return endpoint.validate_request(request)

    @overload
    def create_endpoint_response(
        self, name: Literal["end_session"], request: Any = None
    ) -> ResponseT | None: ...

    @overload
    def create_endpoint_response(self, name: str, request: Any = None) -> ResponseT: ...

    def create_endpoint_response(
        self, name: str, request: Any = None
    ) -> ResponseT | None:
        """Validate endpoint request and create endpoint response.

        Can be called with:
        - A raw HTTP request or None: validates and responds in one step
        - A validated EndpointRequest: skips validation, creates response directly

        :param name: Endpoint name
        :param request: HTTP request instance or validated EndpointRequest
        :return: Response, or None if the endpoint returns None
        """
        if name not in self._endpoints:
            raise RuntimeError(f"There is no '{name}' endpoint.")

        endpoints = self._endpoints[name]

        # If request is already validated, create response directly
        if isinstance(request, EndpointRequest):
            endpoint = cast(Endpoint[ClientT, UserT], endpoints[0])
            try:
                result = endpoint.create_response(request)
                if result is None:
                    return None
                return self._send_response(result)
            except OAuth2Error as error:
                return self.handle_error_response(request.request, error)

        # Otherwise, validate and respond (existing behavior)
        for endpoint in endpoints:
            endpoint_request = request
            try:
                endpoint_request = endpoint.create_endpoint_request(request)
                result = endpoint(endpoint_request)
                if result is None:
                    return None
                return self._send_response(result)
            except ContinueIteration:
                continue
            except OAuth2Error as error:
                return self.handle_error_response(endpoint_request, error)

    def create_authorization_response(
        self,
        request: Any = None,
        grant_user: UserT | None = None,
        grant: AuthorizationEndpointMixin[ClientT, UserT] | None = None,
        error: OAuth2Error | None = None,
    ) -> ResponseT:
        """Validate authorization request and create authorization response.

        :param request: HTTP request instance.
        :param grant_user: if granted, it is resource owner. If denied,
            it is None.
        :param grant: the grant returned by :meth:`get_consent_grant`
        :param error: an :class:`~authlib.oauth2.OAuth2Error` that ends the
            request instead of the authorization response
        :returns: Response
        :raises TypeError: without ``grant``, or with both ``grant_user`` and
            ``error``
        :raises ValueError: if ``grant_user`` is not the user of the
            authorization session

        When :meth:`get_consent_grant` deferred an error until the login of
        the user, the error is returned without redirection.

        Pass ``error`` instead of ``grant_user`` to end the request with an
        error of the application, for instance from the consent page. It is
        sent like the errors of the grant, with the ``state`` of the request,
        to the redirect URI of the grant, and with its response mode::

            error = AccessDeniedError(description="The account is locked.")
            return server.create_authorization_response(grant=grant, error=error)

        An error that :meth:`get_consent_grant` deferred is returned instead.
        """
        if grant is None:
            raise TypeError(
                "create_authorization_response() requires the 'grant' returned "
                "by get_consent_grant()."
            )

        if error is not None and grant_user is not None:
            raise TypeError(
                "create_authorization_response() takes 'grant_user' or 'error', "
                "not both."
            )

        session = grant.authorization_session
        try:
            if session is not None and grant_user is not None:
                if grant_user != grant.request.user:
                    raise ValueError(
                        "'grant_user' is not the user of the authorization session."
                    )

            try:
                if not isinstance(request, OAuth2Request):
                    request = self.create_oauth2_request(request)
            except OAuth2Error as exc:
                response = self.handle_error_response(request, exc)
            else:
                response = self._create_grant_response(
                    request, grant, grant_user, error
                )

            grant.execute_hook("after_authorization_response", response)
        finally:
            if session is not None:
                session.end_request(grant.request)

        return response

    def _create_grant_response(
        self,
        request: OAuth2Request[ClientT, UserT],
        grant: AuthorizationEndpointMixin[ClientT, UserT],
        grant_user: UserT | None,
        error: OAuth2Error | None = None,
    ) -> ResponseT:
        """Return the authorization response of a grant, or its error."""
        if grant._deferred_error is not None:
            return self.handle_error_response(request, grant._deferred_error)

        try:
            if error is not None:
                raise _application_error(error, grant)

            redirect_uri = grant.validate_authorization_request()
            result = grant.create_authorization_response(redirect_uri, grant_user)
            return self._send_response(result)
        except OAuth2Error as error:
            error.state = grant.request.payload.state
            self.set_error_response_mode(grant.request, grant, error)
            _check_error_redirect(grant.authorization_session, grant.request, error)
            return self.handle_error_response(request, error)

    def create_token_response(self, request: Any = None) -> ResponseT:
        """Validate token request and create token response.

        :param request: HTTP request instance
        """
        try:
            request = self.create_oauth2_request(request)
            grant = self.get_token_grant(request)
        except OAuth2Error as error:
            return self.handle_error_response(request, error)

        try:
            grant.validate_token_request()
            return self._send_response(grant.create_token_response())
        except OAuth2Error as error:
            return self.handle_error_response(request, error)

    def encode_response(
        self, response: OAuth2Response
    ) -> tuple[int | None, dict[str, Any] | str | None, list[tuple[str, str]]]:
        """Turn a response into the arguments of :meth:`handle_response`.

        :param response: an :class:`~authlib.oauth2.rfc6749.OAuth2Response`
        :return: ``(status_code, body, headers)``
        """
        if isinstance(response, AuthorizationResponse):
            response = self.encode_authorization_response(response)

        return response.status_code, response.body, response.headers

    def encode_authorization_response(
        self, response: AuthorizationResponse
    ) -> OAuth2Response:
        """Encode an authorization response according to its response mode.

        :param response: an :class:`~authlib.oauth2.rfc6749.AuthorizationResponse`
        :return: an :class:`~authlib.oauth2.rfc6749.OAuth2Response`
        :raises ValueError: if the response mode is not supported
        """
        return _encode_redirect(response)

    def handle_error_response(self, request: Any, error: OAuth2Error) -> ResponseT:
        if error.redirect_uri:
            response_mode = error.response_mode or (
                "fragment" if error.redirect_fragment else "query"
            )
            response = AuthorizationResponse(
                error.redirect_uri, error.get_body(), response_mode
            )
            return self._send_response(response)

        status_code, body, headers = error(self.get_error_uri(request, error))
        response = JsonResponse(
            cast(dict[str, Any], body), status_code=status_code, headers=headers
        )
        return self._send_response(response)

    def _send_response(self, result: OAuth2Response | tuple[Any, ...]) -> ResponseT:
        """Send a response, or a legacy ``(status_code, body, headers)`` tuple."""
        if not isinstance(result, OAuth2Response):
            deprecate(
                "Returning a '(status_code, body, headers)' tuple from a grant "
                "or an endpoint is deprecated. Return an 'OAuth2Response' instead.",
                version="1.11",
            )
            result = OAuth2Response(*result)
        return self.handle_response(*self.encode_response(result))


def _get_error_redirect_uri(
    request: OAuth2Request[Any, Any], client: ClientMixin
) -> str | None:
    """Return the redirect URI for the errors of an authorization request, or
    None when the errors must not be redirected."""
    # Per RFC 6749 §4.1.2.1, if the request fails due to a missing, invalid,
    # or mismatching redirection URI, the authorization server MUST NOT
    # automatically redirect the user-agent to the invalid redirection URI.
    try:
        return AuthorizationEndpointMixin.validate_authorization_redirect_uri(
            request, client
        )
    except InvalidRequestError:
        return None


def _get_error_response_fragment(
    server: AuthorizationServer[Any, Any], request: OAuth2Request[Any, Any]
) -> bool:
    """Tell if the errors of an authorization request go in the fragment,
    before its grant is created."""
    for grant_cls, _ in server._authorization_grants:
        if grant_cls.check_authorization_endpoint(request):
            return grant_cls.ERROR_RESPONSE_FRAGMENT

    return False


def _application_error(
    error: OAuth2Error, grant: AuthorizationEndpointMixin[Any, Any]
) -> OAuth2Error:
    """Return a copy of an application error, redirected like the errors of
    the grant."""
    copied = type(error).__new__(type(error))
    copied.__dict__.update(error.__dict__)
    copied.args = error.args
    copied.redirect_uri = grant.redirect_uri or grant.validate_authorization_request()
    copied.redirect_fragment = grant.ERROR_RESPONSE_FRAGMENT
    return copied


def _create_grant(
    grant_cls: type[_G],
    extensions: Sequence[_GrantExtension] | None,
    request: OAuth2Request[Any, Any],
    server: AuthorizationServer[Any, Any],
) -> _G:
    grant = grant_cls(request, server)
    if extensions:
        for ext in extensions:
            ext(grant)
    return grant


class _ErrorGrant(BaseGrant[Any, Any], AuthorizationEndpointMixin[Any, Any]):
    """The grant of an authorization request that has an error before a
    grant is found, such as ``unsupported_response_type`` or an error of a
    request object. For an anonymous user, it keeps the error until the
    login. Per RFC 9700 §4.11.2."""

    def __init__(
        self, request: OAuth2Request[Any, Any], server: AuthorizationServer[Any, Any]
    ):
        super().__init__(request, server)
        self.silent = _is_silent_request(server, request)


def _create_error_grant(
    server: AuthorizationServer[Any, Any],
    request: OAuth2Request[Any, Any],
    session: AuthorizationSessionMixin | None,
) -> _ErrorGrant:
    """Return a grant for an error raised before a grant is found."""
    grant = _ErrorGrant(request, server)
    grant.authorization_session = session
    _identify_request(grant, request, session)
    return grant


def _identify_request(
    grant: AuthorizationEndpointMixin[Any, Any],
    request: OAuth2Request[Any, Any],
    session: AuthorizationSessionMixin | None,
) -> None:
    """Set the key of the authorization request, and let the session load
    its start time."""
    request.authorization_key = grant.get_authorization_key()
    if session is not None:
        request._request_time_loader = partial(_load_request_time, grant, session)


def _is_silent_request(
    server: AuthorizationServer[Any, Any], request: OAuth2Request[Any, Any]
) -> bool:
    """Tell if a registered authorization grant, or one of its extensions,
    says that the request must be done without any user interaction."""
    for grant_cls, extensions in server._authorization_grants:
        for obj in (grant_cls, *(extensions or ())):
            is_silent_request = getattr(obj, "is_silent_request", None)
            if is_silent_request is not None and is_silent_request(request):
                return True

    return False


def _check_error_redirect(
    session: AuthorizationSessionMixin | None,
    request: OAuth2Request[Any, Any],
    error: OAuth2Error,
) -> None:
    """Return the error without redirection when the authorization session
    does not trust the redirect URI."""
    if (
        error.redirect_uri is not None
        and session is not None
        and not session.can_redirect_error(request, error)
    ):
        error.redirect_uri = None


def _load_request_time(
    grant: AuthorizationEndpointMixin[Any, Any],
    session: AuthorizationSessionMixin,
    request: OAuth2Request[Any, Any],
) -> float | None:
    """Read the start time of the request from the authorization session,
    unless the request is silent."""
    if grant.silent:
        return None

    return session.get_request_time(request)


def _keep_request_time(request: OAuth2Request[Any, Any]) -> float | None:
    """Read the start time of the request from the authorization session, so
    that the session keeps it until the user comes back from the
    interactions."""
    return request.request_time
