"""Asynchronous OAuth 2.0 authorization server."""

from collections.abc import Callable
from collections.abc import Mapping
from collections.abc import Sequence
from typing import Any
from typing import Generic
from typing import cast

from joserfc.errors import MissingKeyError
from joserfc.jwk import Key
from joserfc.jwk import KeySet

from authlib._joserfc_helpers import select_signing_key
from authlib.common.errors import ContinueIteration
from authlib.deprecate import deprecate
from authlib.deprecate import deprecate_missing_arguments
from authlib.oauth2.base import invalid_error_characters
from authlib.oauth2.rfc6749._typevars import ClientT
from authlib.oauth2.rfc6749._typevars import ResponseT
from authlib.oauth2.rfc6749._typevars import UserT
from authlib.oauth2.rfc6749.authorization_server import _application_error
from authlib.oauth2.rfc6749.authorization_server import _ErrorGrant
from authlib.oauth2.rfc6749.authorization_server import _get_error_redirect_uri
from authlib.oauth2.rfc6749.authorization_server import _is_silent_request
from authlib.oauth2.rfc6749.endpoint import EndpointRequest
from authlib.oauth2.rfc6749.errors import InvalidRequestError
from authlib.oauth2.rfc6749.errors import OAuth2Error
from authlib.oauth2.rfc6749.errors import UnsupportedGrantTypeError
from authlib.oauth2.rfc6749.errors import UnsupportedResponseTypeError
from authlib.oauth2.rfc6749.grants.base import AuthorizationEndpointMixin
from authlib.oauth2.rfc6749.requests import JsonRequest
from authlib.oauth2.rfc6749.requests import OAuth2Request
from authlib.oauth2.rfc6749.responses import AuthorizationResponse
from authlib.oauth2.rfc6749.responses import JsonResponse
from authlib.oauth2.rfc6749.responses import OAuth2Response
from authlib.oauth2.rfc6749.responses import _encode_redirect
from authlib.oauth2.rfc6749.util import bind_server
from authlib.oauth2.rfc6749.util import scope_to_list

from ._utils import call_with_accepted_arguments
from ._utils import maybe_await
from .authenticate_client import ClientAuthentication

_TokenGenerator = Callable[..., Any]
_GrantExtension = Callable[[Any], object]


class AuthorizationServer(Generic[ClientT, UserT, ResponseT]):
    """Asynchronous OAuth 2.0 authorization server.

    The API mirrors :class:`authlib.oauth2.rfc6749.AuthorizationServer`, but
    the public methods that process requests and the I/O extension points are
    coroutine functions. Extension points may still return plain values when
    they do not perform I/O.
    """

    defer_anonymous_errors = True

    def __init__(self, scopes_supported: Sequence[str] | None = None):
        self.scopes_supported: Sequence[str] | None = scopes_supported
        self._token_generators: dict[str, _TokenGenerator] = {}
        self._client_auth: ClientAuthentication[ClientT] | None = None
        self._authorization_grants: list[tuple[Any, Any]] = []
        self._token_grants: list[tuple[Any, Any]] = []
        self._endpoints: dict[str | None, list[Any]] = {}
        self._extensions: list[Callable[..., object]] = []
        self._authorization_parameters: dict[str, type] = {}
        deprecate_missing_arguments("method", self.generate_token, ["request"])

    async def query_client(self, client_id: str) -> ClientT | None:
        raise NotImplementedError()

    async def save_token(
        self, token: dict[str, Any], request: OAuth2Request[ClientT, UserT]
    ) -> object:
        raise NotImplementedError()

    async def resolve_jwks(self) -> Key | KeySet | None:
        return None

    async def resolve_signing_key(self, alg: str) -> Key:
        jwks = await maybe_await(self.resolve_jwks())
        if jwks is None:
            raise MissingKeyError(
                "The server has no key. Implement 'resolve_jwks' on the "
                "authorization server."
            )
        return select_signing_key(jwks, alg)

    async def generate_token(
        self,
        grant_type: str,
        client: ClientT,
        user: UserT | None = None,
        scope: str | None = None,
        expires_in: int | None = None,
        include_refresh_token: bool = True,
        request: OAuth2Request[ClientT, UserT] | None = None,
    ) -> dict[str, Any]:
        func = self._token_generators.get(grant_type)
        if not func:
            func = self._token_generators.get("default")
        if not func:
            raise RuntimeError("No configured token generator")

        return await call_with_accepted_arguments(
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
        deprecate_missing_arguments("token generator", func, ["request"], stacklevel=5)
        bind_server(func, cast(Any, self))
        self._token_generators[grant_type] = func

    def register_extension(
        self,
        extension: Callable[["AuthorizationServer[ClientT, UserT, ResponseT]"], object],
    ) -> None:
        extension(self)
        self._extensions.append(extension)

    def register_authorization_parameters(self, parameters: Mapping[str, type]) -> None:
        self._authorization_parameters.update(parameters)

    @property
    def authorization_parameters(self) -> dict[str, type]:
        return {
            **AuthorizationEndpointMixin.AUTHORIZATION_PARAMETERS,
            **self._authorization_parameters,
        }

    def validate_requested_scope(self, scope: str | None) -> None:
        if scope and self.scopes_supported:
            scopes = set(scope_to_list(scope))
            if not set(self.scopes_supported).issuperset(scopes):
                from authlib.oauth2.rfc6749.errors import InvalidScopeError

                raise InvalidScopeError()

    def register_grant(
        self,
        grant_cls: type[Any],
        extensions: Sequence[_GrantExtension] | None = None,
    ) -> None:
        for extension in extensions or []:
            bind_server(extension, cast(Any, self))

        if hasattr(grant_cls, "check_authorization_endpoint"):
            self._authorization_grants.append((grant_cls, extensions))
        if hasattr(grant_cls, "check_token_endpoint"):
            self._token_grants.append((grant_cls, extensions))

    def register_endpoint(self, endpoint: Any) -> None:
        if isinstance(endpoint, type):
            instance = endpoint(self)
        else:
            instance = endpoint
            instance.server = self

        endpoints = self._endpoints.setdefault(instance.ENDPOINT_NAME, [])
        if endpoints and hasattr(instance, "__class__"):
            from authlib.oauth2.rfc6749.token_endpoint import TokenEndpoint

            if isinstance(instance, TokenEndpoint):
                deprecate(
                    f"Registering several '{instance.ENDPOINT_NAME}' endpoints is "
                    "deprecated. To handle several token formats, register them on "
                    "one endpoint with 'register_token_format'.",
                    version="1.11.0",
                    stacklevel=4,
                )

        endpoints.append(instance)

    async def authenticate_client(
        self,
        request: OAuth2Request[ClientT, UserT],
        methods: Sequence[str],
        endpoint: str = "token",
    ) -> ClientT:
        if self._client_auth is None:
            self._client_auth = ClientAuthentication(self.query_client)
        return await self._client_auth(request, methods, endpoint)

    def register_client_auth_method(
        self, method: str, func: Callable[..., Any]
    ) -> None:
        if self._client_auth is None:
            self._client_auth = ClientAuthentication(self.query_client)
        bind_server(func, cast(Any, self))
        self._client_auth.register(method, func)

    async def get_error_uri(self, request: Any, error: OAuth2Error) -> str | None:
        return None

    async def set_error_response_mode(
        self,
        request: OAuth2Request[ClientT, UserT],
        grant: Any,
        error: OAuth2Error,
    ) -> None:
        if error.response_mode is None:
            error.response_mode = getattr(grant, "response_mode", None)

    async def send_signal(self, name: str, *args: Any, **kwargs: Any) -> None:
        """Send a signal. Framework integrations may override this."""

    async def create_oauth2_request(
        self, request: Any
    ) -> OAuth2Request[ClientT, UserT]:
        if isinstance(request, OAuth2Request):
            return request
        raise NotImplementedError()

    async def create_json_request(self, request: Any) -> JsonRequest:
        if isinstance(request, JsonRequest):
            return request
        raise NotImplementedError()

    async def handle_response(
        self,
        status: int | None,
        body: dict[str, Any] | str | None,
        headers: list[tuple[str, str]],
    ) -> ResponseT:
        raise NotImplementedError()

    async def get_authorization_grant(
        self, request: OAuth2Request[ClientT, UserT]
    ) -> Any:
        for grant_cls, extensions in self._authorization_grants:
            if grant_cls.check_authorization_endpoint(request):
                return _create_grant(grant_cls, extensions, request, self)

        redirect_uri = None
        client_id = request.payload.client_id
        if client_id:
            client = await maybe_await(self.query_client(client_id))
            if client:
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

    async def _identify_request(
        self,
        grant: Any,
        request: OAuth2Request[ClientT, UserT],
        session: Any,
    ) -> None:
        request.authorization_key = grant.get_authorization_key()
        request._request_time = None
        request._request_time_loader = None

    async def _resolve_request_time(
        self,
        grant: Any,
        request: OAuth2Request[ClientT, UserT],
        session: Any,
    ) -> None:
        if session is None or request._request_time is not None:
            return
        if getattr(grant, "silent", False):
            request.request_time = None
            return
        value = await maybe_await(session.get_request_time(request))
        request.request_time = value

    async def _check_error_redirect(
        self,
        session: Any,
        request: OAuth2Request[ClientT, UserT],
        error: OAuth2Error,
    ) -> None:
        if (
            error.redirect_uri is not None
            and session is not None
            and not await maybe_await(session.can_redirect_error(request, error))
        ):
            error.redirect_uri = None

    async def get_consent_grant(
        self,
        request: Any = None,
        end_user: UserT | None = None,
        session: Any = None,
    ) -> Any:
        if not isinstance(request, OAuth2Request):
            request = await maybe_await(self.create_oauth2_request(request))
        if session is not None:
            user = await maybe_await(session.get_user())
            if end_user is not None and end_user != user:
                raise ValueError("'end_user' is not the user of the 'session'.")
            end_user = user

        grant = None
        try:
            request.user = end_user
            from authlib.oauth2.rfc6749.grants.base import (
                validate_no_repeated_parameter,
            )

            validate_no_repeated_parameter(request, self.authorization_parameters)

            grant = await maybe_await(self.get_authorization_grant(request))
            grant.authorization_session = session
            await maybe_await(grant.validate_no_multiple_request_parameter(request))
            await self._identify_request(grant, request, session)

            await maybe_await(grant.validate_consent_request())
            await maybe_await(grant.validate_interactions())
            if grant.interactions:
                await self._resolve_request_time(grant, request, session)

        except OAuth2Error as error:
            error.state = request.payload.state
            await maybe_await(self.set_error_response_mode(request, grant, error))
            if grant is None:
                grant = _ErrorGrant(request, cast(Any, self))
                grant.authorization_session = session
                grant.silent = _is_silent_request(cast(Any, self), request)
                await self._identify_request(grant, request, session)

            if await maybe_await(self._is_deferred(request, grant, error)):
                error.redirect_uri = None
                grant.interactions = ["login"]
                grant._deferred_error = error
                await self._resolve_request_time(grant, request, session)
                return grant

            if session is not None:
                await maybe_await(session.end_request(request))

            await self._check_error_redirect(session, request, error)
            raise

        except Exception:
            if session is not None:
                await maybe_await(session.end_request(request))
            raise

        return grant

    async def _is_deferred(
        self,
        request: OAuth2Request[ClientT, UserT],
        grant: Any,
        error: OAuth2Error,
    ) -> bool:
        return (
            self.defer_anonymous_errors
            and error.redirect_uri is not None
            and not request.user
            and not getattr(grant, "silent", False)
        )

    async def get_token_grant(self, request: OAuth2Request[ClientT, UserT]) -> Any:
        for grant_cls, extensions in self._token_grants:
            if grant_cls.check_token_endpoint(request):
                return _create_grant(grant_cls, extensions, request, self)
        raise UnsupportedGrantTypeError(request.payload.grant_type)

    async def validate_endpoint_request(
        self, name: str, request: Any = None
    ) -> EndpointRequest[ClientT, UserT]:
        if name not in self._endpoints:
            raise RuntimeError(f"There is no '{name}' endpoint.")

        endpoint = self._endpoints[name][0]
        endpoint_request = await maybe_await(endpoint.create_endpoint_request(request))
        return await maybe_await(endpoint.validate_request(endpoint_request))

    async def create_endpoint_response(
        self, name: str, request: Any = None
    ) -> ResponseT | None:
        if name not in self._endpoints:
            raise RuntimeError(f"There is no '{name}' endpoint.")

        endpoints = self._endpoints[name]
        if isinstance(request, EndpointRequest):
            endpoint = endpoints[0]
            try:
                result = await maybe_await(endpoint.create_response(request))
                if result is None:
                    return None
                return await self._send_response(result)
            except OAuth2Error as error:
                return await self.handle_error_response(request.request, error)

        for endpoint in endpoints:
            endpoint_request = request
            try:
                endpoint_request = await maybe_await(
                    endpoint.create_endpoint_request(request)
                )
                result = await maybe_await(endpoint(endpoint_request))
                if result is None:
                    return None
                return await self._send_response(result)
            except ContinueIteration:
                continue
            except OAuth2Error as error:
                return await self.handle_error_response(endpoint_request, error)
        return None

    async def create_authorization_response(
        self,
        request: Any = None,
        grant_user: UserT | None = None,
        grant: Any = None,
        error: OAuth2Error | None = None,
    ) -> ResponseT:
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
                if request is None:
                    request = grant.request
                elif not isinstance(request, OAuth2Request):
                    request = await maybe_await(self.create_oauth2_request(request))
            except OAuth2Error as exc:
                response = await self.handle_error_response(request, exc)
            else:
                response = await self._create_grant_response(
                    request, grant, grant_user, error
                )

            if hasattr(grant, "execute_hook"):
                grant.execute_hook("after_authorization_response", response)
        finally:
            if session is not None:
                await maybe_await(session.end_request(grant.request))

        return response

    async def _create_grant_response(
        self,
        request: OAuth2Request[ClientT, UserT],
        grant: Any,
        grant_user: UserT | None,
        error: OAuth2Error | None = None,
    ) -> ResponseT:
        if grant._deferred_error is not None:
            return await self.handle_error_response(request, grant._deferred_error)

        try:
            if error is not None:
                raise _application_error(error, grant)

            redirect_uri = await maybe_await(grant.validate_authorization_request())
            result = await maybe_await(
                grant.create_authorization_response(redirect_uri, grant_user)
            )
            return await self._send_response(result)
        except OAuth2Error as error:
            error.state = grant.request.payload.state
            await maybe_await(self.set_error_response_mode(grant.request, grant, error))
            await self._check_error_redirect(
                grant.authorization_session, grant.request, error
            )
            return await self.handle_error_response(request, error)

    async def create_token_response(self, request: Any = None) -> ResponseT:
        try:
            request = await maybe_await(self.create_oauth2_request(request))
            grant = await maybe_await(self.get_token_grant(request))
        except OAuth2Error as error:
            return await self.handle_error_response(request, error)

        try:
            await maybe_await(grant.validate_token_request())
            return await self._send_response(
                await maybe_await(grant.create_token_response())
            )
        except OAuth2Error as error:
            return await self.handle_error_response(request, error)

    def encode_response(
        self, response: OAuth2Response
    ) -> tuple[int | None, dict[str, Any] | str | None, list[tuple[str, str]]]:
        if isinstance(response, AuthorizationResponse):
            response = _encode_redirect(response)
        return response.status_code, response.body, response.headers

    def encode_authorization_response(
        self, response: AuthorizationResponse
    ) -> OAuth2Response:
        return _encode_redirect(response)

    async def handle_error_response(
        self, request: Any, error: OAuth2Error
    ) -> ResponseT:
        if error.redirect_uri:
            response_mode = error.response_mode or (
                "fragment" if error.redirect_fragment else "query"
            )
            response = AuthorizationResponse(
                error.redirect_uri, error.get_body(), response_mode
            )
            return await self._send_response(response)

        uri = await maybe_await(self.get_error_uri(request, error))
        status_code, body, headers = error(uri)
        response = JsonResponse(
            cast(dict[str, Any], body),
            status_code=status_code,
            headers=headers,
        )
        return await self._send_response(response)

    async def _send_response(self, result: Any) -> ResponseT:
        if not isinstance(result, OAuth2Response):
            deprecate(
                "Returning a '(status_code, body, headers)' tuple from a grant "
                "or an endpoint is deprecated. Return an 'OAuth2Response' instead.",
                version="1.11",
            )
            result = OAuth2Response(*result)
        args = self.encode_response(result)
        return await maybe_await(self.handle_response(*args))


def _create_grant(
    grant_cls: Any,
    extensions: Sequence[_GrantExtension] | None,
    request: OAuth2Request[Any, Any],
    server: AuthorizationServer[Any, Any, Any],
) -> Any:
    grant = grant_cls(request, server)
    if extensions:
        for ext in extensions:
            ext(grant)
    return grant
