from collections.abc import Callable
from collections.abc import Iterable
from typing import Any

from ..rfc6749 import AuthorizationEndpointMixin
from ..rfc6749 import AuthorizationResponse
from ..rfc6749 import AuthorizationServer
from ..rfc6749 import InvalidRequestError
from ..rfc6749 import OAuth2Error
from ..rfc6749 import OAuth2Request
from ..rfc6749 import OAuth2Response

DEFAULT_RESPONSE_MODES = ["query", "fragment"]


class ResponseMode:
    """A response mode for :class:`MultipleResponseTypes`, besides ``query``
    and ``fragment``. Subclasses encode the authorization responses::

        class MyResponseMode(ResponseMode):
            RESPONSE_MODES = ["my_mode"]

            def encode(self, response):
                return OAuth2Response(200, render(response), headers)


        server.register_extension(MultipleResponseTypes([MyResponseMode()]))
    """

    #: The ``response_mode`` values that this class encodes.
    RESPONSE_MODES: list[str] = []

    def validate(self, request: OAuth2Request[Any, Any], redirect_uri: str) -> None:
        """Check that the authorization request can use this response mode.

        :param request: the authorization request, with its ``client``
        :param redirect_uri: the redirect URI of the authorization request
        :raises OAuth2Error: if the request cannot use this response mode
        """

    def encode(self, response: AuthorizationResponse) -> OAuth2Response:
        """Encode an authorization response.

        :param response: an :class:`~authlib.oauth2.rfc6749.AuthorizationResponse`
        :return: an :class:`~authlib.oauth2.rfc6749.OAuth2Response`
        """
        raise NotImplementedError()


class MultipleResponseTypes:
    """Authorization server extension for OAuth 2.0 Multiple Response Type
    Encoding Practices. Clients choose how they receive the authorization
    responses with the ``response_mode`` parameter::

        server.register_extension(MultipleResponseTypes())

    The server accepts the modes of its ``response_modes_supported`` metadata.
    Override :meth:`get_server_metadata` to return them.

    :param response_modes: a list of :class:`ResponseMode` for the modes
        besides ``query`` and ``fragment``
    """

    def __init__(self, response_modes: Iterable[ResponseMode] | None = None):
        self.response_modes: dict[str, ResponseMode] = {
            name: response_mode
            for response_mode in response_modes or []
            for name in response_mode.RESPONSE_MODES
        }

    def __call__(self, authorization_server: AuthorizationServer[Any, Any]) -> None:
        authorization_server.register_authorization_parameters({"response_mode": str})
        authorization_server.register_hook(
            self._set_error_response_mode,
            replace=AuthorizationServer.set_error_response_mode,
        )
        authorization_server.register_hook(
            self.resolve_response_mode,
            after=AuthorizationServer.get_authorization_grant,
        )
        authorization_server.register_hook(
            self.encode_authorization_response,
            replace=AuthorizationServer.encode_authorization_response,
        )

    def get_server_metadata(self) -> dict[str, Any]:
        """Return the server metadata. The ``response_modes_supported`` value
        sets the accepted response modes. It defaults to ``query`` and
        ``fragment``, per RFC 8414 §2::

            def get_server_metadata(self):
                return {"response_modes_supported": ["query", "fragment"]}

        :return: a dict of server metadata
        """
        return {}

    def get_supported_response_modes(self) -> list[str]:
        """Return the response modes that the server accepts and can encode."""
        metadata = self.get_server_metadata()
        supported = metadata.get("response_modes_supported", DEFAULT_RESPONSE_MODES)
        encoded = set(DEFAULT_RESPONSE_MODES) | set(self.response_modes)
        return [
            response_mode for response_mode in supported if response_mode in encoded
        ]

    def check_response_mode(
        self, grant: AuthorizationEndpointMixin[Any, Any], response_mode: str
    ) -> bool:
        """Check that the request of a grant can use a response mode.

        Per OAuth 2.0 Multiple Response Type Encoding Practices §7, access
        tokens and ID tokens MUST NOT be encoded in the query string.

        :param grant: the grant of the authorization request
        :param response_mode: the requested ``response_mode``
        :return: bool
        """
        if response_mode not in self.get_supported_response_modes():
            return False

        if response_mode != "query":
            return True

        response_type = grant.request.payload.response_type
        assert response_type is not None
        response_types = set(response_type.split())
        return not response_types & {"token", "id_token"}

    def _set_error_response_mode(
        self,
        authorization_server: AuthorizationServer[Any, Any],
        original: Callable[
            [
                OAuth2Request[Any, Any],
                AuthorizationEndpointMixin[Any, Any] | None,
                OAuth2Error,
            ],
            None,
        ],
        request: OAuth2Request[Any, Any],
        grant: AuthorizationEndpointMixin[Any, Any] | None,
        error: OAuth2Error,
    ) -> None:
        """Use the requested response mode for an error raised by
        get_authorization_grant or its hooks, if the server supports it.

        Per OAuth 2.0 Multiple Response Type Encoding Practices §4 and §5,
        both successful and error responses SHOULD be returned using the
        supplied Response Mode.
        """
        original(request, grant, error)
        if grant is not None or not error.redirect_uri:
            return

        if error.response_mode is not None:
            return

        response_mode = request.payload.data.get("response_mode")
        if response_mode not in self.get_supported_response_modes():
            return

        if response_mode in self.response_modes:
            try:
                self.response_modes[response_mode].validate(request, error.redirect_uri)
            except OAuth2Error:
                return

        error.response_mode = response_mode

    def resolve_response_mode(
        self,
        authorization_server: AuthorizationServer[Any, Any],
        grant: AuthorizationEndpointMixin[Any, Any],
    ) -> None:
        """Validate the requested response mode with the authorization request."""
        grant.register_hook(
            self._validate_authorization_request,
            replace=grant.validate_authorization_request,
        )

    def _validate_authorization_request(
        self, grant: AuthorizationEndpointMixin[Any, Any], original: Callable[[], str]
    ) -> str:
        """Validate the authorization request, then its response mode.

        Per OpenID Connect Core §3.1.2.6, the error response parameters are
        added to the query component of the Redirection URI, unless a
        different Response Mode was specified. Per OAuth 2.0 Multiple Response
        Type Encoding Practices §4 and §5, both successful and error responses
        SHOULD be returned using the supplied Response Mode. An error with a
        redirect URI uses the response mode that the request can use.
        """
        try:
            redirect_uri = original()
        except OAuth2Error as error:
            if error.redirect_uri and error.response_mode is None:
                try:
                    self.validate_response_mode(grant, error.redirect_uri)
                    error.response_mode = grant.response_mode
                except OAuth2Error as response_mode_error:
                    error.response_mode = response_mode_error.response_mode

            raise

        self.validate_response_mode(grant, redirect_uri)
        return redirect_uri

    def validate_response_mode(
        self, grant: AuthorizationEndpointMixin[Any, Any], redirect_uri: str
    ) -> None:
        """Use the requested response mode for the responses and the errors,
        once the request can use it. Until then, errors use the default
        response mode of the grant. Without a requested response mode, use
        the default one, once the request can use it.

        :raises InvalidRequestError: if the request cannot use the requested
            response mode
        """
        response_mode = grant.request.payload.data.get("response_mode")
        if response_mode is None:
            self.validate_default_response_mode(grant, redirect_uri)
            grant.response_mode = grant.RESPONSE_MODE
            return

        try:
            if not self.check_response_mode(grant, response_mode):
                raise InvalidRequestError(
                    "The 'response_mode' value is not supported for this response type.",
                    redirect_uri=redirect_uri,
                )

            if response_mode in self.response_modes:
                self.response_modes[response_mode].validate(grant.request, redirect_uri)

        except OAuth2Error as error:
            if error.response_mode is None:
                self.validate_default_response_mode(grant, redirect_uri)
                error.response_mode = grant.RESPONSE_MODE

            raise

        grant.response_mode = response_mode

    def validate_default_response_mode(
        self, grant: AuthorizationEndpointMixin[Any, Any], redirect_uri: str
    ) -> None:
        """Check that the request can use the default response mode of the
        grant.

        :raises RuntimeError: if nothing encodes the default response mode
        :raises OAuth2Error: if the request cannot use it
        """
        if grant.RESPONSE_MODE in DEFAULT_RESPONSE_MODES:
            return

        if grant.RESPONSE_MODE not in self.response_modes:
            raise RuntimeError(
                f"The {grant.RESPONSE_MODE!r} response mode of "
                f"{type(grant).__name__} needs a ResponseMode in MultipleResponseTypes."
            )

        self.response_modes[grant.RESPONSE_MODE].validate(grant.request, redirect_uri)

    def encode_authorization_response(
        self,
        authorization_server: AuthorizationServer[Any, Any],
        original: Callable[[AuthorizationResponse], OAuth2Response],
        response: AuthorizationResponse,
    ) -> OAuth2Response:
        """Encode the responses of the response modes besides ``query`` and
        ``fragment``.
        """
        response_mode = self.response_modes.get(response.response_mode)
        if response_mode is None:
            return original(response)

        return response_mode.encode(response)
