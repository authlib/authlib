from authlib.oauth2.rfc6749 import AuthorizationServer
from authlib.oauth2.rfc6749 import BaseGrant
from authlib.oauth2.rfc6749 import ClientMixin
from authlib.oauth2.rfc6749 import InvalidRequestError
from authlib.oauth2.rfc6749 import OAuth2Request
from authlib.oauth2.rfc6749.authenticate_client import _validate_client
from authlib.oauth2.rfc6749.requests import BasicOAuth2Payload
from authlib.oauth2.rfc9101 import JWTAuthenticationRequest
from authlib.oauth2.rfc9101.errors import InvalidRequestUriError
from authlib.oauth2.rfc9126.discovery import AuthorizationServerMetadata
from authlib.oauth2.rfc9126.endpoint import PushedAuthorizationEndpoint
from authlib.oauth2.rfc9126.registration import ClientMetadataClaims


class PushedAuthorizationRequest:
    """Authorization server extension that resolves the ``request_uri`` of
    pushed authorization requests, as defined in :rfc:`RFC9126 <9126>`.

    To use it with :class:`~authlib.oauth2.rfc9101.JWTAuthenticationRequest`,
    register this extension first. It leaves a ``request_uri`` that was not
    pushed to that extension.
    """

    REQUEST_SOURCE = "pushed_authorization_request"

    def __call__(self, server: AuthorizationServer) -> None:
        server.register_authorization_parameters({"request_uri": str})
        server.register_hook(
            self.resolve_request_uri,
            before=AuthorizationServer.get_authorization_grant,
        )
        server.register_hook(
            self.confirm_pushed_authorization_request,
            after=AuthorizationServer.get_authorization_grant,
        )

    def resolve_request_uri(
        self, server: AuthorizationServer, request: OAuth2Request
    ) -> None:
        if (
            isinstance(request.endpoint, PushedAuthorizationEndpoint)
            or "request_uri" not in request.payload.data
        ):
            return

        request_uri_data = self.get_request_payload(request.payload.data["request_uri"])
        if request_uri_data:
            self.handle_request_uri_data(request_uri_data, server, request)
        elif not any(
            isinstance(extension, JWTAuthenticationRequest)
            for extension in server._extensions
        ):
            raise InvalidRequestUriError(state=request.payload.state)

    def handle_request_uri_data(
        self,
        request_uri_data: dict,
        server: AuthorizationServer,
        request: OAuth2Request,
    ) -> None:
        """Replace the request payload with the pushed one."""
        _validate_client(server.query_client, request.payload.client_id)
        request.payload = BasicOAuth2Payload(request_uri_data)
        request.source = self.REQUEST_SOURCE

    def confirm_pushed_authorization_request(
        self, server: AuthorizationServer, grant: BaseGrant
    ) -> None:
        request = grant.request

        # The pushed authorization endpoint validates the request it was handed
        # by running it through get_authorization_grant, which fires this hook.
        # That request is the one *creating* a request_uri, so it cannot have
        # come from one itself, and requiring PAR of it would reject every
        # pushed authorization request.
        if isinstance(request.endpoint, PushedAuthorizationEndpoint):
            return

        if request.source != self.REQUEST_SOURCE:
            client = _validate_client(server.query_client, request.payload.client_id)
            client_metadata = self.get_client_metadata(client)
            if (
                client_metadata
                and client_metadata.require_pushed_authorization_requests
            ):
                raise InvalidRequestError(
                    "Authorization requests for this client must use pushed authorization requests.",
                    state=request.payload.state,
                )

            server_metadata = self.get_server_metadata()
            if (
                server_metadata
                and server_metadata.require_pushed_authorization_requests
            ):
                raise InvalidRequestError(
                    "Authorization requests for this server must use pushed authorization requests.",
                    state=request.payload.state,
                )

    def get_request_payload(self, request_uri: str) -> dict | None:
        """Get the previously saved request payload by ``request_uri``

        request_uri SHOULD be one-time use, so devs MAY delete immediately
        after querying if desired. Expired request_uris MUST be handled as
        invalid and return None.

        Developers MUST implement it in subclass::

            class PushedAuthorizationRequest(rfc9126.PushedAuthorizationRequest):
                def get_request_payload(self, request_uri: str) -> dict | None:
                    return PushedAuthorizationRequestObject.get(
                        request_uri=request_uri
                    ).payload

        :param request_uri: the `request_uri` to look up
        :return: the dict of the parameters from the initial authorization request, or None
        """
        raise NotImplementedError()

    def get_client_metadata(self, client: ClientMixin) -> ClientMetadataClaims:
        """Return the client metadata.

        When the ``require_pushed_authorization_requests`` claim is :data:`True`,
        the client must start the authorization process via initiating a Pushed
        Authorization Request. If omitted, the default value is false.::

            class PushedAuthorizationRequest(rfc9126.PushedAuthorizationRequest):
                def get_client_metadata(self):
                    return ClientMetadataClaims(
                        {
                            "require_pushed_authorization_requests": ...,
                        }
                    )

        """
        return ClientMetadataClaims()

    def get_server_metadata(self) -> AuthorizationServerMetadata:
        """Return server metadata which includes supported grant types,
        response types and etc.

        When the ``require_pushed_authorization_requests`` claim is :data:`True`,
        all clients must start the authorization process via initiating a Pushed
        Authorization Request. If omitted, the default value is false.::

            class PushedAuthorizationRequest(rfc9126.PushedAuthorizationRequest):
                def get_server_metadata(self):
                    return AuthorizationServerMetadata(
                        {
                            "issuer": ...,
                            "authorization_endpoint": ...,
                            "require_pushed_authorization_requests": ...,
                        }
                    )

        """
        return AuthorizationServerMetadata()
