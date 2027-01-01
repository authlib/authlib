from collections.abc import Mapping
from collections.abc import Sequence
from typing import Any
from typing import Generic
from typing import cast

from joserfc.errors import JoseError

from ..claims import BaseClaims
from ..rfc6749 import AuthorizationServer
from ..rfc6749 import InvalidRequestError
from ..rfc6749 import JsonResponse
from ..rfc6749 import MissingAuthorizationError
from ..rfc6749 import OAuth2Response
from ..rfc6749 import UnauthorizedClientError
from ..rfc6749._typevars import ClientT
from ..rfc6749.requests import JsonRequest
from ..rfc6750 import InvalidTokenError
from ..rfc7591 import InvalidClientMetadataError
from ..rfc7591 import InvalidRedirectURIError
from ..rfc7591._client import RegisteredClient
from ..rfc7591.claims import ClientMetadataClaims
from ..rfc7591.endpoint import _get_json_object
from ..rfc7591.endpoint import _needs_client_secret


class ClientConfigurationEndpoint(Generic[ClientT]):
    ENDPOINT_NAME: str = "client_configuration"

    #: The authorization server, set when the endpoint is registered.
    server: AuthorizationServer[ClientT, Any]

    def __init__(
        self,
        server: AuthorizationServer[ClientT, Any] | None = None,
        claims_classes: Sequence[type[BaseClaims]] | None = None,
    ):
        if server is not None:
            self.server = server

        self.claims_classes: Sequence[type[BaseClaims]] = claims_classes or [
            ClientMetadataClaims
        ]

    def __call__(self, request: JsonRequest) -> OAuth2Response:
        return self.create_configuration_response(request)

    def create_configuration_response(self, request: JsonRequest) -> OAuth2Response:
        # Per RFC 7592 §2, an unsupported method gets the appropriate error code.
        # Per RFC 9110 §15.5.6, a 405 response lists the supported methods.
        if request.method not in ("GET", "PUT", "DELETE"):
            return OAuth2Response(405, "", [("Allow", "GET, PUT, DELETE")])

        # Per RFC 6750 §3.1, a request without authentication information gets
        # no error code.
        if not request.headers.get("Authorization"):
            raise MissingAuthorizationError()

        # This request is authenticated by the registration access token issued
        # to the client.
        token = self.authenticate_token(request)
        if not token:
            raise InvalidTokenError()

        request.credential = token

        client = self.authenticate_client(request)
        if not client:
            # If the client does not exist on this server, the server MUST respond
            # with HTTP 401 Unauthorized and the registration access token used to
            # make this request SHOULD be immediately revoked.
            self.revoke_access_token(token=token, request=request)
            raise InvalidTokenError()

        # The registration access token is only valid for the client it was
        # issued to.
        if not token.check_client(client):
            raise InvalidTokenError()

        if not self.check_permission(client, request):
            # If the client does not have permission to read its record, the server
            # MUST return an HTTP 403 Forbidden.
            raise UnauthorizedClientError(
                status_code=403,
                description="The client does not have permission to read its record.",
            )

        request.client = client

        if request.method == "GET":
            return self.create_read_client_response(client, request)

        if request.method == "DELETE":
            return self.create_delete_client_response(client, request)

        return self.create_update_client_response(client, request)

    def create_endpoint_request(self, request: Any) -> JsonRequest:
        return self.server.create_json_request(request)

    def create_read_client_response(
        self, client: ClientT, request: JsonRequest
    ) -> JsonResponse:
        body = self.introspect_client(client)
        body.update(self.generate_client_registration_info(client, request))
        return JsonResponse(body)

    def create_delete_client_response(
        self, client: ClientT, request: JsonRequest
    ) -> OAuth2Response:
        self.delete_client(client, request)
        headers = [
            ("Cache-Control", "no-store"),
            ("Pragma", "no-cache"),
        ]
        return OAuth2Response(204, "", headers)

    def create_update_client_response(
        self, client: ClientT, request: JsonRequest
    ) -> JsonResponse:
        data = _get_json_object(request)

        # The updated client metadata fields request MUST NOT include the
        # 'registration_access_token', 'registration_client_uri',
        # 'client_secret_expires_at', or 'client_id_issued_at' fields
        must_not_include = (
            "registration_access_token",
            "registration_client_uri",
            "client_secret_expires_at",
            "client_id_issued_at",
        )
        for k in must_not_include:
            if k in data:
                raise InvalidRequestError()

        # The client MUST include its 'client_id' field in the request
        client_id = data.get("client_id")
        if not client_id:
            raise InvalidRequestError()

        if client_id != client.get_client_id():
            raise InvalidRequestError()

        # If the client includes the 'client_secret' field in the request,
        # the value of this field MUST match the currently issued client
        # secret for that client.
        if "client_secret" in data:
            if not client.check_client_secret(data["client_secret"]):
                raise InvalidRequestError()

        client_metadata = self.extract_client_metadata(request)

        # Per RFC 7592 §2.2, the server may reject the new metadata.
        registered_client = cast(RegisteredClient, client)
        if (
            self.needs_client_secret(client_metadata)
            and not self.needs_client_secret(registered_client.client_metadata)
            and not registered_client.client_info.get("client_secret")
        ):
            raise InvalidClientMetadataError(
                "The client has no client_secret. Register a new client instead."
            )

        client = self.update_client(client, client_metadata, request)
        return self.create_read_client_response(client, request)

    def extract_client_metadata(self, request: JsonRequest) -> dict[str, Any]:
        json_data = _get_json_object(request).copy()
        client_metadata: dict[str, Any] = {}
        server_metadata = self.get_server_metadata()
        for claims_class in self.claims_classes:
            get_claims_options = getattr(claims_class, "get_claims_options", None)
            options = (
                get_claims_options(server_metadata)
                if get_claims_options and server_metadata
                else {}
            )
            claims = claims_class(json_data, {}, options, server_metadata)
            try:
                claims.validate()
            except JoseError as error:
                if getattr(error, "claim", None) == "redirect_uris":
                    raise InvalidRedirectURIError(error.description) from error
                raise InvalidClientMetadataError(error.description) from error

            client_metadata.update(**claims.get_registered_claims())

        return client_metadata

    def needs_client_secret(self, client_metadata: Mapping[str, Any]) -> bool:
        """Tell whether a client with these metadata needs a ``client_secret``.
        It works like
        :meth:`~authlib.oauth2.rfc7591.ClientRegistrationEndpoint.needs_client_secret`.
        An update is rejected when the new metadata need a secret, the current
        metadata do not, and ``client_info`` has no ``client_secret``.
        """
        return _needs_client_secret(self.claims_classes, client_metadata)

    def introspect_client(self, client: ClientT) -> dict[str, Any]:
        registered_client = cast(RegisteredClient, client)
        return {**registered_client.client_info, **registered_client.client_metadata}

    def generate_client_registration_info(
        self, client: ClientT, request: JsonRequest
    ) -> dict[str, Any]:
        """Generate ```registration_client_uri`` and ``registration_access_token``
        for RFC7592. By default this method returns the values sent in the current
        request. Developers MUST rewrite this method to return different registration
        information.::

            def generate_client_registration_info(self, client, request):{
                access_token = request.headers['Authorization'].split(' ')[1]
                return {
                    'registration_client_uri': request.uri,
                    'registration_access_token': access_token,
                }

        :param client: the instance of OAuth client
        :param request: formatted request instance
        """
        raise NotImplementedError()

    def authenticate_token(self, request: JsonRequest) -> Any:
        """Authenticate the registration access token of the request.
        Developers MUST implement this method in subclass::

            def authenticate_token(self, request):
                auth = request.headers.get("Authorization")
                return get_registration_token_by_auth(auth)

        Per :rfc:`RFC 7592 §1.2 <7592#section-1.2>`, the registration access
        token is issued by the client registration endpoint. Only accept
        registration access tokens. Return ``None`` for an access token issued
        by the token endpoint, or any access token of the client could read,
        update or delete its registration.

        Return ``None`` for an unknown, expired or revoked token. The endpoint
        does not check the token state itself. The token only needs a
        ``check_client(client)`` method, as in
        :meth:`~authlib.oauth2.rfc6749.TokenMixin.check_client`. The other
        methods of :class:`~authlib.oauth2.rfc6749.TokenMixin` are not used.
        Requests are denied with ``invalid_token`` when the token was not
        issued to the requested client.

        :return: token instance, or ``None`` if the token is not valid
        """
        raise NotImplementedError()

    def authenticate_client(self, request: JsonRequest) -> ClientT | None:
        """Read the client from the client configuration endpoint URL.
        Developers MUST implement this method in subclass::

            from urllib.parse import urlparse


            def authenticate_client(self, request):
                path = urlparse(request.uri).path
                client_id = path.rstrip("/").rsplit("/", 1)[-1]
                return Client.get(client_id=client_id)

        The route parameter of the web framework can also be used.

        :return: client instance
        """
        raise NotImplementedError()

    def revoke_access_token(self, token: Any, request: JsonRequest) -> None:
        """Revoke the registration access token when the requested client
        does not exist. Developers MUST implement this method in subclass::

            def revoke_access_token(self, token, request):
                if Client.get(client_id=token.client_id) is None:
                    token.revoked = True
                    token.save()

        Per :rfc:`7592#section-2.1`, the token SHOULD be revoked. This example
        only revokes it when its own client no longer exists, as described in
        :rfc:`7592#section-5`. A valid token sent to the URL of another client
        stays valid.
        """
        raise NotImplementedError()

    def check_permission(self, client: ClientT, request: JsonRequest) -> bool:
        """Checks whether the current client is allowed to be accessed, edited
        or deleted. Developers MUST implement it in subclass, e.g.::

            def check_permission(self, client, request):
                return client.editable

        This method only checks the permissions of the application. The
        endpoint already checks that the registration access token belongs to
        the client, with ``token.check_client``, before calling it.
        If it returns ``False``, the endpoint responds with HTTP 403.

        :return: boolean
        """
        raise NotImplementedError()

    def delete_client(self, client: ClientT, request: JsonRequest) -> None:
        """Delete authorization code from database or cache. Developers MUST
        implement it in subclass, e.g.::

            def delete_client(self, client, request):
                client.delete()

        :param client: the instance of OAuth client
        :param request: formatted request instance
        """
        raise NotImplementedError()

    def update_client(
        self, client: ClientT, client_metadata: dict[str, Any], request: JsonRequest
    ) -> ClientT:
        """Update the client in the database. Developers MUST implement this method
        in subclass::

            def update_client(self, client, client_metadata, request):
                client.set_client_metadata(
                    {**client.client_metadata, **client_metadata}
                )
                client.save()
                return client

        :param client: the instance of OAuth client
        :param client_metadata: a dict of the client claims to update
        :param request: formatted request instance
        :return: client instance
        """
        raise NotImplementedError()

    def get_server_metadata(self) -> dict[str, Any] | None:
        """Return server metadata which includes supported grant types,
        response types and etc.
        """
        raise NotImplementedError()
