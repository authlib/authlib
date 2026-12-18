from contextvars import ContextVar

from ..rfc6749 import InvalidRequestError
from ..rfc6749 import JsonResponse
from ..rfc6749 import TokenEndpoint

# Whether the token string of the current request is the refresh token. A
# context variable keeps ``create_introspection_payload(token)`` compatible
# with existing subclasses, and safe when an endpoint instance is shared.
_refresh_token_presented = ContextVar("refresh_token_presented", default=False)


class IntrospectionEndpoint(TokenEndpoint):
    """Implementation of introspection endpoint which is described in
    :rfc:`7662`.
    """

    #: Endpoint name to be registered
    ENDPOINT_NAME = "introspection"

    def authenticate_token(self, request, client):
        """The protected resource calls the introspection endpoint using an HTTP
        ``POST`` request with parameters sent as
        "application/x-www-form-urlencoded" data. The protected resource sends a
        parameter representing the token along with optional parameters
        representing additional context that is known by the protected resource
        to aid the authorization server in its response.

        token
            **REQUIRED**  The string value of the token. For access tokens, this
            is the ``access_token`` value returned from the token endpoint
            defined in OAuth 2.0. For refresh tokens, this is the
            ``refresh_token`` value returned from the token endpoint as defined
            in OAuth 2.0.

        token_type_hint
            **OPTIONAL**  A hint about the type of the token submitted for
            introspection.
        """
        self.check_params(request, client)
        # Per RFC 7662 §2.1, the server searches all its supported token types
        # when the hint does not help, so an unknown hint is ignored.
        hint = request.form.get("token_type_hint")
        if hint not in self.SUPPORTED_TOKEN_TYPES:
            hint = None

        token = self.query_token(request.form["token"], hint)
        if not token and hint is not None:
            token = self.query_token(request.form["token"], None)

        if token and self.check_permission(token, client, request):
            return token

    def check_params(self, request, client):
        params = request.form
        if "token" not in params:
            raise InvalidRequestError()

    def create_endpoint_response(self, request):
        """Validate introspection request and create the response.

        :returns: an :class:`~authlib.oauth2.rfc6749.OAuth2Response`
        """
        # The authorization server first validates the client credentials
        client = self.authenticate_endpoint_client(request)

        # then verifies whether the token was issued to the client making
        # the revocation request
        token = self.authenticate_token(request, client)

        # the authorization server invalidates the token
        reset = _refresh_token_presented.set(
            self.is_refresh_token_presented(token, request.form["token"])
        )
        try:
            body = self.create_introspection_payload(token)
        finally:
            _refresh_token_presented.reset(reset)
        return JsonResponse(body)

    def is_refresh_token_presented(self, token, token_string):
        """Tell if the request introspects the refresh token of ``token``,
        and not its access token. The default compares ``token_string`` with
        the ``refresh_token`` and ``access_token`` attributes of the token.
        Override it when the token model stores them under other names.
        """
        if not token or token_string == getattr(token, "access_token", None):
            return False
        return token_string == getattr(token, "refresh_token", None)

    def create_introspection_payload(self, token):
        # the token is not active, does not exist on this server, or the
        # protected resource is not allowed to introspect this particular
        # token, then the authorization server MUST return an introspection
        # response with the "active" field set to "false"
        if not token:
            return {"active": False}
        if self._is_expired(token) or token.is_revoked():
            return {"active": False}
        payload = self.introspect_token(token)
        if "active" not in payload:
            payload["active"] = True
        return payload

    def _is_expired(self, token):
        # A refresh token has its own lifetime, which may outlive the access
        # token stored in the same record (RFC 7662 §2.1).
        if _refresh_token_presented.get():
            is_expired = getattr(token, "is_refresh_token_expired", None)
            if is_expired is not None:
                return is_expired()
        return token.is_expired()

    def check_permission(self, token, client, request):
        """Check if the request has permission to introspect the token. Developers
        MUST implement this method::

            def check_permission(self, token, client, request):
                if request.form["token"] != token.access_token:
                    return token.check_client(client)

                return client.client_id in token.get_resource_servers()

        Per :rfc:`6749#section-1.5`, refresh tokens are never sent to resource
        servers. The response does not tell that a token is a refresh token, so
        only accept it from the client it was issued to. Otherwise, a resource
        server accepts it as an access token.

        Per :rfc:`7662#section-4`, if the token can be used only at certain
        resource servers, check that it can be used at the one that sends the
        request. Otherwise, a resource server accepts the tokens issued for the
        other ones.

        :return: bool
        """
        raise NotImplementedError()

    def query_token(self, token_string, token_type_hint):
        """Get the token from database/storage by the given token string.
        Developers should implement this method::

            def query_token(self, token_string, token_type_hint):
                if token_type_hint == "access_token":
                    tok = Token.query_by_access_token(token_string)
                elif token_type_hint == "refresh_token":
                    tok = Token.query_by_refresh_token(token_string)
                else:
                    tok = Token.query_by_access_token(token_string)
                    if not tok:
                        tok = Token.query_by_refresh_token(token_string)
                return tok

        ``token_type_hint`` is ``None`` when the request has no hint or an
        unknown one. If no token is found with the hint, the endpoint calls
        this method again with ``None``.
        """
        raise NotImplementedError()

    def introspect_token(self, token):
        """Read given token and return its introspection metadata as a
        dictionary following :rfc:`7662#section-2.2`::

            def introspect_token(self, token):
                return {
                    "active": True,
                    "client_id": token.client_id,
                    "token_type": token.token_type,
                    "username": get_token_username(token),
                    "scope": token.get_scope(),
                    "sub": get_token_user_sub(token),
                    "aud": token.get_resource_servers(),
                    "iss": "https://server.example.com/",
                    "exp": token.expires_at,
                    "iat": token.issued_at,
                }
        """
        raise NotImplementedError()
