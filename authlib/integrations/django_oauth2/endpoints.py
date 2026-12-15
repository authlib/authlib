from authlib.oauth2.rfc7009 import RevocationEndpoint as _RevocationEndpoint


class RevocationEndpoint(_RevocationEndpoint):
    """The revocation endpoint for OAuth authorization servers allows clients
    to notify the authorization server that a previously obtained refresh or
    access token is no longer needed.

    Register it into authorization server, and create token endpoint response
    for token revocation::

        from django.views.decorators.http import require_http_methods

        # see register into authorization server instance
        server.register_endpoint(RevocationEndpoint)


        @require_http_methods(["POST"])
        def revoke_token(request):
            return server.create_endpoint_response(
                RevocationEndpoint.ENDPOINT_NAME, request
            )
    """

    def query_token(self, token_string, token_type_hint):
        """Query requested token from database."""
        token_model = self.server.token_model  # ty: ignore[missing-attribute]
        if token_type_hint == "access_token":
            rv = _query_access_token(token_model, token_string)
        elif token_type_hint == "refresh_token":
            rv = _query_refresh_token(token_model, token_string)
        else:
            rv = _query_access_token(token_model, token_string)
            if not rv:
                rv = _query_refresh_token(token_model, token_string)

        return rv

    def revoke_token(self, token, request):
        """Mark the give token as revoked."""
        token.revoked = True
        token.save()


def _query_access_token(token_model, token):
    try:
        return token_model.objects.get(access_token=token)
    except token_model.DoesNotExist:
        return None


def _query_refresh_token(token_model, token):
    try:
        return token_model.objects.get(refresh_token=token)
    except token_model.DoesNotExist:
        return None
