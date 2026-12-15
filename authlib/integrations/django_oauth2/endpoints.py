from typing import Any
from typing import Generic
from typing import cast

from authlib.oauth2.rfc6749 import OAuth2Request
from authlib.oauth2.rfc6749._typevars import ClientT
from authlib.oauth2.rfc6749._typevars import TokenT
from authlib.oauth2.rfc6749._typevars import UserT
from authlib.oauth2.rfc7009 import RevocationEndpoint as _RevocationEndpoint

from .authorization_server import AuthorizationServer


class RevocationEndpoint(
    _RevocationEndpoint[ClientT, UserT, TokenT], Generic[ClientT, UserT, TokenT]
):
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

    def query_token(self, token_string: str, token_type_hint: str) -> TokenT | None:
        """Query requested token from database."""
        token_model = cast(AuthorizationServer[ClientT, UserT], self.server).token_model
        if token_type_hint == "access_token":
            rv = _query_access_token(token_model, token_string)
        elif token_type_hint == "refresh_token":
            rv = _query_refresh_token(token_model, token_string)
        else:
            rv = _query_access_token(token_model, token_string)
            if not rv:
                rv = _query_refresh_token(token_model, token_string)

        return rv

    def revoke_token(
        self, token: TokenT, request: OAuth2Request[ClientT, UserT]
    ) -> None:
        """Mark the give token as revoked."""
        instance: Any = token
        instance.revoked = True
        instance.save()


def _query_access_token(token_model: Any, token: str) -> Any:
    try:
        return token_model.objects.get(access_token=token)
    except token_model.DoesNotExist:
        return None


def _query_refresh_token(token_model: Any, token: str) -> Any:
    try:
        return token_model.objects.get(refresh_token=token)
    except token_model.DoesNotExist:
        return None
