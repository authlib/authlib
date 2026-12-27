"""authlib.oauth2.rfc6749.grants.refresh_token.
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

A special grant endpoint for refresh_token grant_type. Refreshing an
Access Token per :rfc:`6749#section-6`.
"""

import logging
from typing import Any
from typing import ClassVar
from typing import Generic

from .._typevars import ClientT
from .._typevars import TokenT
from .._typevars import UserT
from ..errors import InvalidGrantError
from ..errors import InvalidRequestError
from ..errors import InvalidScopeError
from ..errors import UnauthorizedClientError
from ..responses import JsonResponse
from ..util import scope_to_list
from .base import BaseGrant
from .base import TokenEndpointMixin

log = logging.getLogger(__name__)


class RefreshTokenGrant(
    BaseGrant[ClientT, UserT],
    TokenEndpointMixin[ClientT, UserT],
    Generic[ClientT, UserT, TokenT],
):
    """A special grant endpoint for refresh_token grant_type. Refreshing an
    Access Token per :rfc:`6749#section-6`.
    """

    GRANT_TYPE: ClassVar[str] = "refresh_token"

    #: The authorization server MAY issue a new refresh token
    INCLUDE_NEW_REFRESH_TOKEN: bool = False

    def _accept_public_clients(self) -> bool:
        # Per RFC 9700 §4.14.2, the refresh tokens of public clients MUST be
        # sender-constrained or use rotation.
        return self.INCLUDE_NEW_REFRESH_TOKEN

    def _validate_request_client(self) -> ClientT:
        # require client authentication for confidential clients or for any
        # client that was issued client credentials (or with other
        # authentication requirements)
        client = self.authenticate_token_endpoint_client()
        log.debug("Validate token request of %r", client)

        if not client.check_grant_type(self.GRANT_TYPE):
            raise UnauthorizedClientError(
                f"The client is not authorized to use 'grant_type={self.GRANT_TYPE}'"
            )

        return client

    def _validate_request_token(self, client: ClientT) -> TokenT:
        refresh_token = self.request.form.get("refresh_token")
        if refresh_token is None:
            raise InvalidRequestError("Missing 'refresh_token' in request.")

        token = self.authenticate_refresh_token(refresh_token)
        if not token:
            self.revoke_refresh_token_tokens(refresh_token, client)
            raise InvalidGrantError()

        if not token.check_client(client):
            raise InvalidGrantError()

        return token

    def _validate_token_scope(self, token: TokenT) -> None:
        scope = self.request.payload.scope
        if not scope:
            return

        original_scope = token.get_scope()
        if not original_scope:
            raise InvalidScopeError()

        original_scopes = set(scope_to_list(original_scope))
        if not original_scopes.issuperset(set(scope_to_list(scope))):
            raise InvalidScopeError()

    def validate_token_request(self) -> None:
        """If the authorization server issued a refresh token to the client, the
        client makes a refresh request to the token endpoint by adding the
        following parameters using the "application/x-www-form-urlencoded"
        format per Appendix B with a character encoding of UTF-8 in the HTTP
        request entity-body, per Section 6:

        grant_type
             REQUIRED.  Value MUST be set to "refresh_token".

        refresh_token
             REQUIRED.  The refresh token issued to the client.

        scope
             OPTIONAL.  The scope of the access request as described by
             Section 3.3.  The requested scope MUST NOT include any scope
             not originally granted by the resource owner, and if omitted is
             treated as equal to the scope originally granted by the
             resource owner.


        For example, the client makes the following HTTP request using
        transport-layer security (with extra line breaks for display purposes
        only):

        .. code-block:: http

            POST /token HTTP/1.1
            Host: server.example.com
            Authorization: Basic czZCaGRSa3F0MzpnWDFmQmF0M2JW
            Content-Type: application/x-www-form-urlencoded

            grant_type=refresh_token&refresh_token=tGzv3JOkF0XG5Qx2TlKWIA
        """
        client = self._validate_request_client()
        self.request.client = client
        refresh_token = self._validate_request_token(client)
        self._validate_token_scope(refresh_token)
        self.request.refresh_token = refresh_token

    def create_token_response(self) -> JsonResponse:
        """If valid and authorized, the authorization server issues an access
        token as described in Section 5.1.  If the request failed
        verification or is invalid, the authorization server returns an error
        response as described in Section 5.2.
        """
        refresh_token = self.request.refresh_token
        user = self.authenticate_user(refresh_token)
        if not user:
            raise InvalidRequestError("There is no 'user' for this token.")

        client = self.request.client
        token = self.issue_token(user, refresh_token)
        log.debug("Issue token %r to %r", token, client)

        self.request.user = user
        self.save_token(token)
        try:
            self.revoke_old_credential(refresh_token)
        except InvalidGrantError:
            self.revoke_refresh_token_tokens(self.request.form["refresh_token"], client)
            raise
        return JsonResponse(token, headers=self.TOKEN_RESPONSE_HEADER)

    def issue_token(self, user: UserT, refresh_token: TokenT) -> dict[str, Any]:
        scope = self.request.payload.scope
        if not scope:
            scope = refresh_token.get_scope()

        token = self.generate_token(
            user=user,
            scope=scope,
            include_refresh_token=self.INCLUDE_NEW_REFRESH_TOKEN,
        )
        return token

    def authenticate_refresh_token(self, refresh_token: str) -> TokenT | None:
        """Get token information with refresh_token string. Developers MUST
        implement this method in subclass::

            def authenticate_refresh_token(self, refresh_token):
                token = Token.get(refresh_token=refresh_token)
                if token and not token.refresh_token_revoked:
                    return token

        :param refresh_token: The refresh token issued to the client
        :return: token
        """
        raise NotImplementedError()

    def authenticate_user(self, refresh_token: TokenT) -> UserT | None:
        """Authenticate the user related to this credential. Developers MUST
        implement this method in subclass::

            def authenticate_user(self, refresh_token):
                return User.get(refresh_token.user_id)

        :param refresh_token: Token object
        :return: user
        """
        raise NotImplementedError()

    def revoke_old_credential(self, refresh_token: TokenT) -> None:
        """The authorization server MAY revoke the old refresh token after
        issuing a new refresh token to the client. Developers MUST implement
        this method in subclass::

            def revoke_old_credential(self, refresh_token):
                revoked = Token.filter(id=refresh_token.id, revoked=False).update(
                    revoked=True
                )
                if not revoked:
                    raise InvalidGrantError()

        Two requests can use the same refresh token at the same time. Revoke it
        in one atomic operation, and raise
        :class:`~authlib.oauth2.rfc6749.InvalidGrantError` if it was already
        revoked. Otherwise, both requests get a new refresh token.

        :param refresh_token: Token object
        :raises InvalidGrantError: if another request already used the refresh
            token
        """
        raise NotImplementedError()

    def revoke_refresh_token_tokens(self, refresh_token: str, client: ClientT) -> None:
        """Revoke the tokens of the grant of a refresh token that is used again.

        The grant calls this method when :meth:`authenticate_refresh_token`
        returns ``None``, or when :meth:`revoke_old_credential` raises an
        ``InvalidGrantError`` because another request used the refresh token at
        the same time. The request is then denied with ``invalid_grant``.

        With refresh token rotation, the server revokes the old refresh token
        on each refresh, but keeps it. Per :rfc:`6749#section-10.4`, an old
        refresh token that is used again shows that it may have been stolen.
        Per :rfc:`9700#section-4.14.2`, the server cannot tell the attacker
        from the legitimate client, so it should revoke the active refresh
        token of the grant. By default, nothing is revoked, because a client
        that sends the same request again, for instance after a network error,
        must then ask the user for a new authorization.

        To support it, link the tokens issued for the same grant, for instance
        with a ``grant_id`` copied from the previous token on each refresh.
        Then revoke the tokens that share it::

            def revoke_refresh_token_tokens(self, refresh_token, client):
                item = Token.query.filter_by(
                    refresh_token=refresh_token, client_id=client.client_id
                ).first()
                if item:
                    Token.query.filter_by(grant_id=item.grant_id).update(
                        {"revoked": True}
                    )

        The method is also called for unknown and expired refresh tokens.
        No token matches an unknown refresh token. An expired refresh token
        revokes the tokens of its grant.

        The ``client`` is the client that sent the refresh token. It can differ
        from the client the refresh token was issued to. Another client cannot
        use the refresh token, so its request is not a sign of theft. Only
        revoke the tokens of the same client, as in the example. Otherwise, any
        client that holds an old refresh token can revoke the grant.

        :param refresh_token: the ``refresh_token`` string sent by the client.
        :param client: the authenticated client.
        """
