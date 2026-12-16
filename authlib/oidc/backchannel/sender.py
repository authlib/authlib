"""Back-channel logout notification sender for OIDC Back-Channel Logout 1.0.

https://openid.net/specs/openid-connect-backchannel-1_0.html
"""

from collections.abc import Iterable
from typing import TYPE_CHECKING
from typing import Any
from typing import Generic

from joserfc.jwk import Key
from joserfc.jwk import KeySet

from authlib._joserfc_helpers import import_any_key
from authlib.deprecate import deprecate
from authlib.deprecate import overrides
from authlib.oauth2.rfc6749._typevars import ClientT
from authlib.oauth2.rfc6749.keys import ServerKeysMixin
from authlib.oauth2.rfc7591._client import get_client_metadata
from authlib.oidc.core.keys import ClientAlgorithmMixin
from authlib.oidc.core.keys import OpenIDClientKeysMixin
from authlib.oidc.core.keys import server_signing_key

from .errors import LogoutDeliveryError
from .errors import LogoutTokenError
from .logout_token import create_logout_token

if TYPE_CHECKING:
    from authlib.oauth2.rfc6749.authorization_server import AuthorizationServer


class BackchannelLogoutSender(
    ServerKeysMixin, OpenIDClientKeysMixin, ClientAlgorithmMixin, Generic[ClientT]
):
    """Send back-channel logout notifications to the RPs.

    :param server: the authorization server. The logout tokens are signed with
        its keys, like the ID tokens. See
        :meth:`~authlib.oauth2.rfc6749.AuthorizationServer.resolve_jwks`.

    Create one instance, and keep a reference to it::

        class MyBackchannelLogoutSender(BackchannelLogoutSender):
            def get_issuer(self):
                return "https://auth.example.com"

            def get_logout_sessions(self, sub, sid):
                return [(s.client, s.sid) for s in db.query_sessions(sub, sid)]

            def deliver_logout_token(self, client, uri, logout_token):
                resp = httpx2.post(uri, data={"logout_token": logout_token}, timeout=5)
                resp.raise_for_status()


        backchannel_logout = MyBackchannelLogoutSender(authorization_server)

    Then call it from anywhere a session ends::

        backchannel_logout.send_logout(sub=sub, sid=sid)

    Each client returned by :meth:`get_logout_sessions` must be a
    :class:`~authlib.oauth2.rfc6749.models.ClientMixin` instance. It must also
    have a ``client_metadata`` dict, like the clients of the SQLAlchemy
    integration. This dict may contain:

    - ``backchannel_logout_uri`` — the RP's back-channel logout endpoint
    - ``backchannel_logout_session_required`` — whether the RP requires ``sid``
      (default: ``False``)
    - ``id_token_signed_response_alg`` — the signing algorithm of the logout
      token (default: ``RS256``)
    """

    #: Lifetime of the logout tokens, in seconds.
    EXPIRES_IN: int = 120

    CLIENT_ALGORITHM_METADATA = "id_token_signed_response_alg"
    DEFAULT_ALGORITHM = "RS256"

    def __init__(self, server: "AuthorizationServer[ClientT, Any] | None" = None):
        self.server = server

    def __init_subclass__(cls, **kwargs: Any) -> None:
        super().__init_subclass__(**kwargs)
        if overrides(cls, "resolve_client_private_key", BackchannelLogoutSender):
            deprecate(
                "'BackchannelLogoutSender.resolve_client_private_key' is "
                "deprecated. Pass the server to the sender, and implement "
                "'resolve_jwks' on the authorization server and "
                "'get_client_secret' on the client model.",
                version="1.11",
            )

    def send_logout(self, sub: str | None = None, sid: str | None = None) -> None:
        """Notify all relevant RPs that the user session has ended.

        Each session returned by :meth:`get_logout_sessions` gets its own
        logout token. If the token of a client cannot be created or delivered,
        the other clients are still notified. The errors are then raised
        together in an :class:`ExceptionGroup`. It contains a
        :class:`LogoutTokenError` or a :class:`LogoutDeliveryError` for each
        logout token that was not created or delivered. An override of
        :meth:`deliver_logout_tokens` may add other exceptions to it.

        :param sub: Identifier of the logged-out user in your application.
            It is passed to :meth:`get_logout_sessions`. Each client gets the
            ``sub`` claim returned by :meth:`get_client_sub`.
        :param sid: Session ID of the terminated session. Without it, all the
            sessions of the user are logged out.
        :raises ValueError: If neither ``sub`` nor ``sid`` is provided.
        :raises ExceptionGroup: If the token of some clients cannot be
            created or delivered.
        """
        # backchannel §2.4: "A Logout Token MUST contain either a sub or a sid
        # Claim, and MAY contain both."
        if sub is None and sid is None:
            raise ValueError("At least one of 'sub' or 'sid' must be provided")

        sessions = self.get_logout_sessions(sub, sid)
        issuer = self.get_issuer()
        deliveries: list[tuple[ClientT, str, str]] = []
        errors: list[Exception] = []

        for client, session_id in sessions:
            metadata = get_client_metadata(client)
            uri = metadata.get("backchannel_logout_uri")
            if not uri:
                continue

            # backchannel §2.2: "backchannel_logout_session_required - OPTIONAL.
            # Boolean value specifying whether the RP requires that a sid
            # (session ID) Claim be included in the Logout Token to identify
            # the RP session with the OP when the backchannel_logout_uri is
            # used. If omitted, the default value is false."
            session_required = metadata.get(
                "backchannel_logout_session_required", False
            )
            if session_required and session_id is None:
                continue

            try:
                client_sub = (
                    self.get_client_sub(client, sub) if sub is not None else None
                )
                if client_sub is None and session_id is None:
                    continue

                algorithm = self.get_client_algorithm(client)
                token = create_logout_token(
                    issuer=issuer,
                    audience=client.get_client_id(),
                    key=self._get_signing_key(client, algorithm),
                    algorithm=algorithm,
                    sub=client_sub,
                    sid=session_id,
                    expires_in=self.EXPIRES_IN,
                )
            except Exception as error:
                token_error = LogoutTokenError(client)
                token_error.__cause__ = error
                errors.append(token_error)
                continue

            deliveries.append((client, uri, token))

        try:
            self.deliver_logout_tokens(deliveries)
        except ExceptionGroup as group:
            errors.extend(group.exceptions)
        except Exception as error:
            errors.append(error)

        if errors:
            raise ExceptionGroup("Back-channel logout failed for some clients", errors)

    def get_issuer(self) -> str:
        """Return the OP's issuer identifier (e.g. ``'https://auth.example.com'``)."""
        raise NotImplementedError()

    def resolve_client_private_key(
        self, client: ClientT
    ) -> Key | KeySet | dict[str, Any]:
        """Deprecated: pass the server to the sender, and implement
        :meth:`~authlib.oauth2.rfc6749.AuthorizationServer.resolve_jwks` and
        :meth:`~authlib.oauth2.rfc6749.ClientMixin.get_client_secret` instead.
        This method will be removed in 1.11.
        """
        raise NotImplementedError()

    def _get_signing_key(self, client: ClientT, algorithm: str) -> Any:
        """Return the key that signs the logout token of a client."""
        if overrides(self, "resolve_client_private_key", BackchannelLogoutSender):
            return import_any_key(self.resolve_client_private_key(client))

        # backchannel §2.4: "The same keys are used to sign and encrypt Logout
        # Tokens as are used for ID Tokens."
        return server_signing_key(self, algorithm, client)

    def get_logout_sessions(
        self, sub: str | None, sid: str | None
    ) -> Iterable[tuple[ClientT, str | None]]:
        """Return the ``(client, sid)`` pairs to notify for this session/user.

        Each client must be a
        :class:`~authlib.oauth2.rfc6749.models.ClientMixin` instance with a
        ``client_metadata`` dict. Clients without a ``backchannel_logout_uri``
        in their metadata are silently skipped.

        The ``sid`` of each pair goes in the logout token of this client. Use
        ``None`` if you do not know the session ID. Clients that require a
        ``sid`` are then skipped.

        Return only the active sessions for the given identifiers, not all
        the registered clients. A ``sid`` identifies a session at the OP, and several clients
        can share it. If ``sid`` is provided, return all the clients logged in
        with that session. If only ``sub`` is provided, return all the
        sessions of that user, with their ``sid``. A client with several
        sessions appears once per session::

            def get_logout_sessions(self, sub, sid):
                if sid:
                    sessions = db.query(OIDCSession).filter_by(sid=sid).all()
                else:
                    sessions = db.query(OIDCSession).filter_by(sub=sub).all()
                return [(s.client, s.sid) for s in sessions]
        """
        raise NotImplementedError()

    def deliver_logout_token(
        self, client: ClientT, uri: str, logout_token: str
    ) -> None:
        """Send the logout token to ``uri`` via HTTP POST.

        The request body must be ``application/x-www-form-urlencoded`` with a
        ``logout_token`` parameter. The RP answers ``200`` or ``204`` on
        success, and ``400`` on error.

        Raise an exception when the delivery fails. The next clients are
        still notified. :meth:`send_logout` then raises the error, wrapped in
        a :class:`LogoutDeliveryError`::

            def deliver_logout_token(self, client, uri, logout_token):
                resp = httpx2.post(uri, data={"logout_token": logout_token}, timeout=5)
                resp.raise_for_status()
        """
        raise NotImplementedError()

    def deliver_logout_tokens(self, deliveries: list[tuple[ClientT, str, str]]) -> None:
        """Send all the logout tokens of a logout.

        ``deliveries`` is a list of ``(client, uri, logout_token)`` tuples.
        By default, the tokens are sent one after another with
        :meth:`deliver_logout_token`. When a delivery fails, the next tokens
        are still sent. The errors are then raised together in an
        :class:`ExceptionGroup` of :class:`LogoutDeliveryError`.

        Override it to send the tokens in parallel, or to push them to a task
        queue::

            def deliver_logout_tokens(self, deliveries):
                for client, uri, logout_token in deliveries:
                    send_logout_token_task.delay(uri, logout_token)
        """
        # backchannel §2.3: "OPs are encouraged to send logout requests to them
        # in parallel."
        errors: list[LogoutDeliveryError] = []
        for client, uri, logout_token in deliveries:
            try:
                self.deliver_logout_token(client, uri, logout_token)
            except Exception as error:
                delivery_error = LogoutDeliveryError(client, uri)
                delivery_error.__cause__ = error
                errors.append(delivery_error)

        if errors:
            raise ExceptionGroup("Some logout tokens could not be delivered", errors)

    def get_client_algorithm(self, client: ClientT) -> str:
        """Return the algorithm used to sign the logout token for this client.

        Defaults to the ``id_token_signed_response_alg`` client metadata.
        Falls back to ``RS256`` when it is missing or ``none``.
        """
        # backchannel §2.6: "Like ID Tokens, selection of the algorithm used is
        # governed by the id_token_signing_alg_values_supported Discovery
        # parameter and the id_token_signed_response_alg Registration parameter
        # when they are used; otherwise, the value SHOULD be the default of
        # RS256. Additionally, an alg with the value none MUST NOT be used for
        # Logout Tokens."
        alg = super().get_client_algorithm(client)
        if alg is None or alg == "none":
            assert self.DEFAULT_ALGORITHM is not None
            return self.DEFAULT_ALGORITHM

        return alg

    def get_client_sub(self, client: ClientT, sub: str) -> str:
        """Return the ``sub`` claim of the logout token for this client.

        ``sub`` is the user identifier passed to :meth:`send_logout`. The
        returned value must be the same as the ``sub`` claim of the ID tokens
        of the client. Override this method when the ``sub`` claim is not the
        user identifier, for instance with pairwise subject identifiers::

            def get_client_sub(self, client, sub):
                if client.client_metadata.get("subject_type") == "pairwise":
                    return compute_pairwise_sub(client, sub)
                return sub

        Defaults to ``sub`` unchanged.
        """
        # backchannel §2.4: "sub - OPTIONAL. Subject Identifier, as specified
        # in Section 2 of [OpenID.Core]."
        return sub
