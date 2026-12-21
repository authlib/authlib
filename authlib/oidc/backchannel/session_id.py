from typing import Any

from authlib.oauth2.rfc6749 import OAuth2Request


class SessionIDClaimMixin:
    """Add the ``sid`` claim to the ID tokens. Use it with
    :class:`~authlib.oidc.core.grants.OpenIDCode`,
    :class:`~authlib.oidc.core.grants.OpenIDImplicitGrant` and
    :class:`~authlib.oidc.core.grants.OpenIDHybridGrant`::

        class MyOpenIDCode(SessionIDClaimMixin, OpenIDCode): ...


        class MyOpenIDImplicitGrant(SessionIDClaimMixin, OpenIDImplicitGrant): ...


        class MyOpenIDHybridGrant(SessionIDClaimMixin, OpenIDHybridGrant): ...

    The hybrid flow needs it twice: on the hybrid grant for the ID token of the
    authorization endpoint, and on ``OpenIDCode`` for the ID token of the token
    endpoint. Otherwise, one of the two ID tokens has no ``sid``.

    Implement ``get_sid()`` on the authorization code and on the authorization
    session. At the token endpoint, the ``sid`` comes from the code. At the
    authorization endpoint, it comes from the session. ``get_sid()`` returns
    the session ID, or ``None`` when it is unknown. Then the ID token has no
    ``sid``.
    """

    # Set by the grant this mixin is combined with.
    authorization_session: Any

    def get_authorization_code_claims(self, authorization_code: Any) -> dict[str, Any]:
        """Add the ``sid`` of the authorization code to the claims.

        :param authorization_code: The authorization code.
        """
        claims = super().get_authorization_code_claims(authorization_code)  # ty: ignore[missing-attribute]
        # Per OpenID Connect Back-Channel Logout 1.0 §2.1, when
        # backchannel_logout_session_supported is true, the sid Claim is also
        # included in ID Tokens issued by the OP.
        if sid := authorization_code.get_sid():
            claims["sid"] = sid

        return claims

    def get_authorization_request_claims(
        self, request: OAuth2Request[Any, Any]
    ) -> dict[str, Any]:
        """Add the ``sid`` of the authorization session to the claims.

        :param request: The authorization request.
        """
        claims = super().get_authorization_request_claims(request)  # ty: ignore[missing-attribute]
        session = self.authorization_session
        # Per OpenID Connect Back-Channel Logout 1.0 §2.1, when
        # backchannel_logout_session_supported is true, the sid Claim is also
        # included in ID Tokens issued by the OP.
        if session is not None and (sid := session.get_sid()):
            claims["sid"] = sid

        return claims
