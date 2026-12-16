"""authlib.oidc.core.grants.code.
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Implementation of Authentication using the Authorization Code Flow
per `Section 3.1`_.

.. _`Section 3.1`: https://openid.net/specs/openid-connect-core-1_0.html#CodeFlowAuth
"""

import logging
from collections.abc import Callable
from typing import Any
from typing import Generic
from typing import Protocol
from typing import cast

from joserfc import jwt

from authlib._joserfc_helpers import add_key_id
from authlib.common._typing import TypeVar
from authlib.oauth2.rfc6749 import AuthorizationCodeGrant
from authlib.oauth2.rfc6749 import OAuth2Request
from authlib.oauth2.rfc6749 import OAuth2Response
from authlib.oauth2.rfc6749 import TokenEndpointMixin
from authlib.oauth2.rfc6749._typevars import ClientT
from authlib.oauth2.rfc6749._typevars import UserT
from authlib.oauth2.rfc6749.util import bind_server
from authlib.oauth2.rfc6749.util import list_to_scope
from authlib.oauth2.rfc6749.util import scope_to_list

from ..claims import UserInfo
from ._legacy import LegacyMixin
from .util import OPENID_AUTHORIZATION_PARAMETERS
from .util import _OpenIDRequest
from .util import create_half_hash
from .util import generate_client_user_info
from .util import get_requested_claims
from .util import is_openid_scope
from .util import is_requested_sub_unmet
from .util import is_silent_request
from .util import require_redirect_uri
from .util import resolve_auth_time
from .util import resolve_authentication
from .util import set_id_token_hint_sub
from .util import set_silent
from .util import validate_nonce
from .util import validate_prompt_none
from .util import validate_request_object_support
from .util import validate_request_prompt
from .util import validate_requested_sub


class _OpenIDAuthorizationCode(Protocol):
    def get_scope(self) -> str | None: ...

    def get_nonce(self) -> str | None: ...

    def get_auth_time(self) -> int | None: ...

    def get_acr(self) -> str | None: ...

    def get_amr(self) -> list[str] | None: ...


#: The authorization code model, with the OpenID Connect methods.
CodeT = TypeVar("CodeT", bound=_OpenIDAuthorizationCode, default=Any)

log = logging.getLogger(__name__)


class OpenIDToken(LegacyMixin[ClientT], Generic[ClientT, UserT, CodeT]):
    """Add an ID token to the token responses of a grant. Its type
    arguments are the client, the user and the authorization code models."""

    def get_authorization_code_claims(
        self, authorization_code: CodeT
    ) -> dict[str, Any]:
        claims: dict[str, Any] = {}
        if nonce := authorization_code.get_nonce():
            claims["nonce"] = nonce

        if (auth_time := authorization_code.get_auth_time()) is not None:
            claims["auth_time"] = auth_time

        if acr := authorization_code.get_acr():
            claims["acr"] = acr

        if amr := authorization_code.get_amr():
            claims["amr"] = amr
        return claims

    def generate_user_info(
        self, user: UserT, scope: str, claims: dict[str, Any] | None
    ) -> UserInfo:
        """Provide user information for the given scope. Developers
        MUST implement this method in subclass, e.g.::

            from authlib.oidc.core import UserInfo


            def generate_user_info(self, user, scope, claims):
                return UserInfo(sub=user.id, name=user.name, email=user.email).filter(
                    scope, claims
                )

        It is also called during the authorization request, to read the
        ``sub`` of the user, when the client asks for a specific user.

        :param user: user instance
        :param scope: scope of the token
        :param claims: the claims that the ``id_token`` member of the
            ``claims`` parameter requests, or ``None``. See
            :class:`~authlib.oidc.core.ClaimsParameter`.
        :return: ``authlib.oidc.core.UserInfo`` instance
        """
        raise NotImplementedError()

    def get_client_sub(self, client: ClientT, sub: str) -> str:
        """Return the ``sub`` claim of the user for this client.

        ``sub`` is the ``sub`` claim that :meth:`generate_user_info` returns.
        Override this method when the ``sub`` claim depends on the client, for
        instance with pairwise subject identifiers, per OpenID Connect Core
        §8.1::

            def get_client_sub(self, client, sub):
                if client.client_metadata.get("subject_type") == "pairwise":
                    return compute_pairwise_sub(client, sub)
                return sub

        The ID token and the check of the requested ``sub`` use it. Override it with the same result in
        every class that implements :meth:`generate_user_info`, and in
        :meth:`~authlib.oidc.backchannel.BackchannelLogoutSender.get_client_sub`.
        Defaults to ``sub`` unchanged.
        """
        return sub

    def encode_id_token(
        self, token: dict[str, Any], request: OAuth2Request[ClientT, UserT]
    ) -> str:
        alg = self.get_client_algorithm(request.client)
        header = self.get_encode_header(request.client)

        claims = self.get_compatible_claims(request)
        claims_request = None
        if request.authorization_code:
            claims.pop("auth_time", None)
            claims.update(
                self.get_authorization_code_claims(request.authorization_code)
            )
            get_claims_request = getattr(
                request.authorization_code, "get_claims_request", None
            )
            claims_request = get_claims_request() if get_claims_request else None

        access_token = token.get("access_token")
        if access_token:
            at_hash = create_half_hash(access_token, alg)
            if at_hash is not None:
                claims["at_hash"] = at_hash.decode("utf-8")

        user_info = generate_client_user_info(
            self,
            request.client,
            request.user,
            token["scope"],
            get_requested_claims(claims_request, "id_token"),
        )
        claims = {**user_info, **claims}

        private_key = None
        if alg != "none":
            private_key = self._get_id_token_signing_key(request.client, alg)
            add_key_id(header, private_key)

        return jwt.encode(header, claims, private_key, [alg])  # ty: ignore[invalid-argument-type]

    def process_token(
        self,
        grant: TokenEndpointMixin[ClientT, UserT],
        response: OAuth2Response | tuple[int, dict[str, Any], Any],
    ) -> dict[str, Any]:
        if isinstance(response, OAuth2Response):
            token = cast(dict[str, Any], response.body)
        else:
            _, token, _ = response
        if not is_openid_scope(token.get("scope")):
            # standard authorization code flow
            return token

        request = grant.request
        code = request.authorization_code
        if code is not None and not is_openid_scope(code.get_scope()):
            return token

        id_token = self.encode_id_token(token, request)
        token["id_token"] = id_token
        return token

    def __call__(self, grant: TokenEndpointMixin[ClientT, UserT]) -> None:
        bind_server(self, grant.server)
        grant.register_hook(self.process_token, after=grant.create_token_response)


class OpenIDCode(OpenIDToken[ClientT, UserT, CodeT]):
    """An extension from OpenID Connect for "grant_type=code" request. Developers
    MUST implement the missing methods::

        class MyOpenIDCode(OpenIDCode):
            def exists_nonce(self, nonce, request):
                return check_if_nonce_in_cache(request.payload.client_id, nonce)

            def generate_user_info(self, user, scope, claims):
                return {...}

    The register this extension with AuthorizationCodeGrant::

        authorization_server.register_grant(
            AuthorizationCodeGrant, extensions=[MyOpenIDCode()]
        )

    The ID tokens are signed with the keys of the server, from
    :meth:`~authlib.oauth2.rfc6749.AuthorizationServer.resolve_jwks`, or with the client secret
    for an HMAC algorithm.

    Also pass an :class:`~authlib.oauth2.rfc6749.AuthorizationSessionMixin`
    to ``get_consent_grant``. It gives the time of the user authentication.

    With ``refresh_token_offline_access_only=True``, an OpenID Connect request
    gets a refresh token only when the ``offline_access`` scope is granted, per
    OpenID Connect Core Section 11.
    """

    refresh_token_offline_access_only = False

    def __init__(
        self,
        require_nonce: bool = False,
        refresh_token_offline_access_only: bool | None = None,
    ):
        self.require_nonce = require_nonce
        if refresh_token_offline_access_only is not None:
            self.refresh_token_offline_access_only = refresh_token_offline_access_only

    def exists_nonce(self, nonce: str, request: OAuth2Request[ClientT, UserT]) -> bool:
        """Check if the given nonce is existing in your database. Developers
        MUST implement this method in subclass, e.g.::

            def exists_nonce(self, nonce, request):
                exists = AuthorizationCode.query.filter_by(
                    client_id=request.payload.client_id, nonce=nonce
                ).first()
                return bool(exists)

        :param nonce: A string of "nonce" parameter in request
        :param request: OAuth2Request instance
        :return: Boolean
        """
        raise NotImplementedError()

    def validate_openid_redirect_uri(
        self, grant: AuthorizationCodeGrant[ClientT, UserT, Any], client: ClientT
    ) -> None:
        """Reject the request when it has no ``redirect_uri``. The error is
        not redirected to a default redirect URI of the client.

        :param grant: the grant that validates the authorization request
        :param client: the client of the authorization request
        """
        require_redirect_uri(grant)

    def validate_openid_authorization_request(
        self, grant: AuthorizationCodeGrant[ClientT, UserT, Any], redirect_uri: str
    ) -> None:
        validate_request_object_support(grant.request)
        validate_nonce(grant.request, self.exists_nonce, self.require_nonce)
        set_id_token_hint_sub(grant.request, self)

    def set_request_authentication(
        self,
        grant: AuthorizationCodeGrant[ClientT, UserT, Any],
        redirect_uri: str,
        grant_user: UserT | None,
    ) -> None:
        """Set ``request.auth_time``, ``request.acr`` and ``request.amr`` from
        the authorization session, so that ``save_authorization_code`` can
        store them. They become the ``auth_time``, ``acr`` and ``amr`` claims
        of the ID token. Without the ``openid`` scope, ``acr`` and ``amr`` are
        ``None``.

        :param grant: the grant that creates the authorization response
        :param redirect_uri: the redirect URI of the authorization request
        :param grant_user: the user who grants the request, or ``None``
        """
        context = cast(_OpenIDRequest, grant.request)
        context.acr = None
        context.amr = None
        if not grant_user:
            context.auth_time = None
            return

        grant.request.user = grant_user
        if not is_openid_scope(grant.request.payload.scope):
            context.auth_time = resolve_auth_time(grant)
            return

        validate_requested_sub(grant, self, redirect_uri)
        resolve_authentication(grant, redirect_uri)

    def remove_openid_scope(
        self, grant: AuthorizationCodeGrant[ClientT, UserT, Any], redirect_uri: str
    ) -> None:
        """Remove ``openid`` from the scope of a request that does not ask for
        it. The scope that ``get_allowed_scope`` gives for a request without
        ``scope`` can contain ``openid``. Such a request then gets no ID token.

        :param grant: the grant that validates the authorization request
        :param redirect_uri: the redirect URI of the authorization request
        """
        # Per OpenID Connect Core §3.1.2.1, an OpenID Connect request contains
        # the openid scope value.
        if not is_openid_scope(grant.request.scope):
            return

        scopes = scope_to_list(grant.request.scope)
        assert scopes is not None
        grant.request.scope = list_to_scope([s for s in scopes if s != "openid"])

    def validate_openid_prompt(
        self, grant: AuthorizationCodeGrant[ClientT, UserT, Any], redirect_uri: str
    ) -> None:
        """Validate the ``prompt`` and ``max_age`` parameters of the request.
        The user must also log in when the request asks for another user,
        with ``id_token_hint`` or with the ``sub`` claim of the ``claims``
        parameter.

        :param grant: the grant that validates the authorization request
        :param redirect_uri: the redirect URI of the authorization request
        """
        grant.redirect_uri = redirect_uri
        validate_request_prompt(
            grant,
            redirect_uri,
            other_user=is_requested_sub_unmet(grant.request, self),
        )

    def is_silent_request(self, request: OAuth2Request[Any, Any]) -> bool:
        """Tell if the request asks for no user interaction with
        ``prompt=none``. Per OIDC Core §3.1.2.1.

        :param request: the authorization request
        """
        return is_silent_request(request)

    def validate_openid_interactions(
        self, grant: AuthorizationCodeGrant[ClientT, UserT, Any], result: object
    ) -> None:
        """Return an error when ``prompt`` is ``none`` and the user must go
        through an interaction.

        :param grant: the grant that validates the authorization request
        :param result: the result of ``validate_interactions``
        """
        validate_prompt_none(grant)

    def should_issue_refresh_token(
        self,
        grant: AuthorizationCodeGrant[ClientT, UserT, Any],
        original: Callable[[ClientT, CodeT], bool],
        client: ClientT,
        authorization_code: CodeT,
    ) -> bool:
        """Issue no refresh token for a code with the ``openid`` scope and
        without ``offline_access``. Otherwise, let the grant decide.

        :param grant: the grant that exchanges the code
        :param original: the ``should_issue_refresh_token`` method of the grant
        :param client: the authenticated client
        :param authorization_code: the authorization code being exchanged
        """
        scopes = scope_to_list(authorization_code.get_scope() or "")
        if is_openid_scope(scopes) and "offline_access" not in scopes:
            return False

        return original(client, authorization_code)

    def __call__(  # ty: ignore[incompatible-method-override]
        self, grant: AuthorizationCodeGrant[ClientT, UserT, Any]
    ) -> None:
        bind_server(self, grant.server)
        grant.register_hook(self.process_token, after=grant.create_token_response)
        if self.refresh_token_offline_access_only:
            grant.register_hook(
                self.should_issue_refresh_token,
                replace=grant.should_issue_refresh_token,
            )

        grant.register_hook(
            self.set_request_authentication,
            before=grant.create_authorization_response,
        )
        if not is_openid_scope(grant.request.payload.scope):
            grant.register_hook(
                self.remove_openid_scope,
                after=grant.validate_authorization_request_payload,
            )
            return

        grant.register_authorization_parameters(OPENID_AUTHORIZATION_PARAMETERS)
        grant.register_hook(
            self.validate_openid_redirect_uri,
            after=grant.query_authorization_client,
        )
        grant.register_hook(
            self.validate_openid_authorization_request,
            after=grant.validate_authorization_request_payload,
        )
        grant.register_hook(set_silent, before=grant.validate_consent_request)
        grant.register_hook(
            self.validate_openid_prompt,
            after=grant.validate_consent_request,
        )
        grant.register_hook(
            self.validate_openid_interactions,
            after=grant.validate_interactions,
        )
