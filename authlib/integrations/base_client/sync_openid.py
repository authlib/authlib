import time
from collections.abc import Mapping
from typing import TYPE_CHECKING
from typing import Any
from typing import Protocol
from typing import cast

from joserfc import jwt
from joserfc.errors import InvalidKeyIdError
from joserfc.errors import JoseError
from joserfc.jwk import KeySet
from joserfc.jwk import KeySetSerialization
from joserfc.jws import JWSRegistry

from authlib.common.security import generate_token
from authlib.common.urls import add_params_to_uri
from authlib.oauth2.claims import ClaimsOption
from authlib.oauth2.claims import JWTClaims
from authlib.oidc.core import CodeIDToken
from authlib.oidc.core import ImplicitIDToken
from authlib.oidc.core import RefreshIDToken
from authlib.oidc.core import UserInfo

from .errors import InvalidIDTokenError
from .errors import InvalidUserInfoError
from .sync_app import BaseApp


class _SignedUserInfo(JWTClaims):
    """Claims of a UserInfo response returned as a signed JWT."""

    REGISTERED_CLAIMS = JWTClaims.REGISTERED_CLAIMS + [
        claim
        for claim in UserInfo.REGISTERED_CLAIMS
        if claim not in JWTClaims.REGISTERED_CLAIMS
    ]


def _get_algorithms(metadata: Mapping[str, Any], name: str) -> list[str]:
    """Return the algorithms of the name_signing_alg_values_supported
    metadata, without none.
    """
    algorithms = metadata.get(f"{name}_signing_alg_values_supported") or []
    if isinstance(algorithms, str):
        algorithms = [algorithms]

    return [alg for alg in algorithms if alg != "none"]


def _get_id_token_algorithms(metadata: Mapping[str, Any]) -> list[str]:
    """Return the algorithms accepted for the ID token signature."""
    # Per OpenID Connect Registration §2, a client receives RS256 ID tokens
    # by default.
    return _get_algorithms(metadata, "id_token") or ["RS256"]


def _get_userinfo_algorithms(metadata: Mapping[str, Any]) -> list[str] | None:
    """Return the algorithms accepted for the UserInfo response signature.

    Without metadata, the default algorithms of joserfc are accepted.
    """
    alg = metadata.get("userinfo_signed_response_alg")
    if alg and alg != "none":
        return [alg]

    return _get_algorithms(metadata, "userinfo") or None


def _is_jwt_response(resp: Any) -> bool:
    """Tell whether the response is a JWT."""
    content_type = resp.headers.get("Content-Type", "")
    return content_type.split(";")[0].strip().lower() == "application/jwt"


def _parse_json_userinfo(resp: Any, metadata: Mapping[str, Any]) -> UserInfo:
    """Return the claims of a JSON UserInfo response."""
    # Per OpenID Connect Registration §2, if userinfo_signed_response_alg is
    # specified, the response will be JWT serialized.
    if metadata.get("userinfo_signed_response_alg", "none") != "none":
        raise InvalidUserInfoError(description="The UserInfo response is not signed.")

    return UserInfo(resp.json())


def _validate_signed_userinfo(
    token: jwt.Token,
    metadata: Mapping[str, Any],
    client_id: str | None,
    leeway: int = 120,
) -> UserInfo:
    """Validate the claims of a signed UserInfo response."""
    # Per OpenID Connect Core §5.3.2, the sub Claim MUST always be returned
    # in the UserInfo Response. If signed, the UserInfo Response MUST contain
    # the Claims iss (issuer) and aud (audience) as members. The iss value
    # MUST be the OP's Issuer Identifier URL. The aud value MUST be or
    # include the RP's Client ID value.
    options: dict[str, ClaimsOption] = {
        "sub": {"essential": True},
        "iss": {"essential": True},
        "aud": {"essential": True},
    }
    if metadata.get("issuer"):
        options["iss"]["values"] = [metadata["issuer"]]

    if client_id:
        options["aud"]["values"] = [client_id]

    claims = _SignedUserInfo(token.claims, token.header, options)
    claims.validate(leeway=leeway)
    return UserInfo(claims)


def _check_userinfo_sub(userinfo: UserInfo, token: Mapping[str, Any] | None) -> None:
    """Check that the sub of the UserInfo response is the sub of the ID token.

    The ID token claims are in the userinfo key of the token returned by
    authorize_access_token. Without them, there is nothing to compare.
    """
    claims = token.get("userinfo") if token else None
    if not claims or "sub" not in claims:
        return

    # Per OpenID Connect Core §5.3.2, the sub Claim in the UserInfo Response
    # MUST be verified to exactly match the sub Claim in the ID Token; if they
    # do not match, the UserInfo Response values MUST NOT be used.
    if userinfo.get("sub") != claims["sub"]:
        raise InvalidUserInfoError(
            description="The UserInfo sub does not match the ID token sub."
        )


def _get_claims_options(
    claims_options: Mapping[str, ClaimsOption] | None, metadata: Mapping[str, Any]
) -> dict[str, ClaimsOption]:
    """Add the issuer check to the claims options, unless they check the
    issuer themselves.
    """
    options = {
        key: cast(ClaimsOption, dict(option))
        for key, option in (claims_options or {}).items()
    }
    issuer = metadata.get("issuer")
    if not issuer:
        return options

    iss = options.setdefault("iss", {})
    if not {"value", "values", "validate"} & iss.keys():
        iss["values"] = [issuer]

    return options


class _JWKSetClient(Protocol):
    """A client that keeps the JWK set of the provider."""

    jwks_refresh_interval: float
    _jwk_set_refreshed_at: float | None


def _may_refresh_jwk_set(client: _JWKSetClient) -> bool:
    """Tell if the JWK set can be fetched again for an unknown ``kid``, at
    most once per ``jwks_refresh_interval`` seconds.
    """
    now = time.monotonic()
    refreshed_at = client._jwk_set_refreshed_at
    if refreshed_at is not None and now - refreshed_at < client.jwks_refresh_interval:
        return False

    client._jwk_set_refreshed_at = now
    return True


def _prepare_id_token_validation(
    token: Mapping[str, Any],
    nonce: str | None,
    client_id: str | None,
    verify_nonce: bool,
    claims_cls: type[JWTClaims] | None,
) -> tuple[type[JWTClaims], dict[str, Any]]:
    """Build ID token validation claims class and verification params."""
    claims_params: dict[str, Any] = dict(
        nonce=nonce if verify_nonce else None,
        client_id=client_id,
    )
    if "access_token" in token:
        claims_params["access_token"] = token["access_token"]

    if claims_cls is None:
        claims_cls = CodeIDToken if "access_token" in token else ImplicitIDToken

    return claims_cls, claims_params


class OpenIDMixin:
    #: Minimum number of seconds between two fetches of the JWK set caused by
    #: an ID token or a signed UserInfo response with an unknown ``kid``.
    jwks_refresh_interval: float = 60
    _jwk_set_refreshed_at: float | None = None
    verify_nonce: bool = True

    if TYPE_CHECKING:
        # OAuth2Mixin provides them.
        client_id: str | None
        server_metadata: dict[str, Any]

        def load_server_metadata(self) -> dict[str, Any]: ...

        def _get_session(self) -> Any: ...

        def _get_requested_token(self, request: Any) -> Any: ...

    def fetch_jwk_set(self, force: bool = False) -> KeySetSerialization:
        metadata = self.load_server_metadata()
        jwk_set = metadata.get("jwks")
        if jwk_set and not force:
            return jwk_set

        uri = metadata.get("jwks_uri")
        if not uri:
            raise RuntimeError('Missing "jwks_uri" in metadata')

        with self._get_session() as session:
            resp = session.request("GET", uri, withhold_token=True)
            resp.raise_for_status()
            jwk_set = resp.json()

        self.server_metadata["jwks"] = jwk_set
        return jwk_set

    def _decode_jwt(
        self, value: str, metadata: Mapping[str, Any], algorithms: list[str] | None
    ) -> jwt.Token:
        """Decode a JWT signed with a key of the provider JWK set."""
        registry = JWSRegistry(algorithms=algorithms, strict_check_header=False)
        key_set = KeySet.import_key_set(self.fetch_jwk_set())
        try:
            return jwt.decode(value, key=key_set, registry=registry)
        except InvalidKeyIdError:
            if not metadata.get("jwks_uri") or not _may_refresh_jwk_set(self):
                raise

        key_set = KeySet.import_key_set(self.fetch_jwk_set(force=True))
        return jwt.decode(value, key=key_set, registry=registry)

    def userinfo(self, **kwargs: Any) -> UserInfo:
        """Fetch user info from ``userinfo_endpoint``.

        When the response is a signed JWT (OpenID Connect Core §5.3.2), its
        signature is verified with the provider JWK set, and its ``sub``,
        ``iss`` and ``aud`` claims are validated. When the client registered
        ``userinfo_signed_response_alg``, the response must be signed with
        this algorithm.

        The ``sub`` of the response must be the ``sub`` of the ID token
        (OpenID Connect Core §5.3.2). The ID token claims come from the token
        returned by ``authorize_access_token``.
        """
        metadata = self.load_server_metadata()
        token = kwargs.pop("token", None)
        if token is None:
            token = self._get_requested_token(kwargs.get("request"))

        app = cast(BaseApp[Any], self)
        resp = app.get(metadata["userinfo_endpoint"], token=token, **kwargs)
        resp.raise_for_status()
        if _is_jwt_response(resp):
            algorithms = _get_userinfo_algorithms(metadata)
            try:
                decoded = self._decode_jwt(resp.text, metadata, algorithms)
                userinfo = _validate_signed_userinfo(decoded, metadata, self.client_id)
            except JoseError as error:
                raise InvalidUserInfoError(
                    error.error or None, error.description
                ) from error
        else:
            userinfo = _parse_json_userinfo(resp, metadata)

        _check_userinfo_sub(userinfo, token)
        return userinfo

    def parse_id_token(
        self,
        token: Mapping[str, Any],
        nonce: str | None,
        claims_options: Mapping[str, ClaimsOption] | None = None,
        claims_cls: type[JWTClaims] | None = None,
        leeway: int = 120,
    ) -> UserInfo | None:
        """Return UserInfo after validating the token's ``id_token``.

        The expected ``nonce`` is controlled by the application. Token claims
        such as ``nonce_supported`` cannot disable its validation.
        """
        if "id_token" not in token:
            return None

        resolved_claims_cls, claims_params = _prepare_id_token_validation(
            token, nonce, self.client_id, self.verify_nonce, claims_cls
        )

        return self._validate_id_token(
            token["id_token"],
            resolved_claims_cls,
            claims_options,
            claims_params,
            leeway,
        )

    def parse_refreshed_id_token(
        self,
        token: Mapping[str, Any],
        original: Mapping[str, Any],
        claims_options: Mapping[str, ClaimsOption] | None = None,
        claims_cls: type[JWTClaims] | None = None,
        leeway: int = 120,
    ) -> UserInfo | None:
        """Return UserInfo after validating the ``id_token`` of a refresh
        token response.

        Per OpenID Connect Core §12.2, the ID token is compared with the ID
        token issued at the original authentication. Its ``iss``, ``sub`` and
        ``aud`` must be the same. Its ``auth_time`` must be the same when both
        ID tokens have one, and its ``nonce`` when it has one.

        :param token: The refresh token response.
        :param original: The claims of the ID token issued at login, such as
            the ``userinfo`` of the token returned by ``authorize_access_token``.
            Keep passing them after each refresh, not the claims of the last
            refreshed ID token.
        :param claims_options: Options for the claims validation.
        :param claims_cls: The claims class, :class:`RefreshIDToken` by default.
        :param leeway: Leeway in seconds for the time claims.
        :return: UserInfo, or ``None`` when the response has no ``id_token``.
        :raises ValueError: if ``original`` is empty.
        :raises InvalidIDTokenError: if the ID token is not valid.
        """
        if not original:
            raise ValueError("The claims of the original ID token are required.")

        if "id_token" not in token:
            return None

        claims_params = dict(client_id=self.client_id, original=original)
        if "access_token" in token:
            claims_params["access_token"] = token["access_token"]

        return self._validate_id_token(
            token["id_token"],
            claims_cls or RefreshIDToken,
            claims_options,
            claims_params,
            leeway,
        )

    def _validate_id_token(
        self,
        id_token: str,
        claims_cls: type[JWTClaims],
        claims_options: Mapping[str, ClaimsOption] | None,
        claims_params: dict[str, Any],
        leeway: int,
    ) -> UserInfo:
        """Decode and validate an ID token, and return its claims."""
        metadata = self.load_server_metadata()
        options = _get_claims_options(claims_options, metadata)
        alg_values = _get_id_token_algorithms(metadata)

        try:
            decoded = self._decode_jwt(id_token, metadata, alg_values)
            claims = claims_cls(decoded.claims, decoded.header, options, claims_params)
            claims.validate(leeway=leeway)
        except JoseError as error:
            raise InvalidIDTokenError(error.error or None, error.description) from error

        return UserInfo(claims)

    def create_logout_url(
        self,
        post_logout_redirect_uri: str | None = None,
        id_token_hint: str | None = None,
        state: str | None = None,
        **kwargs: Any,
    ) -> dict[str, Any]:
        """Generate the end session URL for RP-Initiated Logout.

        :param post_logout_redirect_uri: URI to redirect after logout.
        :param id_token_hint: ID Token previously issued to the RP.
        :param state: Opaque value for maintaining state.
        :param kwargs: Extra parameters (client_id, logout_hint, ui_locales).
        :return: dict with 'url' and 'state' keys.
        """
        metadata = self.load_server_metadata()
        end_session_endpoint = metadata.get("end_session_endpoint")

        if not end_session_endpoint:
            raise RuntimeError('Missing "end_session_endpoint" in metadata')

        params: dict[str, Any] = {}
        if id_token_hint:
            params["id_token_hint"] = id_token_hint
        if post_logout_redirect_uri:
            params["post_logout_redirect_uri"] = post_logout_redirect_uri
            if state is None:
                state = generate_token(20)
            params["state"] = state

        for key in ("client_id", "logout_hint", "ui_locales"):
            if key in kwargs:
                params[key] = kwargs[key]

        url = add_params_to_uri(end_session_endpoint, params)
        return {"url": url, "state": state}
