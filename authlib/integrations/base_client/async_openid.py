from collections.abc import Callable
from collections.abc import Mapping
from typing import TYPE_CHECKING
from typing import Any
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

from .async_app import _get_requested_token
from .errors import InvalidIDTokenError
from .errors import InvalidUserInfoError
from .sync_app import BaseApp
from .sync_openid import _check_userinfo_sub
from .sync_openid import _get_claims_options
from .sync_openid import _get_id_token_algorithms
from .sync_openid import _get_userinfo_algorithms
from .sync_openid import _is_jwt_response
from .sync_openid import _may_refresh_jwk_set
from .sync_openid import _parse_json_userinfo
from .sync_openid import _validate_signed_userinfo

__all__ = ["AsyncOpenIDMixin"]


class AsyncOpenIDMixin:
    #: Minimum number of seconds between two fetches of the JWK set caused by
    #: an ID token or a signed UserInfo response with an unknown ``kid``.
    jwks_refresh_interval: float = 60
    _jwk_set_refreshed_at: float | None = None

    if TYPE_CHECKING:
        # AsyncOAuth2Mixin provides them.
        client_id: str | None
        server_metadata: dict[str, Any]
        _fetch_token: Callable[..., Any] | None

        async def load_server_metadata(self) -> dict[str, Any]: ...

        def _get_session(self) -> Any: ...

    async def fetch_jwk_set(self, force: bool = False) -> KeySetSerialization:
        metadata = await self.load_server_metadata()
        jwk_set = metadata.get("jwks")
        if jwk_set and not force:
            return jwk_set

        uri = metadata.get("jwks_uri")
        if not uri:
            raise RuntimeError('Missing "jwks_uri" in metadata')

        async with self._get_session() as client:
            resp = await client.request("GET", uri, withhold_token=True)
            resp.raise_for_status()
            jwk_set = resp.json()

        self.server_metadata["jwks"] = jwk_set
        return jwk_set

    async def _decode_jwt(
        self, value: str, metadata: Mapping[str, Any], algorithms: list[str] | None
    ) -> jwt.Token:
        """Decode a JWT signed with a key of the provider JWK set."""
        registry = JWSRegistry(algorithms=algorithms, strict_check_header=False)
        key_set = KeySet.import_key_set(await self.fetch_jwk_set())
        try:
            return jwt.decode(value, key=key_set, registry=registry)
        except InvalidKeyIdError:
            if not metadata.get("jwks_uri") or not _may_refresh_jwk_set(self):
                raise

        key_set = KeySet.import_key_set(await self.fetch_jwk_set(force=True))
        return jwt.decode(value, key=key_set, registry=registry)

    async def userinfo(self, **kwargs: Any) -> UserInfo:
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
        metadata = await self.load_server_metadata()
        token = kwargs.pop("token", None)
        if token is None:
            token = await _get_requested_token(self, kwargs.get("request"))

        app = cast(BaseApp[Any], self)
        resp = await app.get(metadata["userinfo_endpoint"], token=token, **kwargs)
        resp.raise_for_status()
        if _is_jwt_response(resp):
            algorithms = _get_userinfo_algorithms(metadata)
            try:
                decoded = await self._decode_jwt(resp.text, metadata, algorithms)
                userinfo = _validate_signed_userinfo(decoded, metadata, self.client_id)
            except JoseError as error:
                raise InvalidUserInfoError(
                    error.error or None, error.description
                ) from error
        else:
            userinfo = _parse_json_userinfo(resp, metadata)

        _check_userinfo_sub(userinfo, token)
        return userinfo

    async def parse_id_token(
        self,
        token: Mapping[str, Any],
        nonce: str | None,
        claims_options: Mapping[str, ClaimsOption] | None = None,
        claims_cls: type[JWTClaims] | None = None,
        leeway: int = 120,
    ) -> UserInfo | None:
        """Return an instance of UserInfo from token's ``id_token``."""
        if "id_token" not in token:
            return None

        claims_params: dict[str, Any] = dict(
            nonce=nonce,
            client_id=self.client_id,
        )
        if "access_token" in token:
            claims_params["access_token"] = token["access_token"]

        if claims_cls is None:
            claims_cls = CodeIDToken if "access_token" in token else ImplicitIDToken

        return await self._validate_id_token(
            token["id_token"], claims_cls, claims_options, claims_params, leeway
        )

    async def parse_refreshed_id_token(
        self,
        token: Mapping[str, Any],
        original: Mapping[str, Any],
        claims_options: Mapping[str, ClaimsOption] | None = None,
        claims_cls: type[JWTClaims] | None = None,
        leeway: int = 120,
    ) -> UserInfo | None:
        """Return UserInfo after validating the ``id_token`` of a refresh
        token response. See the sync version for the details.
        """
        if not original:
            raise ValueError("The claims of the original ID token are required.")

        if "id_token" not in token:
            return None

        claims_params = dict(client_id=self.client_id, original=original)
        if "access_token" in token:
            claims_params["access_token"] = token["access_token"]

        return await self._validate_id_token(
            token["id_token"],
            claims_cls or RefreshIDToken,
            claims_options,
            claims_params,
            leeway,
        )

    async def _validate_id_token(
        self,
        id_token: str,
        claims_cls: type[JWTClaims],
        claims_options: Mapping[str, ClaimsOption] | None,
        claims_params: dict[str, Any],
        leeway: int,
    ) -> UserInfo:
        """Decode and validate an ID token, and return its claims."""
        metadata = await self.load_server_metadata()
        options = _get_claims_options(claims_options, metadata)
        alg_values = _get_id_token_algorithms(metadata)

        try:
            decoded = await self._decode_jwt(id_token, metadata, alg_values)
            claims = claims_cls(decoded.claims, decoded.header, options, claims_params)
            claims.validate(leeway=leeway)
        except JoseError as error:
            raise InvalidIDTokenError(error.error or None, error.description) from error

        return UserInfo(claims)

    async def create_logout_url(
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
        metadata = await self.load_server_metadata()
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
