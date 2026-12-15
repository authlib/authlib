import copy
from collections.abc import Mapping
from typing import Any
from typing import ClassVar

from joserfc.errors import InvalidClaimError
from joserfc.errors import JoseError
from joserfc.jwk import KeySet

from authlib.common.urls import is_valid_url
from authlib.common.urls import urlparse
from authlib.oauth2.claims import BaseClaims
from authlib.oauth2.claims import ClaimsOption
from authlib.oauth2.claims import _ClaimType

from ..rfc6749 import scope_to_list

_DEFAULT_VALUE_ERROR = (
    "The server does not support '{}', the default value of the omitted '{}'."
)

# Per RFC 7591 §2, the default values of omitted metadata.
_DEFAULT_VALUES: dict[str, Any] = {
    "token_endpoint_auth_method": "client_secret_basic",
    "grant_types": ["authorization_code"],
    "response_types": ["code"],
}

_AUTH_METHODS_WITHOUT_SECRET = {
    "none",
    "private_key_jwt",
    "tls_client_auth",
    "self_signed_tls_client_auth",
}


class ClientMetadataClaims(BaseClaims):
    # https://tools.ietf.org/html/rfc7591#section-2
    REGISTERED_CLAIMS: ClassVar[list[str]] = [
        "redirect_uris",
        "token_endpoint_auth_method",
        "grant_types",
        "response_types",
        "client_name",
        "client_uri",
        "logo_uri",
        "scope",
        "contacts",
        "tos_uri",
        "policy_uri",
        "jwks_uri",
        "jwks",
        "software_id",
        "software_version",
    ]
    CLAIM_TYPES: dict[str, _ClaimType] = {
        "redirect_uris": [str],
        "token_endpoint_auth_method": str,
        "grant_types": [str],
        "response_types": [str],
        "client_name": str,
        "client_uri": str,
        "logo_uri": str,
        "scope": str,
        "contacts": [str],
        "tos_uri": str,
        "policy_uri": str,
        "jwks_uri": str,
        "jwks": dict,
        "software_id": str,
        "software_version": str,
    }

    def validate(self, now: int | None = None, leeway: int = 0) -> None:
        super().validate(now, leeway)
        omitted = {key for key in _DEFAULT_VALUES if key not in self}
        self.validate_redirect_uris()
        self.validate_token_endpoint_auth_method()
        self.validate_grant_types()
        self.validate_response_types()
        self.validate_client_name()
        self.validate_client_uri()
        self.validate_logo_uri()
        self.validate_scope()
        self.validate_contacts()
        self.validate_tos_uri()
        self.validate_policy_uri()
        self.validate_jwks_uri()
        self.validate_jwks()
        self.validate_software_id()
        self.validate_software_version()
        self._validate_default_values(omitted)

    def validate_redirect_uris(self) -> None:
        """Array of redirection URI strings for use in redirect-based flows
        such as the authorization code and implicit flows.  As required by
        Section 2 of OAuth 2.0 [RFC6749], clients using flows with
        redirection MUST register their redirection URI values.
        Authorization servers that support dynamic registration for
        redirect-based flows MUST implement support for this metadata
        value.
        """
        uris = self.get("redirect_uris")
        if not uris:
            return

        for uri in uris:
            # Per RFC 8252 §7.1, a native app can use a private-use URI scheme
            # without a host, like "com.example.app:/oauth2redirect". Per RFC
            # 8252 §8.4, "any private-use URI scheme that doesn't contain a
            # period character (".") SHOULD be rejected."
            try:
                scheme = urlparse.urlparse(uri).scheme
            except ValueError:
                raise InvalidClaimError("redirect_uris") from None

            host_required = "." not in scheme
            if not is_valid_url(
                uri, fragments_allowed=False, host_required=host_required
            ):
                raise InvalidClaimError("redirect_uris")

    def validate_token_endpoint_auth_method(self) -> None:
        """String indicator of the requested authentication method for the
        token endpoint.
        """
        # If unspecified or omitted, the default is "client_secret_basic"
        if "token_endpoint_auth_method" not in self:
            self["token_endpoint_auth_method"] = "client_secret_basic"

    def validate_grant_types(self) -> None:
        """Array of OAuth 2.0 grant type strings that the client can use at
        the token endpoint.
        """

    def validate_response_types(self) -> None:
        """Array of the OAuth 2.0 response type strings that the client can
        use at the authorization endpoint.

        Per RFC 7591 §2.1, a ``code`` response type needs the
        ``authorization_code`` grant type, and a ``token`` response type needs
        the ``implicit`` grant type. The check only runs when the client sends
        both ``grant_types`` and ``response_types``.
        """
        _validate_response_type_grants(
            self, {"code": "authorization_code", "token": "implicit"}
        )

    def validate_client_name(self) -> None:
        """Human-readable string name of the client to be presented to the
        end-user during authorization.  If omitted, the authorization
        server MAY display the raw "client_id" value to the end-user
        instead.  It is RECOMMENDED that clients always send this field.
        The value of this field MAY be internationalized, as described in
        Section 2.2.
        """

    def validate_client_uri(self) -> None:
        """URL string of a web page providing information about the client.
        If present, the server SHOULD display this URL to the end-user in
        a clickable fashion.  It is RECOMMENDED that clients always send
        this field.  The value of this field MUST point to a valid web
        page.  The value of this field MAY be internationalized, as
        described in Section 2.2.
        """
        self._validate_web_uri("client_uri")

    def validate_logo_uri(self) -> None:
        """URL string that references a logo for the client.  If present, the
        server SHOULD display this image to the end-user during approval.
        The value of this field MUST point to a valid image file.  The
        value of this field MAY be internationalized, as described in
        Section 2.2.
        """
        self._validate_web_uri("logo_uri")

    def validate_scope(self) -> None:
        """String containing a space-separated list of scope values (as
        described in Section 3.3 of OAuth 2.0 [RFC6749]) that the client
        can use when requesting access tokens.  The semantics of values in
        this list are service specific.  If omitted, an authorization
        server MAY register a client with a default set of scopes.
        """

    def validate_contacts(self) -> None:
        """Array of strings representing ways to contact people responsible
        for this client, typically email addresses.  The authorization
        server MAY make these contact addresses available to end-users for
        support requests for the client.  See Section 6 for information on
        Privacy Considerations.
        """

    def validate_tos_uri(self) -> None:
        """URL string that points to a human-readable terms of service
        document for the client that describes a contractual relationship
        between the end-user and the client that the end-user accepts when
        authorizing the client.  The authorization server SHOULD display
        this URL to the end-user if it is provided.  The value of this
        field MUST point to a valid web page.  The value of this field MAY
        be internationalized, as described in Section 2.2.
        """
        self._validate_web_uri("tos_uri")

    def validate_policy_uri(self) -> None:
        """URL string that points to a human-readable privacy policy document
        that describes how the deployment organization collects, uses,
        retains, and discloses personal data.  The authorization server
        SHOULD display this URL to the end-user if it is provided.  The
        value of this field MUST point to a valid web page.  The value of
        this field MAY be internationalized, as described in Section 2.2.
        """
        self._validate_web_uri("policy_uri")

    def validate_jwks_uri(self) -> None:
        """URL string referencing the client's JSON Web Key (JWK) Set
        [RFC7517] document, which contains the client's public keys.  The
        value of this field MUST point to a valid JWK Set document.  These
        keys can be used by higher-level protocols that use signing or
        encryption.  For instance, these keys might be used by some
        applications for validating signed requests made to the token
        endpoint when using JWTs for client authentication [RFC7523].  Use
        of this parameter is preferred over the "jwks" parameter, as it
        allows for easier key rotation.  The "jwks_uri" and "jwks"
        parameters MUST NOT both be present in the same request or
        response.
        """
        # TODO: use real HTTP library
        self._validate_uri("jwks_uri")

    def validate_jwks(self) -> None:
        """Client's JSON Web Key Set [RFC7517] document value, which contains
        the client's public keys.  The value of this field MUST be a JSON
        object containing a valid JWK Set.  These keys can be used by
        higher-level protocols that use signing or encryption.  This
        parameter is intended to be used by clients that cannot use the
        "jwks_uri" parameter, such as native clients that cannot host
        public URLs.  The "jwks_uri" and "jwks" parameters MUST NOT both
        be present in the same request or response.
        """
        if "jwks" not in self:
            return

        if "jwks_uri" in self:
            #  The "jwks_uri" and "jwks" parameters MUST NOT both  be present
            raise InvalidClaimError("jwks")

        # Per RFC 7591 §2, jwks contains the public keys of the client.
        # Per RFC 7518 §6.2.2.1 and §6.3.2.1, and RFC 8037 §2, asymmetric
        # private keys have a "d" member.
        jwks = self["jwks"]
        keys = jwks.get("keys") if isinstance(jwks, dict) else None
        if isinstance(keys, list) and any(
            isinstance(key, dict) and "d" in key for key in keys
        ):
            raise InvalidClaimError("jwks")

        try:
            key_set = KeySet.import_key_set(jwks)
        except (JoseError, ValueError, KeyError, TypeError) as exc:
            raise InvalidClaimError("jwks") from exc

        # Symmetric keys are private keys.
        if any(key.is_private for key in key_set):
            raise InvalidClaimError("jwks")

    def validate_software_id(self) -> None:
        """A unique identifier string (e.g., a Universally Unique Identifier
        (UUID)) assigned by the client developer or software publisher
        used by registration endpoints to identify the client software to
        be dynamically registered.  Unlike "client_id", which is issued by
        the authorization server and SHOULD vary between instances, the
        "software_id" SHOULD remain the same for all instances of the
        client software.  The "software_id" SHOULD remain the same across
        multiple updates or versions of the same piece of software.  The
        value of this field is not intended to be human readable and is
        usually opaque to the client and authorization server.
        """

    def validate_software_version(self) -> None:
        """A version identifier string for the client software identified by
        "software_id".  The value of the "software_version" SHOULD change
        on any update to the client software identified by the same
        "software_id".  The value of this field is intended to be compared
        using string equality matching and no other comparison semantics
        are defined by this specification.  The value of this field is
        outside the scope of this specification, but it is not intended to
        be human readable and is usually opaque to the client and
        authorization server.  The definition of what constitutes an
        update to client software that would trigger a change to this
        value is specific to the software itself and is outside the scope
        of this specification.
        """

    def _validate_default_values(self, omitted: set[str]) -> None:
        """Check the default values of the omitted metadata against the
        metadata of the server. A value that a validate method set in place of
        the default is not checked."""
        for key, default in _DEFAULT_VALUES.items():
            if key not in omitted or self.get(key, default) != default:
                continue

            # Per RFC 7591 §2.1, "code" goes with the "authorization_code"
            # grant type.
            if key == "grant_types" and not _uses_code(self):
                continue

            if key == "response_types" and not _uses_authorization_code(self):
                continue

            self._validate_default_value(key, default)

    def _validate_default_value(self, key: str, value: Any) -> None:
        """Check the default value of the key with its claims options."""
        value = copy.copy(value)
        text = " ".join(value) if isinstance(value, list) else value
        error = InvalidClaimError(key, _DEFAULT_VALUE_ERROR.format(text, key))
        option = self.options.get(key)
        if option:
            try:
                self.registry_cls(**{key: option}).check_value(key, value)
            except InvalidClaimError:
                raise error from None

        validate = self._validate_hooks.get(key)
        if validate and not validate(self, copy.copy(value)):
            raise error

    def _validate_uri(self, key: str, uri: str | None = None) -> None:
        if uri is None:
            uri = self.get(key)

        if uri and not is_valid_url(uri, fragments_allowed=False):
            raise InvalidClaimError(key)

    def _validate_web_uri(self, key: str) -> None:
        # Per RFC 7591 §2, the value MUST point to a valid web page or image file.
        self._validate_uri(key)
        uri = self.get(key)
        if uri and urlparse.urlparse(uri).scheme not in ("http", "https"):
            raise InvalidClaimError(key)

    @classmethod
    def needs_client_secret(cls, client_metadata: Mapping[str, Any]) -> bool:
        """Tell whether the ``token_endpoint_auth_method`` of a client uses a
        ``client_secret``. Unknown methods are considered to use one.
        """
        # Per RFC 7591 §2, the default method is client_secret_basic.
        method = client_metadata.get(
            "token_endpoint_auth_method", "client_secret_basic"
        )
        return method not in _AUTH_METHODS_WITHOUT_SECRET

    @classmethod
    def get_claims_options(cls, metadata: Mapping[str, Any]) -> dict[str, ClaimsOption]:
        """Generate claims options validation from Authorization Server metadata."""
        scopes_supported = metadata.get("scopes_supported")
        response_types_supported = metadata.get("response_types_supported")
        grant_types_supported = metadata.get("grant_types_supported")
        auth_methods_supported = metadata.get("token_endpoint_auth_methods_supported")
        options: dict[str, ClaimsOption] = {}
        if scopes_supported is not None:
            scopes_supported = set(scopes_supported)

            def _validate_scope(claims: BaseClaims, value: Any) -> bool:
                if not value:
                    return True

                scopes = set(scope_to_list(value))
                return scopes_supported.issuperset(scopes)

            options["scope"] = {"validate": _validate_scope}

        if response_types_supported is not None:
            supported_response_types = [
                set(items.split()) for items in response_types_supported
            ]

            def _validate_response_types(claims: BaseClaims, value: Any) -> bool:
                # If omitted, the default is that the client will use only the "code"
                # response type.
                # Per RFC 7591 §2.1, "code" goes with the "authorization_code"
                # grant type.
                if value:
                    response_types = [set(items.split()) for items in value]
                elif _uses_authorization_code(claims):
                    response_types = [{"code"}]
                else:
                    response_types = []

                return all(
                    response_type in supported_response_types
                    for response_type in response_types
                )

            options["response_types"] = {"validate": _validate_response_types}

        if grant_types_supported is not None:
            grant_types_supported = set(grant_types_supported)

            def _validate_grant_types(claims: BaseClaims, value: Any) -> bool:
                # If omitted, the default behavior is that the client will use only
                # the "authorization_code" Grant Type.
                # Per RFC 7591 §2.1, "code" goes with the "authorization_code"
                # grant type.
                if value:
                    grant_types = set(value)
                elif _uses_code(claims):
                    grant_types = {"authorization_code"}
                else:
                    grant_types = set()

                return grant_types_supported.issuperset(grant_types)

            options["grant_types"] = {"validate": _validate_grant_types}

        if auth_methods_supported is not None:
            options["token_endpoint_auth_method"] = {"values": auth_methods_supported}

        return options


def _uses_code(claims: Mapping[str, Any]) -> bool:
    """Tell whether the response types of the client, or their default value,
    have the code response type."""
    response_types = claims.get("response_types")
    if not response_types:
        return _uses_authorization_code(claims)

    return any("code" in response_type.split() for response_type in response_types)


def _uses_authorization_code(claims: Mapping[str, Any]) -> bool:
    """Tell whether the grant types of the client, or their default value,
    have the authorization_code grant type."""
    grant_types = claims.get("grant_types") or ["authorization_code"]
    return "authorization_code" in grant_types


def _validate_response_type_grants(
    claims: Mapping[str, Any], grant_types_by_word: Mapping[str, str]
) -> None:
    """Refuse a response type when grant_types lacks the grant type of one of
    its words, as given by grant_types_by_word."""
    grant_types = claims.get("grant_types")
    response_types = claims.get("response_types")
    if grant_types is None or response_types is None:
        return

    for response_type in response_types:
        for word in response_type.split():
            required = grant_types_by_word.get(word)
            if required and required not in grant_types:
                raise InvalidClaimError(
                    "response_types",
                    f"The '{response_type}' response type needs the "
                    f"'{required}' grant type.",
                )
