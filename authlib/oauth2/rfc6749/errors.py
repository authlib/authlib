"""authlib.oauth2.rfc6749.errors.
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Implementation for OAuth 2 Error Response. A basic error has
parameters:

Error:
REQUIRED.  A single ASCII [USASCII] error code.

error_description
OPTIONAL.  Human-readable ASCII [USASCII] text providing
additional information, used to assist the client developer in
understanding the error that occurred.

error_uri
OPTIONAL.  A URI identifying a human-readable web page with
information about the error, used to provide the client
developer with additional information about the error.
Values for the "error_uri" parameter MUST conform to the
URI-reference syntax and thus MUST NOT include characters
outside the set %x21 / %x23-5B / %x5D-7E.

state
REQUIRED if a "state" parameter was present in the client
authorization request.  The exact value received from the
client.

:rfc:`6749#section-5.2`

:copyright: (c) 2017 by Hsiaoming Yang.

"""

from typing import Any

from authlib.common.security import is_secure_transport
from authlib.oauth2.base import OAuth2Error
from authlib.oauth2.base import quoted_string

__all__ = [
    "OAuth2Error",
    "ForbiddenError",
    "InsecureTransportError",
    "InvalidRequestError",
    "InvalidClientError",
    "UnauthorizedClientError",
    "InvalidGrantError",
    "UnsupportedResponseTypeError",
    "UnsupportedGrantTypeError",
    "InvalidScopeError",
    "AccessDeniedError",
    "MissingAuthorizationError",
    "UnsupportedTokenTypeError",
    "MissingCodeException",
    "MissingTokenException",
    "MissingTokenTypeException",
    "MismatchingStateException",
]


class InsecureTransportError(OAuth2Error):
    error = "insecure_transport"
    description = "OAuth 2 MUST utilize https."

    @classmethod
    def check(cls, uri: str) -> None:
        """Check and raise InsecureTransportError with the given URI."""
        if not is_secure_transport(uri):
            raise cls()


class InvalidRequestError(OAuth2Error):
    """The request is missing a required parameter, includes an
    unsupported parameter value (other than grant type),
    repeats a parameter, includes multiple credentials,
    utilizes more than one mechanism for authenticating the
    client, or is otherwise malformed.

    :rfc:`6749#section-5.2`
    """

    error = "invalid_request"


class InvalidClientError(OAuth2Error):
    """Client authentication failed (e.g., unknown client, no
    client authentication included, or unsupported
    authentication method).  The authorization server MAY
    return an HTTP 401 (Unauthorized) status code to indicate
    which HTTP authentication schemes are supported.  If the
    client attempted to authenticate via the "Authorization"
    request header field, the authorization server MUST
    respond with an HTTP 401 (Unauthorized) status code and
    include the "WWW-Authenticate" response header field
    matching the authentication scheme used by the client.

    :rfc:`6749#section-5.2`
    """

    error = "invalid_client"
    status_code = 400

    def get_headers(self) -> list[tuple[str, str]]:
        headers = super().get_headers()
        if self.status_code == 401:
            error_description = quoted_string(self.get_error_description())
            extras = [
                f'error="{self.error}"',
                f"error_description={error_description}",
            ]
            headers.append(("WWW-Authenticate", "Basic " + ", ".join(extras)))
        return headers


class InvalidGrantError(OAuth2Error):
    """The provided authorization grant (e.g., authorization
    code, resource owner credentials) or refresh token is
    invalid, expired, revoked, does not match the redirection
    URI used in the authorization request, or was issued to
    another client.

    :rfc:`6749#section-5.2`
    """

    error = "invalid_grant"


class UnauthorizedClientError(OAuth2Error):
    """The authenticated client is not authorized to use this
    authorization grant type.

    :rfc:`6749#section-5.2`
    """

    error = "unauthorized_client"


class UnsupportedResponseTypeError(OAuth2Error):
    """The authorization server does not support obtaining
    an access token using this method.
    """

    error = "unsupported_response_type"

    def __init__(self, response_type: str, *args: Any, **kwargs: Any):
        super().__init__(*args, **kwargs)
        self.response_type = response_type

    def get_error_description(self) -> str:
        return f"response_type={self.response_type} is not supported"


class UnsupportedGrantTypeError(OAuth2Error):
    """The authorization grant type is not supported by the
    authorization server.

    :rfc:`6749#section-5.2`
    """

    error = "unsupported_grant_type"

    def __init__(self, grant_type: str | None):
        super().__init__()
        self.grant_type = grant_type

    def get_error_description(self) -> str:
        return f"grant_type={self.grant_type} is not supported"


class InvalidScopeError(OAuth2Error):
    """The requested scope is invalid, unknown, malformed, or
    exceeds the scope granted by the resource owner.

    :rfc:`6749#section-5.2`
    """

    error = "invalid_scope"
    description = "The requested scope is invalid, unknown, or malformed."


class AccessDeniedError(OAuth2Error):
    """The resource owner or authorization server denied the request.

    Used in authorization endpoint for "code" and "implicit". Defined in
    :rfc:`6749#section-4.1.2.1`.
    """

    error = "access_denied"
    description = "The resource owner or authorization server denied the request"


# -- below are extended errors -- #


class ForbiddenError(OAuth2Error):
    status_code = 401

    def __init__(
        self,
        auth_type: str | None = None,
        realm: str | None = None,
        description: str | None = None,
        status_code: int | None = None,
    ):
        super().__init__(description=description, status_code=status_code)
        self.auth_type = auth_type
        self.realm = realm

    def get_extras(self) -> list[str]:
        return []

    def get_headers(self) -> list[tuple[str, str]]:
        headers = super().get_headers()
        if not self.auth_type:
            return headers

        extras = self.get_extras()
        if self.realm:
            extras.append(f"realm={quoted_string(self.realm)}")

        extras.append(f'error="{self.error}"')
        error_description = quoted_string(self.description)
        extras.append(f"error_description={error_description}")
        headers.append(("WWW-Authenticate", f"{self.auth_type} " + ", ".join(extras)))
        return headers


class MissingAuthorizationError(ForbiddenError):
    """The request has no authentication information.

    Per :rfc:`6750#section-3.1`, the response has no error code. It only has a
    ``WWW-Authenticate`` header with the expected authentication scheme.
    """

    error = "missing_authorization"
    description = "Missing 'Authorization' in headers."

    def __init__(self, auth_type: str | None = "Bearer", realm: str | None = None):
        super().__init__(auth_type or "Bearer", realm)

    def get_body(self) -> list[tuple[str, Any]]:
        return []

    def get_headers(self) -> list[tuple[str, str]]:
        headers = OAuth2Error.get_headers(self)
        challenge = self.auth_type or "Bearer"
        if challenge.lower() == "bearer":
            challenge = "Bearer"
        if self.realm:
            challenge += f" realm={quoted_string(self.realm)}"
        headers.append(("WWW-Authenticate", challenge))
        return headers


class UnsupportedTokenTypeError(OAuth2Error):
    """The authorization server does not support the revocation of the
    presented token type.

    :rfc:`7009#section-2.2.1`
    """

    error = "unsupported_token_type"


# -- exceptions for clients -- #


class MissingCodeException(OAuth2Error):
    error = "missing_code"
    description = "Missing 'code' in response."


class MissingTokenException(OAuth2Error):
    error = "missing_token"
    description = "Missing 'access_token' in response."


class MissingTokenTypeException(OAuth2Error):
    error = "missing_token_type"
    description = "Missing 'token_type' in response."


class MismatchingStateException(OAuth2Error):
    error = "mismatching_state"
    description = "CSRF Warning! State not equal in request and response."
