"""authlib.rfc6750.errors.
~~~~~~~~~~~~~~~~~~~~~~

OAuth Extensions Error Registration. When a request fails,
the resource server responds using the appropriate HTTP
status code and includes one of the following error codes
in the response.

:rfc:`6750#section-6.2`

:copyright: (c) 2017 by Hsiaoming Yang.
"""

from typing import Any

from ..base import OAuth2Error
from ..base import invalid_error_characters
from ..base import quoted_string

__all__ = ["InvalidTokenError", "InsufficientScopeError"]


class _BearerError(OAuth2Error):
    """An error of a protected resource request. The response has a Bearer
    challenge in its WWW-Authenticate header."""

    def __init__(
        self,
        description: str | None = None,
        uri: str | None = None,
        status_code: int | None = None,
        state: str | None = None,
        realm: str | None = None,
        extra_attributes: dict[str, Any] | None = None,
        token_type: str = "Bearer",
    ):
        super().__init__(description, uri, status_code, state)
        self.realm = realm
        self.token_type = token_type
        self.extra_attributes: dict[str, Any] = extra_attributes or {}

    def get_headers(self) -> list[tuple[str, str]]:
        """If the protected resource request does not include authentication
        credentials or does not contain an access token that enables access
        to the protected resource, the resource server MUST include the HTTP
        "WWW-Authenticate" response header field; it MAY include it in
        response to other conditions as well.

        :rfc:`6750#section-3`
        """
        headers = super().get_headers()

        extras = []
        if self.realm:
            extras.append(f"realm={quoted_string(self.realm)}")

        for key, value in self.extra_attributes.items():
            extras.append(f"{key}={quoted_string(value)}")

        extras.append(f'error="{self.error}"')
        error_description = quoted_string(self.get_error_description())
        extras.append(f"error_description={error_description}")
        # Per RFC 6750 §3, the "error_uri" attribute MUST NOT include characters
        # outside the set %x21 / %x23-5B / %x5D-7E.
        if self.uri and " " not in self.uri and not invalid_error_characters(self.uri):
            extras.append(f'error_uri="{self.uri}"')

        headers.append(("WWW-Authenticate", f"{self.token_type} " + ", ".join(extras)))
        return headers


class InvalidTokenError(_BearerError):
    """The access token provided is expired, revoked, malformed, or
    invalid for other reasons. The resource SHOULD respond with
    the HTTP 401 (Unauthorized) status code.  The client MAY
    request a new access token and retry the protected resource
    request.

    :rfc:`6750#section-3.1`
    """

    error = "invalid_token"
    description = (
        "The access token provided is expired, revoked, malformed, "
        "or invalid for other reasons."
    )
    status_code = 401


class InsufficientScopeError(_BearerError):
    """The request requires higher privileges than provided by the
    access token. The resource server SHOULD respond with the HTTP
    403 (Forbidden) status code and MAY include the "scope"
    attribute with the scope necessary to access the protected
    resource.

    :rfc:`6750#section-3.1`
    """

    error = "insufficient_scope"
    description = (
        "The request requires higher privileges than provided by the access token."
    )
    status_code = 403
