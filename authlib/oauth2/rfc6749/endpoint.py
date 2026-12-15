"""
authlib.oauth2.rfc6749.endpoint
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Base class for OAuth2 endpoints.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING
from typing import Any
from typing import Generic
from typing import Protocol

from ._typevars import ClientT
from ._typevars import UserT

if TYPE_CHECKING:
    from .authorization_server import AuthorizationServer
    from .requests import OAuth2Request
    from .responses import OAuth2Response


class _ServerEndpoint(Protocol[ClientT, UserT]):
    """What the authorization server needs from a registered endpoint.
    :class:`Endpoint` and endpoints that do not inherit from it, such as
    the client registration endpoint, provide it."""

    server: AuthorizationServer[ClientT, UserT]

    @property
    def ENDPOINT_NAME(self) -> str | None: ...

    def create_endpoint_request(self, request: Any) -> Any: ...

    def __call__(self, request: Any) -> OAuth2Response | None: ...


@dataclass
class EndpointRequest(Generic[ClientT, UserT]):
    """Base class for validated endpoint requests.

    This object is returned by :meth:`Endpoint.validate_request` and contains
    all validated information from the endpoint request. Subclasses add
    endpoint-specific fields.
    """

    request: OAuth2Request[ClientT, UserT]
    client: ClientT | None = None


class Endpoint(Generic[ClientT, UserT]):
    """Base class for OAuth2 endpoints.

    Supports two modes of operation:

    **Automatic mode** (non-interactive endpoints):
        Call ``server.create_endpoint_response(name)`` which validates the request
        and creates the response in one step.

    **Interactive mode** (endpoints requiring user confirmation):
        1. Call ``server.validate_endpoint_request(name)`` to get a validated request
        2. Handle user interaction (e.g., show confirmation page)
        3. Call ``server.create_endpoint_response(name, validated_request)`` to complete

    Subclasses must implement :meth:`validate_request` and :meth:`create_response`.
    """

    #: Endpoint name used for registration
    ENDPOINT_NAME: str | None = None

    #: The authorization server, set when the endpoint is registered.
    server: AuthorizationServer[ClientT, UserT]

    def __init__(self, server: AuthorizationServer[ClientT, UserT] | None = None):
        if server is not None:
            self.server = server

    def create_endpoint_request(self, request: Any) -> OAuth2Request[ClientT, UserT]:
        """Convert framework request to OAuth2Request."""
        return self.server.create_oauth2_request(request)

    def validate_request(
        self, request: OAuth2Request[ClientT, UserT]
    ) -> EndpointRequest[ClientT, UserT]:
        """Validate the request and return a validated request object.

        :param request: The OAuth2Request to validate
        :returns: EndpointRequest with validated data
        :raises OAuth2Error: If validation fails
        """
        raise NotImplementedError()

    def create_response(
        self, validated_request: EndpointRequest[ClientT, UserT]
    ) -> OAuth2Response | None:
        """Create the HTTP response from a validated request.

        :param validated_request: The validated EndpointRequest
        :returns: an :class:`~authlib.oauth2.rfc6749.OAuth2Response`, or None if
            the application should provide its own response
        """
        raise NotImplementedError()

    def create_endpoint_response(
        self, request: OAuth2Request[ClientT, UserT]
    ) -> OAuth2Response | None:
        """Validate and respond in one step (non-interactive mode).

        :param request: The OAuth2Request to process
        :returns: an :class:`~authlib.oauth2.rfc6749.OAuth2Response`, or None
        """
        validated = self.validate_request(request)
        return self.create_response(validated)

    def __call__(self, request: OAuth2Request[ClientT, UserT]) -> OAuth2Response | None:
        return self.create_endpoint_response(request)
