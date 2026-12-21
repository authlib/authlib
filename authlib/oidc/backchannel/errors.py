"""Errors of the back-channel logout notifications."""

from typing import Any

from authlib.oauth2.rfc6749 import ClientMixin


class BackchannelLogoutError(Exception):
    """A client could not be notified of a logout.

    The original error is available as ``__cause__``.

    :param client: The client that was not notified.
    """

    def __init__(self, client: ClientMixin):
        super().__init__(client)
        #: The client model of the application.
        self.client: Any = client

    def __str__(self) -> str:
        return f"The client {self.client.get_client_id()} was not notified"


class LogoutTokenError(BackchannelLogoutError):
    """The logout token of a client could not be created. It was not sent.

    :param client: The client that was not notified.
    """

    def __str__(self) -> str:
        client_id = self.client.get_client_id()
        return f"Cannot create the logout token of client {client_id}"


class LogoutDeliveryError(BackchannelLogoutError):
    """The logout token of a client could not be delivered.

    :param client: The client that was not notified.
    :param uri: The back-channel logout URI of the client.
    """

    def __init__(self, client: ClientMixin, uri: str):
        super().__init__(client)
        self.args = (client, uri)
        self.uri = uri

    def __str__(self) -> str:
        client_id = self.client.get_client_id()
        return f"Cannot deliver the logout token of client {client_id} to {self.uri}"
