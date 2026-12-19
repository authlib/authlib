"""Errors of the back-channel logout notifications."""


class BackchannelLogoutError(Exception):
    """A client could not be notified of a logout.

    The original error is available as ``__cause__``.

    :param client: The client that was not notified.
    """

    def __init__(self, client):
        super().__init__(client)
        self.client = client

    def __str__(self):
        return f"The client {self.client.get_client_id()} was not notified"


class LogoutTokenError(BackchannelLogoutError):
    """The logout token of a client could not be created. It was not sent.

    :param client: The client that was not notified.
    """

    def __str__(self):
        client_id = self.client.get_client_id()
        return f"Cannot create the logout token of client {client_id}"


class LogoutDeliveryError(BackchannelLogoutError):
    """The logout token of a client could not be delivered.

    :param client: The client that was not notified.
    :param uri: The back-channel logout URI of the client.
    """

    def __init__(self, client, uri: str):
        super().__init__(client)
        self.args = (client, uri)
        self.uri = uri

    def __str__(self):
        client_id = self.client.get_client_id()
        return f"Cannot deliver the logout token of client {client_id} to {self.uri}"
