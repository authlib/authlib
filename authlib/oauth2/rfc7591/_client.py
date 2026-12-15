"""The registered client.

:class:`~authlib.oauth2.rfc6749.ClientMixin` has no registration metadata.
:class:`RegisteredClient` is a client with this metadata.
"""

from collections.abc import Mapping
from typing import Any
from typing import Protocol
from typing import cast


class RegisteredClient(Protocol):
    """A client with the data of its registration (RFC 7591 §3.2.1)."""

    @property
    def client_info(self) -> Mapping[str, Any]:
        """The ``client_id`` and the other data that the server issued."""
        ...

    @property
    def client_metadata(self) -> Mapping[str, Any]:
        """The metadata of the client, such as ``redirect_uris``."""
        ...


def get_client_metadata(client: object) -> Mapping[str, Any]:
    """Return the ``client_metadata`` attribute of a client."""
    return cast(RegisteredClient, client).client_metadata
