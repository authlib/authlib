"""Types shared by the OAuth 1 and OAuth 2 modules."""

from typing import Protocol


class Headers(Protocol):
    """The HTTP headers of a request, such as a ``dict`` or the headers of
    a web framework."""

    def get(self, key: str, /) -> str | None: ...

    def __contains__(self, key: str, /) -> bool: ...
