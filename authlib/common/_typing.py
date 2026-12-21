"""Types shared by the OAuth 1 and OAuth 2 modules."""

import sys
from typing import Any
from typing import Protocol
from typing import overload

if sys.version_info >= (3, 13):  # pragma: no cover
    from typing import TypeVar
else:  # pragma: no cover
    from typing_extensions import TypeVar

#: What the methods of a client that fetch a token return: the token, or a
#: coroutine of the token for an asynchronous client.
TokenResultT = TypeVar("TokenResultT", default=Any)
#: What the methods of a client that send a request return: the response, or a
#: coroutine of the response for an asynchronous client.
ResponseResultT = TypeVar("ResponseResultT", default=Any)


class URLObject(Protocol):
    """A URL object whose ``str()`` is the URL, such as ``httpx2.URL`` or the
    URL of Starlette."""

    @property
    def scheme(self) -> str: ...

    @property
    def path(self) -> str: ...


class Headers(Protocol):
    """The HTTP headers of a request, such as a ``dict`` or the headers of
    a web framework."""

    @overload
    def get(self, key: str, /) -> str | None: ...

    @overload
    def get(self, key: str, default: str, /) -> str: ...

    def __contains__(self, key: str, /) -> bool: ...
