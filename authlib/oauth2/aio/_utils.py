"""Helpers shared by the asynchronous OAuth 2.0 server classes."""

import inspect
from collections.abc import Callable
from collections.abc import Container
from typing import Any
from typing import TypeVar

from authlib.deprecate import accepts_argument

_T = TypeVar("_T")


async def maybe_await(value: Any) -> Any:
    """Await a value when it is awaitable, otherwise return it unchanged.

    This lets the asynchronous server call extension points implemented as
    either synchronous functions or coroutine functions.
    """
    if inspect.isawaitable(value):
        return await value
    return value


async def call_with_accepted_arguments(
    func: Callable[..., Any],
    optional: Container[str],
    /,
    **kwargs: Any,
) -> Any:
    """Call ``func`` with the keyword arguments it accepts and await the
    result when needed."""
    arguments = {
        name: value
        for name, value in kwargs.items()
        if name not in optional or accepts_argument(func, name)
    }
    return await maybe_await(func(**arguments))
