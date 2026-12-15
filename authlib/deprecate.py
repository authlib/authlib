import inspect
import warnings
from collections.abc import Callable
from collections.abc import Container
from collections.abc import Iterable
from typing import Any
from typing import TypeVar

_T = TypeVar("_T")


class AuthlibDeprecationWarning(DeprecationWarning):
    pass


warnings.simplefilter("always", AuthlibDeprecationWarning)


def deprecate(message: str, version: str | None = None, stacklevel: int = 3) -> None:
    if version:
        message += f"\nIt will be compatible before version {version}."

    warnings.warn(AuthlibDeprecationWarning(message), stacklevel=stacklevel)


def accepts_argument(func: Callable[..., Any], name: str) -> bool:
    """Tell whether a function accepts a keyword argument."""
    try:
        parameters = inspect.signature(func).parameters.values()
    except (TypeError, ValueError):
        return False

    return any(
        parameter.name == name or parameter.kind == parameter.VAR_KEYWORD
        for parameter in parameters
    )


def deprecate_missing_arguments(
    description: str,
    func: Callable[..., Any] | None,
    names: Iterable[str],
    stacklevel: int = 4,
) -> None:
    """Warn when a function does not accept some keyword arguments."""
    if func is None:
        return

    missing = [name for name in names if not accepts_argument(func, name)]
    if not missing:
        return

    name = getattr(func, "__qualname__", None)
    arguments = ", ".join(f"'{argument}'" for argument in missing)
    deprecate(
        f"The {description} {name or func!r} does not accept these arguments: "
        f"{arguments}. In 1.11, it will always receive them.",
        stacklevel=stacklevel,
    )


def call_with_accepted_arguments(
    func: Callable[..., _T], optional: Container[str], /, **kwargs: Any
) -> _T:
    """Call a function with keyword arguments. Leave out the ``optional``
    arguments that the function does not accept."""
    kwargs = {
        name: value
        for name, value in kwargs.items()
        if name not in optional or accepts_argument(func, name)
    }
    return func(**kwargs)


def overrides(obj: object, name: str, base: type) -> bool:
    """Tell whether an object or a class overrides a method of a base class.
    For an object, a method set on the object itself counts."""
    if isinstance(obj, type):
        cls = obj
    else:
        if name in getattr(obj, "__dict__", {}):
            return True

        cls = type(obj)

    return getattr(cls, name, None) is not getattr(base, name, None)
