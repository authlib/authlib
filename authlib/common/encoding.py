import base64
import json
import struct
from typing import Any
from typing import overload


@overload
def to_bytes(x: None, charset: str = ..., errors: str = ...) -> None: ...


@overload
def to_bytes(
    x: str | bytes | bytearray | int | float, charset: str = ..., errors: str = ...
) -> bytes: ...


def to_bytes(
    x: str | bytes | bytearray | int | float | None,
    charset: str = "utf-8",
    errors: str = "strict",
) -> bytes | None:
    if x is None:
        return None
    if isinstance(x, bytes):
        return x
    if isinstance(x, str):
        return x.encode(charset, errors)
    if isinstance(x, (int, float)):
        return str(x).encode(charset, errors)
    return bytes(x)


@overload
def to_unicode(x: None, charset: str = ..., errors: str = ...) -> None: ...


@overload
def to_unicode(x: object, charset: str = ..., errors: str = ...) -> str: ...


def to_unicode(x: object, charset: str = "utf-8", errors: str = "strict") -> str | None:
    if x is None or isinstance(x, str):
        return x
    if isinstance(x, bytes):
        return x.decode(charset, errors)
    return str(x)


def to_native(x: str | bytes, encoding: str = "ascii") -> str:
    if isinstance(x, str):
        return x
    return x.decode(encoding)


def json_loads(s: str | bytes | bytearray) -> Any:
    """Decode a JSON document, raising ``ValueError`` when it is too deeply nested."""
    try:
        return json.loads(s)
    except RecursionError as exc:
        raise ValueError("JSON document is too deeply nested") from exc


def json_dumps(data: Any, ensure_ascii: bool = False) -> str:
    return json.dumps(data, ensure_ascii=ensure_ascii, separators=(",", ":"))


def urlsafe_b64decode(s: bytes) -> bytes:
    s += b"=" * (-len(s) % 4)
    return base64.urlsafe_b64decode(s)


def urlsafe_b64encode(s: bytes) -> bytes:
    return base64.urlsafe_b64encode(s).rstrip(b"=")


def base64_to_int(s: str | bytes) -> int:
    data = urlsafe_b64decode(to_bytes(s, charset="ascii"))
    buf = struct.unpack(f"{len(data)}B", data)
    return int("".join([f"{byte:02x}" for byte in buf]), 16)


def int_to_base64(num: int) -> str:
    if num < 0:
        raise ValueError("Must be a positive integer")

    s = num.to_bytes((num.bit_length() + 7) // 8, "big", signed=False)
    return to_unicode(urlsafe_b64encode(s))


def json_b64encode(text: str | bytes | dict[str, Any]) -> bytes:
    if isinstance(text, dict):
        text = json_dumps(text)
    return urlsafe_b64encode(to_bytes(text))
