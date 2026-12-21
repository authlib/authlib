from authlib.common.urls import quote
from authlib.common.urls import unquote


def escape(s: str | bytes) -> str:
    return quote(s, safe=b"~")


def unescape(s: str) -> str:
    return unquote(s)
