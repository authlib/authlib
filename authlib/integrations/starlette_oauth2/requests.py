"""Request adapters for the Starlette/FastAPI OAuth 2.0 server integration."""

from __future__ import annotations

from collections.abc import Iterator
from collections.abc import Mapping
from typing import Any

from authlib.oauth2.rfc6749._typevars import ClientT
from authlib.oauth2.rfc6749._typevars import UserT
from authlib.oauth2.rfc6749.requests import JsonPayload
from authlib.oauth2.rfc6749.requests import JsonRequest
from authlib.oauth2.rfc6749.requests import OAuth2Payload
from authlib.oauth2.rfc6749.requests import OAuth2Request


class MultiDict(Mapping[str, str]):
    """A small immutable multi-value mapping for parsed request data."""

    def __init__(self, items: list[tuple[str, Any]] | None = None):
        self._items = list(items or [])

    def get(self, key: object, default: Any = None, /) -> Any:
        for name, value in self._items:
            if name == key:
                return value
        return default

    def getlist(self, key: str) -> list[Any]:
        return [value for name, value in self._items if name == key]

    def __getitem__(self, key: str) -> Any:
        for name, value in self._items:
            if name == key:
                return value
        raise KeyError(key)

    def __contains__(self, key: object) -> bool:
        return any(name == key for name, _ in self._items)

    def __iter__(self) -> Iterator[str]:
        seen: set[str] = set()
        for name, _ in self._items:
            if name not in seen:
                seen.add(name)
                yield name

    def __len__(self) -> int:
        return len(list(iter(self)))

    def multi_items(self) -> list[tuple[str, Any]]:
        return list(self._items)

    def to_dict(self) -> dict[str, Any]:
        return {name: self[name] for name in self}


async def _parse_form(request: Any) -> list[tuple[str, Any]]:
    content_type = request.headers.get("content-type", "")
    if not (
        content_type.startswith("application/x-www-form-urlencoded")
        or content_type.startswith("multipart/form-data")
    ):
        return []

    form = request.form()
    if hasattr(form, "__aenter__"):
        async with form as parsed:
            return list(parsed.multi_items())
    parsed = await form
    return list(parsed.multi_items())


class StarletteOAuth2Payload(OAuth2Payload):
    def __init__(self, args: MultiDict, form: MultiDict):
        self._args = args
        self._form = form
        data: dict[str, Any] = {}
        for name, value in args.multi_items():
            data.setdefault(name, value)
        for name, value in form.multi_items():
            data.setdefault(name, value)

        datalist: dict[str, list[Any]] = {}
        for name, value in args.multi_items():
            datalist.setdefault(name, []).append(value)
        for name, value in form.multi_items():
            datalist.setdefault(name, []).append(value)

        self._data = data
        self._datalist = datalist

    @property
    def data(self) -> dict[str, Any]:
        return self._data

    @property
    def datalist(self) -> dict[str, list[Any]]:
        return self._datalist


class StarletteOAuth2Request(OAuth2Request[ClientT, UserT]):
    def __init__(
        self,
        method: str,
        uri: str,
        headers: Any,
        args: MultiDict,
        form: MultiDict,
        request: Any = None,
    ):
        super().__init__(method=method, uri=uri, headers=headers)
        self._request = request
        self._args = args
        self._form = form
        self.payload = StarletteOAuth2Payload(args, form)

    @classmethod
    async def from_request(cls, request: Any) -> StarletteOAuth2Request[Any, Any]:
        args = MultiDict(list(request.query_params.multi_items()))
        form = MultiDict(await _parse_form(request))
        return cls(
            method=request.method,
            uri=str(request.url),
            headers=request.headers,
            args=args,
            form=form,
            request=request,
        )

    @property
    def framework_request(self) -> Any:
        """The Starlette/FastAPI request of this OAuth 2.0 request."""
        return self._request

    @property
    def args(self) -> MultiDict:
        return self._args

    @property
    def form(self) -> MultiDict:
        return self._form


class StarletteJsonPayload(JsonPayload):
    def __init__(self, data: Any):
        self._data = data

    @property
    def data(self) -> Any:
        return self._data


class StarletteJsonRequest(JsonRequest):
    def __init__(
        self,
        method: str,
        uri: str,
        headers: Any,
        data: Any,
        form: MultiDict | None = None,
        request: Any = None,
    ):
        super().__init__(method, uri, headers)
        self._request = request
        self._form = form or MultiDict()
        self.payload = StarletteJsonPayload(data)

    @classmethod
    async def from_request(cls, request: Any) -> StarletteJsonRequest:
        try:
            data = await request.json()
        except (ValueError, UnicodeDecodeError):
            data = None
        form = MultiDict(await _parse_form(request))
        return cls(
            method=request.method,
            uri=str(request.url),
            headers=request.headers,
            data=data,
            form=form,
            request=request,
        )

    @property
    def framework_request(self) -> Any:
        return self._request

    @property
    def form(self) -> MultiDict:
        return self._form
