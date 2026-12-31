"""Starlette/FastAPI OAuth 2.0 resource protector."""

import functools
import inspect
import json
from collections.abc import AsyncGenerator
from collections.abc import Callable
from collections.abc import Collection
from contextlib import asynccontextmanager
from contextvars import ContextVar
from typing import Any
from typing import ParamSpec
from typing import TypeVar

from starlette.requests import Request
from starlette.responses import Response

from authlib.oauth2.aio import ResourceProtector as _ResourceProtector
from authlib.oauth2.rfc6749 import MissingAuthorizationError
from authlib.oauth2.rfc6749 import OAuth2Error
from authlib.oauth2.rfc6749._typevars import AccessTokenT

from .requests import StarletteJsonRequest

_P = ParamSpec("_P")
_R = TypeVar("_R")

_current_token: ContextVar[Any] = ContextVar("authlib_current_token", default=None)


class _CurrentTokenProxy:
    def _get_token(self) -> Any:
        token = _current_token.get()
        if token is None:
            raise RuntimeError("No current OAuth 2.0 token in this request context.")
        return token

    def __getattr__(self, name: str) -> Any:
        return getattr(self._get_token(), name)

    def __getitem__(self, key: Any) -> Any:
        return self._get_token()[key]

    def __bool__(self) -> bool:
        return _current_token.get() is not None

    def __eq__(self, other: object) -> bool:
        return _current_token.get() == other

    def __repr__(self) -> str:
        return f"<CurrentToken {_current_token.get()!r}>"


current_token: Any = _CurrentTokenProxy()


class ResourceProtector(_ResourceProtector[AccessTokenT]):
    """Protect Starlette/FastAPI resources with an OAuth 2.0 bearer token::

    require_oauth = ResourceProtector()
    require_oauth.register_token_validator(MyBearerTokenValidator())

    @app.get("/api/me")
    @require_oauth("profile")
    async def me(request: Request):
        return {"user": current_token.user_id}
    """

    @staticmethod
    def error_response(error: OAuth2Error) -> Response:
        body = json.dumps(dict(error.get_body()))
        return Response(
            body,
            status_code=error.status_code,
            headers=dict(error.get_headers()),
        )

    def raise_error_response(self, error: OAuth2Error) -> Response:
        return self.error_response(error)

    async def acquire_token(
        self,
        request: Request,
        scopes: str | Collection[str] | None = None,
        **kwargs: Any,
    ) -> AccessTokenT:
        req = StarletteJsonRequest(
            method=request.method,
            uri=str(request.url),
            headers=request.headers,
            data=None,
            request=request,
        )
        kwargs["scopes"] = scopes
        for claim in list(kwargs):
            if isinstance(kwargs[claim], str):
                kwargs[claim] = [kwargs[claim]]
        token = await self.validate_request(request=req, **kwargs)
        _current_token.set(token)
        if hasattr(request, "state"):
            request.state.oauth_token = token
        return token

    async def acquire_request_token(
        self,
        request: Any,
        scopes: Collection[str] | None = None,
    ) -> AccessTokenT:
        framework_request = getattr(request, "framework_request", request)
        return await self.acquire_token(framework_request, scopes)

    @asynccontextmanager
    async def acquire(
        self,
        scopes: str | Collection[str] | None = None,
        *,
        request: Request | None = None,
    ) -> AsyncGenerator[AccessTokenT, None]:
        if request is None:
            raise RuntimeError(
                "Pass the Starlette/FastAPI request to 'acquire(request=...)', "
                "or use the require_oauth decorator."
            )
        previous = _current_token.get()
        token = await self.acquire_token(request, scopes)
        try:
            yield token
        finally:
            _current_token.set(previous)

    def __call__(
        self,
        scopes: Any = None,
        optional: bool = False,
        **kwargs: Any,
    ) -> Any:
        claims = dict(kwargs)
        claims["scopes"] = scopes if not callable(scopes) else None

        def decorator(f: Callable[..., Any]) -> Callable[..., Any]:
            if inspect.iscoroutinefunction(f):

                @functools.wraps(f)
                async def async_decorated(*args: Any, **kw: Any) -> Any:
                    request = _find_request(args, kw)
                    previous = _current_token.get()
                    try:
                        try:
                            await self.acquire_token(request, **claims)
                        except MissingAuthorizationError as error:
                            if optional:
                                if hasattr(request, "state"):
                                    request.state.oauth_token = None
                                _current_token.set(None)
                                return await f(*args, **kw)
                            return self.error_response(error)
                        except OAuth2Error as error:
                            return self.error_response(error)
                        return await f(*args, **kw)
                    finally:
                        _current_token.set(previous)

                return async_decorated

            @functools.wraps(f)
            async def sync_decorated(*args: Any, **kw: Any) -> Any:
                request = _find_request(args, kw)
                previous = _current_token.get()
                try:
                    try:
                        await self.acquire_token(request, **claims)
                    except MissingAuthorizationError as error:
                        if optional:
                            if hasattr(request, "state"):
                                request.state.oauth_token = None
                            _current_token.set(None)
                            return f(*args, **kw)
                        return self.error_response(error)
                    except OAuth2Error as error:
                        return self.error_response(error)
                    return f(*args, **kw)
                finally:
                    _current_token.set(previous)

            return sync_decorated

        if callable(scopes):
            return decorator(scopes)
        return decorator


def _find_request(args: tuple[Any, ...], kwargs: dict[str, Any]) -> Request:
    request = kwargs.get("request")
    if isinstance(request, Request):
        return request
    for value in args:
        if isinstance(value, Request):
            return value
    raise RuntimeError(
        "The OAuth 2.0 resource protector needs the Starlette/FastAPI request. "
        "Add a 'request: Request' parameter to the endpoint."
    )
