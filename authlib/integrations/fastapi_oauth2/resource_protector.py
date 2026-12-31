"""FastAPI OAuth 2.0 resource protector integration."""

from collections.abc import Callable
from typing import Any

from starlette.requests import Request
from starlette.responses import Response

from authlib.oauth2.rfc6749 import MissingAuthorizationError
from authlib.oauth2.rfc6749 import OAuth2Error
from authlib.oauth2.rfc6749._typevars import AccessTokenT

from ..starlette_oauth2.resource_protector import (
    ResourceProtector as _StarletteProtector,
)
from ..starlette_oauth2.resource_protector import _current_token
from ..starlette_oauth2.resource_protector import current_token


def oauth2_error_response(request: Request, error: Exception) -> Response:
    """Return an OAuth 2.0 error response from a FastAPI exception handler."""
    if not isinstance(error, OAuth2Error):
        raise TypeError("Expected an OAuth2Error.")
    return _StarletteProtector.error_response(error)


class ResourceProtector(_StarletteProtector[AccessTokenT]):
    """Protect FastAPI endpoints with OAuth 2.0 bearer tokens::

        require_oauth = ResourceProtector()
        require_oauth.init_app(app)

        @app.get("/api/me")
        async def me(token=Depends(require_oauth("profile"))):
            return {"user_id": token.user_id}

    ``init_app`` registers an exception handler that turns OAuth 2.0 errors into
    standard OAuth 2.0 JSON error responses and preserves their headers.
    """

    def __init__(self, app: Any = None):
        super().__init__()
        if app is not None:
            self.init_app(app)

    def init_app(self, app: Any) -> "ResourceProtector[AccessTokenT]":
        """Register the OAuth 2.0 exception handler on a FastAPI application."""
        app.add_exception_handler(
            OAuth2Error,
            oauth2_error_response,
        )
        return self

    def dependency(
        self,
        scopes: str | list[str] | None = None,
        *,
        optional: bool = False,
        **kwargs: Any,
    ) -> Callable[..., Any]:
        """Return a FastAPI dependency that validates the request token and
        yields the token.

        Use it with ``Annotated[Token, Depends(require_oauth("scope"))]`` or
        ``token = Depends(require_oauth("scope"))``. When ``optional=True``,
        a request without credentials yields ``None`` instead of an error.
        """

        async def provide_token(request: Request) -> Any:
            previous = _current_token.get()
            try:
                try:
                    token = await self.acquire_token(request, scopes, **kwargs)
                except MissingAuthorizationError:
                    if not optional:
                        raise
                    if hasattr(request, "state"):
                        request.state.oauth_token = None
                    _current_token.set(None)
                    token = None
                yield token
            finally:
                _current_token.set(previous)

        return provide_token

    def __call__(
        self,
        scopes: Any = None,
        optional: bool = False,
        **kwargs: Any,
    ) -> Callable[..., Any]:
        """Return a FastAPI dependency for the given scopes."""
        return self.dependency(scopes, optional=optional, **kwargs)

    def decorator(
        self,
        scopes: Any = None,
        optional: bool = False,
        **kwargs: Any,
    ) -> Callable[..., Any]:
        """Return the Starlette/FastAPI decorator form of the protector."""
        return super().__call__(scopes, optional, **kwargs)


FastAPIResourceProtector = ResourceProtector

__all__ = [
    "ResourceProtector",
    "FastAPIResourceProtector",
    "current_token",
    "oauth2_error_response",
]
