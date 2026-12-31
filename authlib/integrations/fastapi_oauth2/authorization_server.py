"""FastAPI OAuth 2.0 authorization server integration.

The authorization server only uses Starlette's request and response objects,
so the FastAPI integration reuses the Starlette implementation.
"""

from ..starlette_oauth2.authorization_server import AuthorizationServer

__all__ = ["AuthorizationServer"]
