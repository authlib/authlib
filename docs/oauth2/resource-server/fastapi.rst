.. _fastapi_oauth2_resource_protector:

FastAPI Integration
===================

For FastAPI applications, use ``authlib.integrations.fastapi_oauth2``.
It builds on the Starlette resource protector and provides FastAPI
dependencies and an OAuth 2.0 exception handler.

.. skip: start "requires FastAPI"

.. code-block:: python

    from typing import Annotated

    from fastapi import Depends
    from fastapi import FastAPI
    from fastapi import Request

    from authlib.integrations.fastapi_oauth2 import ResourceProtector
    from authlib.integrations.fastapi_oauth2 import current_token
    from authlib.oauth2.aio import BearerTokenValidator


    class MyBearerTokenValidator(BearerTokenValidator):
        async def authenticate_token(self, token_string):
            return await db.query_token(token_string)


    app = FastAPI()
    require_oauth = ResourceProtector(app)
    require_oauth.register_token_validator(MyBearerTokenValidator())


    @app.get("/api/me")
    async def user_profile(
        token: Annotated[Token, Depends(require_oauth("profile"))],
    ):
        return {
            "user_id": token.user_id,
            "current_user_id": current_token.user_id,
        }

Registering ``ResourceProtector(app)`` or calling
``require_oauth.init_app(app)`` installs an exception handler that returns
standard OAuth 2.0 JSON error responses with the correct status code and
headers. The ``current_token`` context variable is set for the duration of
the request and cleared when the request finishes.

Use ``optional=True`` when the endpoint accepts requests with or without an
access token:

.. code-block:: python

    @app.get("/api/optional")
    async def optional(
        token: Annotated[Token | None, Depends(require_oauth("profile", optional=True))],
    ):
        return {"authenticated": token is not None}

The decorator form is also available if you prefer it:

.. code-block:: python

    from fastapi import Request


    @app.get("/api/decorated")
    @require_oauth.decorator("profile")
    async def decorated(request: Request):
        return {"user_id": current_token.user_id}

.. skip: end
