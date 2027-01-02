.. _starlette_oauth2_resource_protector:

Starlette / FastAPI Integration
===============================

Protect Starlette and FastAPI resources with the asynchronous resource
protector::

    from authlib.integrations.starlette_oauth2 import ResourceProtector
    from authlib.integrations.starlette_oauth2 import current_token
    from authlib.oauth2.aio import BearerTokenValidator


    class MyBearerTokenValidator(BearerTokenValidator):
        async def authenticate_token(self, token_string):
            return await db.query_token(token_string)


    require_oauth = ResourceProtector()
    require_oauth.register_token_validator(MyBearerTokenValidator())

.. skip: start "requires FastAPI"

Protect an endpoint with the decorator::

    from fastapi import FastAPI
    from fastapi import Request
    from fastapi.responses import JSONResponse

    app = FastAPI()


    @app.get("/api/me")
    @require_oauth("profile")
    async def user_profile(request: Request):
        return JSONResponse(
            {
                "user_id": current_token.user_id,
                "client_id": current_token.client_id,
            }
        )

Both async and sync endpoints are supported. The protected function must
receive the Starlette/FastAPI ``Request`` so that the bearer token can be read
from its headers.

When an ``OAuth2Error`` occurs, the decorator returns a JSON response with the
OAuth 2.0 error body and headers. If the endpoint is not protected by a scope,
omit the argument::

    @app.get("/api/me")
    @require_oauth
    async def user_profile(request: Request):
        return {"user_id": current_token.user_id}

.. skip: end
