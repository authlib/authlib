.. _starlette_oauth2_server:

Starlette / FastAPI Integration
===============================

.. meta::
    :description: Create an async OAuth 2.0 authorization server with Authlib's
        Starlette and FastAPI integration.

Authlib provides an asynchronous OAuth 2.0 authorization server for Starlette
and FastAPI. The protocol implementation lives in
``authlib.oauth2.aio``; the framework integration in
``authlib.integrations.starlette_oauth2`` only adapts requests and responses.

The async server supports the core OAuth 2.0 grants (``authorization_code``,
``implicit``, ``password``, ``client_credentials`` and ``refresh_token``),
token revocation (:rfc:`7009`), token introspection (:rfc:`7662`) and the
resource protector.

FastAPI applications can import the same authorization server from
``authlib.integrations.fastapi_oauth2``. See :ref:`fastapi_oauth2_resource_protector`
for the FastAPI-specific resource protector with ``Depends`` support.

Authorization Server
--------------------

Implement the extension points as coroutine functions when they access an
async database, cache or HTTP client::

    from authlib.integrations.starlette_oauth2 import AuthorizationServer
    from authlib.oauth2.aio import AuthorizationCodeGrant


    class MyAuthorizationCodeGrant(AuthorizationCodeGrant):
        async def save_authorization_code(self, code, request):
            await db.save_authorization_code(code, request)

        async def query_authorization_code(self, code, client):
            return await db.query_authorization_code(code, client)

        async def delete_authorization_code(self, authorization_code):
            await db.delete_authorization_code(authorization_code)

        async def authenticate_user(self, authorization_code):
            return await db.get_user(authorization_code.user_id)


    async def query_client(client_id):
        return await db.query_client(client_id)


    async def save_token(token, request):
        await db.save_token(token, request)


    server = AuthorizationServer(
        query_client=query_client,
        save_token=save_token,
    )
    server.register_grant(MyAuthorizationCodeGrant)

Synchronous extension points are also accepted when they do not perform I/O.

.. skip: start "requires FastAPI"

Token and authorization endpoints::

    from fastapi import FastAPI
    from fastapi import Request

    app = FastAPI()


    @app.post("/oauth/token")
    async def issue_token(request: Request):
        return await server.create_token_response(request)


    @app.get("/oauth/authorize")
    async def authorize(request: Request):
        user = await get_current_user(request)
        try:
            grant = await server.get_consent_grant(request, end_user=user)
        except OAuth2Error as error:
            return await server.handle_error_response(request, error)

        if "login" in grant.interactions:
            return RedirectResponse("/login")

        return await server.create_authorization_response(
            grant=grant,
            grant_user=user,
        )

Revocation and introspection endpoints work the same way::

    from authlib.oauth2.aio import IntrospectionEndpoint
    from authlib.oauth2.aio import RevocationEndpoint

    server.register_endpoint(MyRevocationEndpoint)
    server.register_endpoint(MyIntrospectionEndpoint)


    @app.post("/oauth/revoke")
    async def revoke(request: Request):
        return await server.create_endpoint_response("revocation", request)


    @app.post("/oauth/introspect")
    async def introspect(request: Request):
        return await server.create_endpoint_response("introspection", request)

.. skip: end
