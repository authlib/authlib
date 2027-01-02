import asyncio
import base64
import time

from starlette.applications import Starlette
from starlette.responses import JSONResponse
from starlette.routing import Route

from authlib.integrations.starlette_oauth2 import AuthorizationServer
from authlib.integrations.starlette_oauth2 import ResourceProtector
from authlib.integrations.starlette_oauth2 import current_token
from authlib.oauth2.aio import AuthorizationCodeGrant
from authlib.oauth2.aio import BearerTokenValidator
from authlib.oauth2.aio import ClientCredentialsGrant
from authlib.oauth2.aio import ImplicitGrant
from authlib.oauth2.aio import IntrospectionEndpoint
from authlib.oauth2.aio import RefreshTokenGrant
from authlib.oauth2.aio import ResourceOwnerPasswordCredentialsGrant
from authlib.oauth2.aio import RevocationEndpoint
from authlib.oauth2.rfc6749 import OAuth2Error


class User:
    def __init__(self, user_id, username):
        self.user_id = user_id
        self.username = username

    def get_user_id(self):
        return self.user_id

    def check_password(self, password):
        return password != "wrong"


class Client:
    def __init__(
        self,
        client_id="client-id",
        client_secret="client-secret",
        *,
        grant_types=None,
        response_types=None,
        scope="profile",
        redirect_uris=None,
    ):
        self.client_id = client_id
        self.client_secret = client_secret
        self.scope = scope
        self.redirect_uris = redirect_uris or ["https://client.test/callback"]
        self.grant_types = grant_types or [
            "authorization_code",
            "refresh_token",
            "client_credentials",
            "password",
            "implicit",
        ]
        self.response_types = response_types or ["code", "token"]
        self.token_endpoint_auth_method = "client_secret_basic"

    def get_client_id(self):
        return self.client_id

    def get_default_redirect_uri(self):
        return self.redirect_uris[0]

    def get_allowed_scope(self, scope):
        if not scope:
            return self.scope
        allowed = set(self.scope.split())
        return " ".join(s for s in scope.split() if s in allowed)

    def check_redirect_uri(self, redirect_uri):
        return redirect_uri in self.redirect_uris

    def check_client_secret(self, client_secret):
        return client_secret == self.client_secret

    def get_client_secret(self):
        return self.client_secret

    def get_jwks(self):
        return None

    def check_endpoint_auth_method(self, method, endpoint):
        if method == "none":
            return self.token_endpoint_auth_method == "none"
        return method in (
            "client_secret_basic",
            "client_secret_post",
            "none",
        )

    def check_response_type(self, response_type):
        return response_type in self.response_types

    def check_grant_type(self, grant_type):
        return grant_type in self.grant_types


class Token:
    def __init__(self, **kwargs):
        self.__dict__.update(kwargs)
        self.revoked = False
        self.refresh_token_revoked = False
        self.expires_at = int(time.time()) + 3600

    def check_client(self, client):
        return self.client_id == client.get_client_id()

    def get_scope(self):
        return self.scope

    def get_expires_in(self):
        return 3600

    def is_expired(self):
        return self.expires_at < time.time()

    def is_revoked(self):
        return self.revoked

    def is_refresh_token_active(self):
        return not self.refresh_token_revoked and not self.is_expired()


class AuthorizationCode:
    def __init__(self, code, request):
        self.code = code
        self.client_id = request.client.get_client_id()
        self.redirect_uri = request.payload.redirect_uri
        self.scope = request.scope
        self.user = request.user

    def get_redirect_uri(self):
        return self.redirect_uri

    def get_scope(self):
        return self.scope


class AuthorizationCodeGrant(AuthorizationCodeGrant):
    TOKEN_ENDPOINT_AUTH_METHODS = [
        "client_secret_basic",
        "client_secret_post",
        "none",
    ]

    def __init__(self, request, server):
        super().__init__(request, server)
        self.store = server.store

    async def save_authorization_code(self, code, request):
        await asyncio.sleep(0)
        self.store.codes[code] = AuthorizationCode(code, request)

    async def query_authorization_code(self, code, client):
        await asyncio.sleep(0)
        item = self.store.codes.get(code)
        if item and item.client_id == client.get_client_id():
            return item
        return None

    async def delete_authorization_code(self, authorization_code):
        await asyncio.sleep(0)
        self.store.codes.pop(authorization_code.code, None)

    async def authenticate_user(self, authorization_code):
        await asyncio.sleep(0)
        return authorization_code.user


class RefreshGrant(RefreshTokenGrant):
    def __init__(self, request, server):
        super().__init__(request, server)
        self.store = server.store

    async def authenticate_refresh_token(self, refresh_token):
        await asyncio.sleep(0)
        token = self.store.tokens.get(refresh_token)
        if token and token.is_refresh_token_active():
            return token
        return None

    async def authenticate_user(self, refresh_token):
        await asyncio.sleep(0)
        return refresh_token.user

    async def revoke_old_credential(self, refresh_token):
        await asyncio.sleep(0)
        refresh_token.refresh_token_revoked = True


class PasswordGrant(ResourceOwnerPasswordCredentialsGrant):
    def __init__(self, request, server):
        super().__init__(request, server)
        self.store = server.store

    async def authenticate_user(self, username, password):
        await asyncio.sleep(0)
        user = self.store.users.get(username)
        if user and user.check_password(password):
            return user
        return None


class Revocation(RevocationEndpoint):
    def __init__(self, server=None):
        super().__init__(server)
        self.store = server.store

    async def query_token(self, token_string, token_type_hint):
        await asyncio.sleep(0)
        if token_type_hint == "access_token":
            token = self.store.tokens.get(token_string)
            if token and token.access_token == token_string:
                return token
        elif token_type_hint == "refresh_token":
            token = self.store.tokens.get(token_string)
            if token and token.refresh_token == token_string:
                return token
        return None

    async def revoke_token(self, token, request):
        await asyncio.sleep(0)
        token.revoked = True
        if request.refresh_token is not None:
            token.refresh_token_revoked = True


class Introspection(IntrospectionEndpoint):
    def __init__(self, server=None):
        super().__init__(server)
        self.store = server.store

    async def check_permission(self, token, client, request):
        await asyncio.sleep(0)
        return token.check_client(client)

    async def query_token(self, token_string, token_type_hint):
        await asyncio.sleep(0)
        token = self.store.tokens.get(token_string)
        if token is None:
            return None
        if token_type_hint == "access_token" and token.access_token == token_string:
            return token
        if token_type_hint == "refresh_token" and token.refresh_token == token_string:
            return token
        return None

    async def introspect_token(self, token):
        await asyncio.sleep(0)
        return {
            "active": True,
            "client_id": token.client_id,
            "username": token.user.username,
            "scope": token.scope,
            "sub": token.user.get_user_id(),
            "exp": token.expires_at,
        }


class Store:
    def __init__(self):
        self.clients = {"client-id": Client()}
        self.users = {"alice": User(1, "alice")}
        self.codes = {}
        self.tokens = {}
        self.saved_tokens = []
        self.sleep_counter = 0

    async def query_client(self, client_id):
        await asyncio.sleep(0)
        self.sleep_counter += 1
        return self.clients.get(client_id)

    async def save_token(self, token, request):
        await asyncio.sleep(0)
        self.sleep_counter += 1
        self.saved_tokens.append(token)
        item = Token(
            access_token=token["access_token"],
            refresh_token=token.get("refresh_token"),
            client_id=request.client.get_client_id(),
            user=request.user,
            scope=token.get("scope", "profile"),
        )
        self.tokens[item.access_token] = item
        if item.refresh_token:
            self.tokens[item.refresh_token] = item


class BearerValidator(BearerTokenValidator):
    def __init__(self, store):
        super().__init__()
        self.store = store

    async def authenticate_token(self, token_string):
        await asyncio.sleep(0)
        token = self.store.tokens.get(token_string)
        if token and token.access_token == token_string:
            return token
        return None


def create_app():
    store = Store()
    server = AuthorizationServer(
        query_client=store.query_client,
        save_token=store.save_token,
        config={"OAUTH2_REFRESH_TOKEN_GENERATOR": True},
    )
    server.store = store
    server.register_grant(AuthorizationCodeGrant)
    server.register_grant(ClientCredentialsGrant)
    server.register_grant(RefreshGrant)
    server.register_grant(PasswordGrant)
    server.register_grant(ImplicitGrant)
    server.register_endpoint(Revocation)
    server.register_endpoint(Introspection)

    require_oauth = ResourceProtector()
    require_oauth.register_token_validator(BearerValidator(store))

    async def authorize(request):
        user_id = request.query_params.get("user_id")
        end_user = None
        if user_id == "1":
            end_user = store.users["alice"]
        try:
            grant = await server.get_consent_grant(request, end_user=end_user)
        except OAuth2Error as error:
            return await server.handle_error_response(request, error)

        if request.method == "GET":
            return JSONResponse({"prompt": grant.prompt})

        if request.query_params.get("deny"):
            end_user = None
        return await server.create_authorization_response(
            grant=grant, grant_user=end_user
        )

    async def token(request):
        return await server.create_token_response(request)

    async def revoke(request):
        return await server.create_endpoint_response("revocation", request)

    async def introspect(request):
        return await server.create_endpoint_response("introspection", request)

    @require_oauth("profile")
    async def me(request):
        return JSONResponse(
            {
                "username": current_token.user.username,
                "client_id": current_token.client_id,
            }
        )

    @require_oauth("profile", optional=True)
    async def optional(request):
        if current_token:
            return JSONResponse({"authenticated": True})
        return JSONResponse({"authenticated": False})

    @require_oauth("admin")
    async def admin(request):
        return JSONResponse({"admin": True})

    @require_oauth("profile")
    def sync_me(request):
        return JSONResponse({"sync": current_token.user.username})

    routes = [
        Route("/oauth/authorize", authorize, methods=["GET", "POST"]),
        Route("/oauth/token", token, methods=["POST"]),
        Route("/oauth/revoke", revoke, methods=["POST"]),
        Route("/oauth/introspect", introspect, methods=["POST"]),
        Route("/api/me", me, methods=["GET"]),
        Route("/api/optional", optional, methods=["GET"]),
        Route("/api/admin", admin, methods=["GET"]),
        Route("/api/sync", sync_me, methods=["GET"]),
    ]
    app = Starlette(routes=routes)
    app.state.store = store
    app.state.server = server
    app.state.require_oauth = require_oauth
    return app


def basic_auth(username="client-id", password="client-secret"):
    value = base64.b64encode(f"{username}:{password}".encode()).decode()
    return {"Authorization": f"Basic {value}"}


def bearer_auth(token):
    return {"Authorization": f"Bearer {token}"}
