from typing import TYPE_CHECKING
from typing import Annotated
from typing import Any

import pytest
from fastapi import Depends
from fastapi import FastAPI
from fastapi import Request
from starlette.testclient import TestClient

from authlib.integrations.fastapi_oauth2 import AuthorizationServer
from authlib.integrations.fastapi_oauth2 import ResourceProtector
from authlib.integrations.fastapi_oauth2 import current_token
from authlib.integrations.starlette_oauth2 import AuthorizationServer as StarletteServer
from authlib.oauth2.aio import ClientCredentialsGrant
from tests.starlette.test_oauth2.oauth2_server import BearerValidator
from tests.starlette.test_oauth2.oauth2_server import PasswordGrant
from tests.starlette.test_oauth2.oauth2_server import Store
from tests.starlette.test_oauth2.oauth2_server import basic_auth
from tests.starlette.test_oauth2.oauth2_server import bearer_auth


@pytest.fixture(autouse=True)
def insecure_transport(monkeypatch):
    monkeypatch.setenv("AUTHLIB_INSECURE_TRANSPORT", "true")


@pytest.fixture
def app():
    store = Store()
    server = AuthorizationServer(
        query_client=store.query_client,
        save_token=store.save_token,
        config={"OAUTH2_REFRESH_TOKEN_GENERATOR": True},
    )
    server.store = store
    server.register_grant(PasswordGrant)
    server.register_grant(ClientCredentialsGrant)

    app = FastAPI()
    require_oauth = ResourceProtector(app)
    require_oauth.register_token_validator(BearerValidator(store))

    if TYPE_CHECKING:
        from authlib.oauth2.rfc6749 import TokenMixin

        Token = TokenMixin
    else:
        Token = Any

    @app.post("/oauth/token")
    async def token(request: Request):
        return await server.create_token_response(request)

    @app.get("/api/me")
    async def me(token: Annotated[Token, Depends(require_oauth("profile"))]):
        return {
            "token_username": token.user.username,
            "current_username": current_token.user.username,
            "client_id": current_token.client_id,
        }

    @app.get("/api/no-scope")
    async def no_scope(token: Annotated[Token, Depends(require_oauth())]):
        return {"username": token.user.username}

    @app.get("/api/admin")
    async def admin(token: Annotated[Token, Depends(require_oauth("admin"))]):
        return {"username": token.user.username}

    @app.get("/api/optional")
    async def optional(
        token: Annotated[
            Token | None, Depends(require_oauth("profile", optional=True))
        ],
    ):
        return {
            "has_token": token is not None,
            "current": bool(current_token),
        }

    @app.get("/api/decorated")
    @require_oauth.decorator("profile")
    async def decorated(request: Request):
        return {"current_username": current_token.user.username}

    app.state.store = store
    return app


@pytest.fixture
def client(app):
    return TestClient(app)


def get_user_token(client):
    response = client.post(
        "/oauth/token",
        data={
            "grant_type": "password",
            "username": "alice",
            "password": "secret",
            "scope": "profile",
        },
        headers=basic_auth(),
    )
    assert response.status_code == 200
    return response.json()["access_token"]


def test_authorization_server_is_shared():
    assert AuthorizationServer is StarletteServer


def test_dependency_returns_token_and_sets_current_token(client):
    token = get_user_token(client)
    response = client.get("/api/me", headers=bearer_auth(token))
    assert response.status_code == 200
    assert response.json() == {
        "token_username": "alice",
        "current_username": "alice",
        "client_id": "client-id",
    }


def test_dependency_without_scope(client):
    token = get_user_token(client)
    response = client.get("/api/no-scope", headers=bearer_auth(token))
    assert response.status_code == 200
    assert response.json() == {"username": "alice"}


def test_dependency_optional(client):
    response = client.get("/api/optional")
    assert response.status_code == 200
    assert response.json() == {"has_token": False, "current": False}

    token = get_user_token(client)
    response = client.get("/api/optional", headers=bearer_auth(token))
    assert response.status_code == 200
    assert response.json() == {"has_token": True, "current": True}


def test_missing_token_error_response(client):
    response = client.get("/api/me")
    assert response.status_code == 401
    assert response.json() == {}
    assert response.headers["www-authenticate"] == "Bearer"


def test_invalid_token_error_response(client):
    response = client.get("/api/me", headers=bearer_auth("invalid"))
    assert response.status_code == 401
    body = response.json()
    assert body["error"] == "invalid_token"
    assert "detail" not in body
    assert response.headers["www-authenticate"].startswith("Bearer ")
    assert response.headers["content-type"] == "application/json"


def test_insufficient_scope_error_response(client):
    token = get_user_token(client)
    response = client.get("/api/admin", headers=bearer_auth(token))
    assert response.status_code == 403
    assert response.json()["error"] == "insufficient_scope"
    assert "detail" not in response.json()


def test_decorator_form_is_supported(client):
    token = get_user_token(client)
    response = client.get("/api/decorated", headers=bearer_auth(token))
    assert response.status_code == 200
    assert response.json() == {"current_username": "alice"}


def test_current_token_is_reset_between_requests(client):
    token = get_user_token(client)
    assert client.get("/api/me").status_code == 401
    response = client.get("/api/me", headers=bearer_auth(token))
    assert response.status_code == 200
    assert client.get("/api/me").status_code == 401
    response = client.get("/api/me", headers=bearer_auth(token))
    assert response.status_code == 200


def test_init_app_registers_error_handler():
    app = FastAPI()
    protector = ResourceProtector()

    @app.get("/api")
    async def endpoint(
        token: Annotated[Any, Depends(protector("profile"))],
    ):
        return {"ok": True}

    assert protector.init_app(app) is protector
