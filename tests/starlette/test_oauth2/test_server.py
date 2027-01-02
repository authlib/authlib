from urllib.parse import parse_qs
from urllib.parse import urlparse

import pytest
from starlette.testclient import TestClient

from .oauth2_server import basic_auth
from .oauth2_server import bearer_auth
from .oauth2_server import create_app


@pytest.fixture(autouse=True)
def insecure_transport(monkeypatch):
    monkeypatch.setenv("AUTHLIB_INSECURE_TRANSPORT", "true")


@pytest.fixture
def app():
    return create_app()


@pytest.fixture
def client(app):
    return TestClient(app)


def authorize_code(client, **params):
    query = {
        "response_type": "code",
        "client_id": "client-id",
        "redirect_uri": "https://client.test/callback",
        "scope": "profile",
        "user_id": "1",
    }
    query.update(params)
    response = client.post("/oauth/authorize", params=query, follow_redirects=False)
    return response


def test_client_credentials_grant(client):
    response = client.post(
        "/oauth/token",
        data={"grant_type": "client_credentials", "scope": "profile"},
        headers=basic_auth(),
    )
    assert response.status_code == 200
    body = response.json()
    assert body["token_type"] == "Bearer"
    assert body["access_token"]
    assert response.headers["cache-control"] == "no-store"


def test_invalid_client(client):
    response = client.post(
        "/oauth/token",
        data={"grant_type": "client_credentials"},
        headers=basic_auth(password="invalid"),
    )
    assert response.status_code == 401
    assert response.json()["error"] == "invalid_client"
    assert response.headers["www-authenticate"].startswith(
        'Basic error="invalid_client"'
    )


def test_unsupported_grant_type(client):
    response = client.post(
        "/oauth/token",
        data={"grant_type": "unknown"},
        headers=basic_auth(),
    )
    assert response.status_code == 400
    assert response.json()["error"] == "unsupported_grant_type"


def test_scope_validation(app, client):
    app.state.server.scopes_supported = ["profile"]
    response = client.post(
        "/oauth/token",
        data={"grant_type": "client_credentials", "scope": "invalid"},
        headers=basic_auth(),
    )
    assert response.status_code == 400
    assert response.json()["error"] == "invalid_scope"


def test_authorization_code_grant(app, client):
    response = authorize_code(client)
    assert response.status_code == 303
    location = response.headers["location"]
    code = parse_qs(urlparse(location).query)["code"][0]

    response = client.post(
        "/oauth/token",
        data={
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": "https://client.test/callback",
        },
        headers=basic_auth(),
    )
    assert response.status_code == 200
    body = response.json()
    assert body["access_token"]
    assert body["refresh_token"]

    # The code can only be exchanged once.
    response = client.post(
        "/oauth/token",
        data={
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": "https://client.test/callback",
        },
        headers=basic_auth(),
    )
    assert response.json()["error"] == "invalid_grant"


def test_authorization_consent_prompt(client):
    response = client.get(
        "/oauth/authorize",
        params={
            "response_type": "code",
            "client_id": "client-id",
            "redirect_uri": "https://client.test/callback",
            "scope": "profile",
        },
    )
    assert response.status_code == 200
    assert response.json()["prompt"] == "login"


def test_authorization_error_redirect(client):
    response = client.get(
        "/oauth/authorize",
        params={
            "response_type": "code",
            "client_id": "invalid",
            "redirect_uri": "https://client.test/callback",
        },
    )
    assert response.status_code == 400
    assert response.json()["error"] == "invalid_client"


def test_authorization_denied(client):
    response = client.post(
        "/oauth/authorize",
        params={
            "response_type": "code",
            "client_id": "client-id",
            "redirect_uri": "https://client.test/callback",
            "user_id": "1",
            "deny": "1",
        },
        follow_redirects=False,
    )
    assert response.status_code == 303
    assert "error=access_denied" in response.headers["location"]


def test_implicit_grant(client):
    response = client.post(
        "/oauth/authorize",
        params={
            "response_type": "token",
            "client_id": "client-id",
            "redirect_uri": "https://client.test/callback",
            "scope": "profile",
            "user_id": "1",
        },
        follow_redirects=False,
    )
    assert response.status_code == 303
    fragment = urlparse(response.headers["location"]).fragment
    assert "access_token=" in fragment
    assert "refresh_token" not in fragment


def test_refresh_token_grant(client):
    response = client.post(
        "/oauth/token",
        data={"grant_type": "client_credentials", "scope": "profile"},
        headers=basic_auth(),
    )
    # client_credentials does not issue refresh tokens.
    assert "refresh_token" not in response.json()

    response = client.post(
        "/oauth/authorize",
        params={
            "response_type": "code",
            "client_id": "client-id",
            "redirect_uri": "https://client.test/callback",
            "scope": "profile",
            "user_id": "1",
        },
        follow_redirects=False,
    )
    code = parse_qs(urlparse(response.headers["location"]).query)["code"][0]
    response = client.post(
        "/oauth/token",
        data={
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": "https://client.test/callback",
        },
        headers=basic_auth(),
    )
    refresh_token = response.json()["refresh_token"]
    response = client.post(
        "/oauth/token",
        data={"grant_type": "refresh_token", "refresh_token": refresh_token},
        headers=basic_auth(),
    )
    assert response.status_code == 200
    assert response.json()["access_token"]


def test_password_grant(client):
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
    assert response.json()["access_token"]

    response = client.post(
        "/oauth/token",
        data={
            "grant_type": "password",
            "username": "alice",
            "password": "wrong",
        },
        headers=basic_auth(),
    )
    assert response.json()["error"] == "invalid_grant"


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


def test_async_hooks_were_awaited(app, client):
    client.post(
        "/oauth/token",
        data={"grant_type": "client_credentials", "scope": "profile"},
        headers=basic_auth(),
    )
    assert app.state.store.sleep_counter > 0


def test_resource_protector(app, client):
    token = get_user_token(client)

    response = client.get("/api/me", headers=bearer_auth(token))
    assert response.status_code == 200
    assert response.json()["username"] == "alice"

    response = client.get("/api/me")
    assert response.status_code == 401
    assert response.headers["www-authenticate"] == "Bearer"
    assert response.json() == {}

    response = client.get("/api/me", headers=bearer_auth("invalid"))
    assert response.status_code == 401
    assert response.json()["error"] == "invalid_token"
    assert "Bearer" in response.headers["www-authenticate"]

    response = client.get("/api/admin", headers=bearer_auth(token))
    assert response.status_code == 403
    assert response.json()["error"] == "insufficient_scope"

    response = client.get("/api/optional")
    assert response.status_code == 200
    assert response.json() == {"authenticated": False}

    response = client.get("/api/optional", headers=bearer_auth(token))
    assert response.status_code == 200
    assert response.json() == {"authenticated": True}


def test_sync_endpoint_is_supported(client):
    token = get_user_token(client)
    response = client.get("/api/sync", headers=bearer_auth(token))
    assert response.status_code == 200
    assert response.json() == {"sync": "alice"}


def test_revocation_endpoint(app, client):
    response = client.post(
        "/oauth/token",
        data={"grant_type": "client_credentials", "scope": "profile"},
        headers=basic_auth(),
    )
    token_data = response.json()
    response = client.post(
        "/oauth/revoke",
        data={"token": token_data["access_token"]},
        headers=basic_auth(),
    )
    assert response.status_code == 200
    token = app.state.store.tokens[token_data["access_token"]]
    assert token.is_revoked()

    response = client.post(
        "/oauth/revoke",
        data={"token": token_data["access_token"]},
        headers=basic_auth(password="invalid"),
    )
    assert response.json()["error"] == "invalid_client"


def test_introspection_endpoint(client):
    token = get_user_token(client)
    response = client.post(
        "/oauth/introspect",
        data={"token": token},
        headers=basic_auth(),
    )
    assert response.status_code == 200
    body = response.json()
    assert body["active"] is True
    assert body["client_id"] == "client-id"
    assert body["username"] == "alice"

    response = client.post(
        "/oauth/introspect",
        data={"token": "unknown"},
        headers=basic_auth(),
    )
    assert response.json() == {"active": False}


def test_positional_constructor():
    from authlib.integrations.starlette_oauth2 import AuthorizationServer

    async def query_client(client_id):
        return None

    async def save_token(token, request):
        return None

    server = AuthorizationServer(query_client, save_token)
    assert server._query_client is query_client
    assert server._save_token is save_token


def test_json_request_adapter(app):
    import asyncio

    from starlette.requests import Request

    # Ensure the integration can parse JSON request bodies asynchronously.
    body = b'{"client_name": "My Client"}'
    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": "POST",
        "scheme": "https",
        "path": "/register",
        "raw_path": b"/register",
        "query_string": b"",
        "headers": [(b"content-type", b"application/json")],
        "client": ("127.0.0.1", 1234),
        "server": ("testserver", 443),
    }

    async def receive():
        return {"type": "http.request", "body": body, "more_body": False}

    request = Request(scope, receive)
    json_request = asyncio.run(app.state.server.create_json_request(request))
    assert json_request.payload.data == {"client_name": "My Client"}
