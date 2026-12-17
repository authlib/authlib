import time

import pytest
from flask import json

from authlib.common.urls import add_params_to_uri
from authlib.oauth1 import ClientAuth
from authlib.oauth1.rfc5849 import signature
from tests.util import read_file_path

from .oauth1_server import Client
from .oauth1_server import TokenCredential
from .oauth1_server import User
from .oauth1_server import create_resource_server


@pytest.fixture(autouse=True)
def user(db):
    user = User(username="foo")
    db.session.add(user)
    db.session.commit()
    yield user
    db.session.delete(user)


@pytest.fixture(autouse=True)
def client(db, user):
    client = Client(
        user_id=user.id,
        client_id="client",
        client_secret="secret",
        default_redirect_uri="https://client.test",
    )
    db.session.add(client)
    db.session.commit()
    yield client
    db.session.delete(client)


@pytest.fixture(autouse=True)
def token(db, user, client):
    tok = TokenCredential(
        user_id=user.id,
        client_id=client.client_id,
        oauth_token="valid-token",
        oauth_token_secret="valid-token-secret",
    )
    db.session.add(tok)
    db.session.commit()


@pytest.mark.parametrize("use_cache", [True, False])
def test_invalid_request_parameters(app, test_client, use_cache):
    create_resource_server(app, use_cache, use_cache)
    url = "/user"

    # case 1
    rv = test_client.get(url)
    data = json.loads(rv.data)
    assert data["error"] == "missing_required_parameter"
    assert "oauth_consumer_key" in data["error_description"]

    # case 2
    rv = test_client.get(add_params_to_uri(url, {"oauth_consumer_key": "a"}))
    data = json.loads(rv.data)
    assert data["error"] == "invalid_client"

    # case 3
    rv = test_client.get(add_params_to_uri(url, {"oauth_consumer_key": "client"}))
    data = json.loads(rv.data)
    assert data["error"] == "missing_required_parameter"
    assert "oauth_token" in data["error_description"]

    # case 4
    rv = test_client.get(
        add_params_to_uri(url, {"oauth_consumer_key": "client", "oauth_token": "a"})
    )
    data = json.loads(rv.data)
    assert data["error"] == "invalid_token"

    # case 5
    rv = test_client.get(
        add_params_to_uri(
            url,
            {
                "oauth_consumer_key": "client",
                "oauth_token": "valid-token",
                "oauth_signature_method": "PLAINTEXT",
                "oauth_signature": "secret&valid-token-secret",
                "oauth_nonce": "a",
            },
        )
    )
    data = json.loads(rv.data)
    assert data["error"] == "missing_required_parameter"
    assert "oauth_timestamp" in data["error_description"]


@pytest.mark.parametrize("use_cache", [True, False])
def test_plaintext_signature(app, test_client, use_cache):
    create_resource_server(app, use_cache, use_cache)
    url = "/user"

    # case 1: success
    auth_header = (
        'OAuth oauth_consumer_key="client",'
        'oauth_signature_method="PLAINTEXT",'
        'oauth_token="valid-token",'
        'oauth_signature="secret&valid-token-secret"'
    )
    headers = {"Authorization": auth_header}
    rv = test_client.get(url, headers=headers)
    data = json.loads(rv.data)
    assert "username" in data

    # case 2: invalid signature
    auth_header = auth_header.replace("valid-token-secret", "invalid")
    headers = {"Authorization": auth_header}
    rv = test_client.get(url, headers=headers)
    data = json.loads(rv.data)
    assert data["error"] == "invalid_signature"


@pytest.mark.parametrize("use_cache", [True, False])
def test_hmac_sha1_signature(app, test_client, use_cache):
    create_resource_server(app, use_cache, use_cache)
    url = "/user"

    params = [
        ("oauth_consumer_key", "client"),
        ("oauth_token", "valid-token"),
        ("oauth_signature_method", "HMAC-SHA1"),
        ("oauth_timestamp", str(int(time.time()))),
        ("oauth_nonce", "hmac-sha1-nonce"),
    ]
    base_string = signature.construct_base_string(
        "GET", "http://localhost/user", params
    )
    sig = signature.hmac_sha1_signature(base_string, "secret", "valid-token-secret")
    params.append(("oauth_signature", sig))
    auth_param = ",".join([f'{k}="{v}"' for k, v in params])
    auth_header = "OAuth " + auth_param
    headers = {"Authorization": auth_header}

    # case 1: success
    rv = test_client.get(url, headers=headers)
    data = json.loads(rv.data)
    assert "username" in data

    # case 2: exists nonce
    rv = test_client.get(url, headers=headers)
    data = json.loads(rv.data)
    assert data["error"] == "invalid_nonce"


@pytest.mark.parametrize("use_cache", [True, False])
def test_rsa_sha1_signature(app, test_client, use_cache):
    create_resource_server(app, use_cache, use_cache)
    url = "/user"

    params = [
        ("oauth_consumer_key", "client"),
        ("oauth_token", "valid-token"),
        ("oauth_signature_method", "RSA-SHA1"),
        ("oauth_timestamp", str(int(time.time()))),
        ("oauth_nonce", "rsa-sha1-nonce"),
    ]
    base_string = signature.construct_base_string(
        "GET", "http://localhost/user", params
    )
    sig = signature.rsa_sha1_signature(base_string, read_file_path("rsa_private.pem"))
    params.append(("oauth_signature", sig))
    auth_param = ",".join([f'{k}="{v}"' for k, v in params])
    auth_header = "OAuth " + auth_param
    headers = {"Authorization": auth_header}
    rv = test_client.get(url, headers=headers)
    data = json.loads(rv.data)
    assert "username" in data

    # case: invalid signature
    auth_param = auth_param.replace("rsa-sha1-nonce", "alt-sha1-nonce")
    auth_header = "OAuth " + auth_param
    headers = {"Authorization": auth_header}
    rv = test_client.get(url, headers=headers)
    data = json.loads(rv.data)
    assert data["error"] == "invalid_signature"


def test_decorator_without_parentheses(app, test_client):
    create_resource_server(app)
    auth_header = (
        'OAuth oauth_consumer_key="client",'
        'oauth_signature_method="PLAINTEXT",'
        'oauth_token="valid-token",'
        'oauth_signature="secret&valid-token-secret"'
    )
    headers = {"Authorization": auth_header}
    rv = test_client.get("/user-no-parens", headers=headers)
    data = json.loads(rv.data)
    assert "username" in data


def test_malformed_authorization_header(app, test_client):
    """A malformed Authorization header gets an OAuth error."""
    create_resource_server(app)
    rv = test_client.get("/user", headers={"Authorization": "OAuth foo"})
    assert rv.status_code == 400
    assert rv.json["error"] == "invalid_request"


@pytest.mark.parametrize("use_cache", [True, False])
def test_replay_with_an_encoded_nonce(app, test_client, use_cache):
    """A signed request cannot be replayed with another encoding of its nonce."""
    create_resource_server(app, use_cache, use_cache)
    auth = ClientAuth("client", "secret", "valid-token", "valid-token-secret")
    url, headers, _ = auth.prepare("GET", "http://localhost/user", {}, b"")

    rv = test_client.get(url, headers=headers)
    assert "username" in rv.json

    rv = test_client.get(url, headers=headers)
    assert rv.json["error"] == "invalid_nonce"

    prefix = 'oauth_nonce="'
    before, after = headers["Authorization"].split(prefix)
    encoded = f"{before}{prefix}%25{ord(after[0]):02X}{after[1:]}"
    rv = test_client.get(url, headers={"Authorization": encoded})
    assert rv.json["error"] == "invalid_signature"


@pytest.mark.parametrize(("sent", "valid"), [("realm=a", True), ("realm=b", False)])
def test_realm_parameter_is_signed(app, test_client, sent, valid):
    """Per RFC 5849 §3.4.1.3.1, only the realm of the header is not signed."""
    create_resource_server(app)
    auth = ClientAuth(
        "client", "secret", "valid-token", "valid-token-secret", realm="Photos"
    )
    _, headers, _ = auth.prepare("GET", "http://localhost/user?realm=a", {}, b"")
    rv = test_client.get(f"http://localhost/user?{sent}", headers=headers)
    assert rv.json.get("error") == (None if valid else "invalid_signature")


@pytest.mark.parametrize(
    ("sent", "valid"),
    [
        ("tag=b&tag=a", True),
        ("tag=b", False),
        ("tag=a", False),
        ("tag=b&tag=a&tag=c", False),
        ("tag=c&tag=b&tag=a", False),
    ],
)
def test_repeated_form_parameters_are_signed(app, test_client, sent, valid):
    """All the values of a repeated form parameter are signed."""
    create_resource_server(app)
    auth = ClientAuth("client", "secret", "valid-token", "valid-token-secret")
    _, headers, _ = auth.prepare(
        "POST",
        "http://localhost/user",
        {"Content-Type": "application/x-www-form-urlencoded"},
        "tag=b&tag=a",
    )
    rv = test_client.post("/user", data=sent, headers=headers)
    assert rv.json.get("error") == (None if valid else "invalid_signature")


@pytest.mark.parametrize("sent", ["tag=a&tag=b", "tag=b&tag=a"])
def test_added_form_parameters_are_rejected(app, test_client, sent):
    """A value cannot be added to a signed form parameter."""
    create_resource_server(app)
    auth = ClientAuth("client", "secret", "valid-token", "valid-token-secret")
    _, headers, _ = auth.prepare(
        "POST",
        "http://localhost/user",
        {"Content-Type": "application/x-www-form-urlencoded"},
        "tag=a",
    )
    rv = test_client.post("/user", data=sent, headers=headers)
    assert rv.json["error"] == "invalid_signature"
