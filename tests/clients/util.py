import json
import os
import time
from contextlib import contextmanager
from unittest import mock

import pytest
import requests

from authlib.integrations.base_client import InvalidIDTokenError
from authlib.integrations.base_client import InvalidUserInfoError

ROOT = os.path.abspath(os.path.dirname(__file__))


def read_key_file(name):
    file_path = os.path.join(ROOT, "keys", name)
    with open(file_path) as f:
        if name.endswith(".json"):
            return json.load(f)
        return f.read()


def mock_text_response(body, status_code=200):
    def fake_send(r, **kwargs):
        resp = mock.MagicMock(spec=requests.Response)
        resp.cookies = []
        resp.text = body
        resp.status_code = status_code
        return resp

    return fake_send


def mock_send_value(body, status_code=200):
    resp = mock.MagicMock(spec=requests.Response)
    resp.cookies = []
    if isinstance(body, dict):
        resp.json = lambda: body
    else:
        resp.text = body
    resp.status_code = status_code
    return resp


def get_bearer_token():
    return {
        "token_type": "Bearer",
        "access_token": "a",
        "refresh_token": "b",
        "expires_in": "3600",
        "expires_at": int(time.time()) + 3600,
    }


def get_bearer_token_with_claims(sub="123"):
    """Return a bearer token with the ID token claims in its userinfo key, as
    authorize_access_token does.
    """
    token = get_bearer_token()
    token["userinfo"] = {"sub": sub}
    return token


@contextmanager
def _raises_jose_error(error_cls, cause, match=None):
    with pytest.raises(error_cls, match=match) as exc_info:
        yield exc_info

    assert isinstance(exc_info.value.__cause__, cause)
    assert exc_info.value.error == exc_info.value.__cause__.error


def raises_id_token_error(cause, match=None):
    """Expect an InvalidIDTokenError caused by the given joserfc error."""
    return _raises_jose_error(InvalidIDTokenError, cause, match)


def raises_userinfo_error(cause, match=None):
    """Expect an InvalidUserInfoError caused by the given joserfc error."""
    return _raises_jose_error(InvalidUserInfoError, cause, match)
