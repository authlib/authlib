import time

import pytest

from authlib.oauth2.rfc6750 import InsufficientScopeError
from authlib.oauth2.rfc7662 import IntrospectionToken
from authlib.oauth2.rfc7662 import IntrospectTokenValidator


def test_client_id():
    token = IntrospectionToken()
    assert token.client_id is None
    assert token.get_client_id() is None

    token = IntrospectionToken({"client_id": "foo"})
    assert token.client_id == "foo"
    assert token.get_client_id() == "foo"


def test_scope():
    token = IntrospectionToken()
    assert token.scope is None
    assert token.get_scope() is None

    token = IntrospectionToken({"scope": "foo"})
    assert token.scope == "foo"
    assert token.get_scope() == "foo"


def test_expires_in():
    token = IntrospectionToken()
    assert token.get_expires_in() == 0


def test_expires_at():
    token = IntrospectionToken()
    assert token.exp is None
    assert token.get_expires_at() == 0

    token = IntrospectionToken({"exp": 3600})
    assert token.exp == 3600
    assert token.get_expires_at() == 3600


def test_all_attributes():
    # https://tools.ietf.org/html/rfc7662#section-2.2
    token = IntrospectionToken()
    assert token.active is None
    assert token.scope is None
    assert token.client_id is None
    assert token.username is None
    assert token.token_type is None
    assert token.exp is None
    assert token.iat is None
    assert token.nbf is None
    assert token.sub is None
    assert token.aud is None
    assert token.iss is None
    assert token.jti is None


def test_invalid_attr():
    token = IntrospectionToken()
    with pytest.raises(AttributeError):
        token.invalid  # noqa:B018


def test_is_expired():
    token = IntrospectionToken()
    assert token.is_expired() is False

    token = IntrospectionToken({"exp": time.time() + 3600})
    assert token.is_expired() is False

    token = IntrospectionToken({"exp": time.time() - 3600})
    assert token.is_expired() is True


def test_is_revoked():
    token = IntrospectionToken({"active": True})
    assert token.is_revoked() is False

    token = IntrospectionToken({"active": False})
    assert token.is_revoked() is True

    token = IntrospectionToken()
    assert token.is_revoked() is True


def test_check_client():
    class Client:
        def get_client_id(self):
            return "foo"

    token = IntrospectionToken({"client_id": "foo"})
    assert token.check_client(Client()) is True

    token = IntrospectionToken({"client_id": "bar"})
    assert token.check_client(Client()) is False


def test_insufficient_scope_error_realm():
    """The insufficient_scope challenge has the realm and the extra attributes
    of the validator."""
    validator = IntrospectTokenValidator(realm="example", foo="bar")
    token = {"active": True, "scope": "profile"}
    with pytest.raises(InsufficientScopeError) as exc_info:
        validator.validate_token(token, ["admin"], None)

    headers = dict(exc_info.value.get_headers())
    assert headers["WWW-Authenticate"].startswith(
        'Bearer realm="example", foo="bar", error="insufficient_scope"'
    )
