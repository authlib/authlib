import time

import pytest

from authlib.oauth2.rfc6750 import InsufficientScopeError
from authlib.oauth2.rfc6750 import InvalidTokenError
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
    """A token is expired when its exp is in the past. A token without exp
    does not expire."""
    token = IntrospectionToken()
    assert token.is_expired() is False

    token = IntrospectionToken({"exp": time.time() + 3600})
    assert token.is_expired() is False

    token = IntrospectionToken({"exp": time.time() - 3600})
    assert token.is_expired() is True


def test_is_revoked():
    """A token is revoked when active is false or missing."""
    token = IntrospectionToken({"active": True})
    assert token.is_revoked() is False

    token = IntrospectionToken({"active": False})
    assert token.is_revoked() is True

    token = IntrospectionToken()
    assert token.is_revoked() is True


def test_check_client():
    """The client_id of the token must match the client."""

    class Client:
        def get_client_id(self):
            return "foo"

    token = IntrospectionToken({"client_id": "foo"})
    assert token.check_client(Client()) is True

    token = IntrospectionToken({"client_id": "bar"})
    assert token.check_client(Client()) is False


class Validator(IntrospectTokenValidator):
    """Validator that returns a fixed introspection response."""

    def __init__(self, response, **kwargs):
        super().__init__(**kwargs)
        self.response = response

    def introspect_token(self, token_string):
        return self.response


def test_validator_returns_introspection_token():
    """The validator wraps the introspection response in an
    IntrospectionToken."""
    validator = Validator({"active": True, "sub": "alice"})
    token = validator.authenticate_token("token")
    assert isinstance(token, IntrospectionToken)
    assert token.sub == "alice"
    assert token["sub"] == "alice"


class CustomDict(dict):
    """Dict subclass returned by introspect_token."""


class CustomToken(IntrospectionToken):
    """IntrospectionToken subclass returned by introspect_token."""


@pytest.mark.parametrize("cls", [CustomDict, CustomToken])
def test_validator_keeps_dict_subclass(cls):
    """A dict subclass returned by introspect_token is kept as is."""
    response = cls({"active": True})
    assert Validator(response).authenticate_token("token") is response


@pytest.mark.parametrize("response", [None, False])
def test_validator_no_response(response):
    """A missing introspection response is refused."""
    validator = Validator(response)
    token = validator.authenticate_token("token")
    assert token is response
    with pytest.raises(InvalidTokenError):
        validator.validate_token(token, [], None)


@pytest.mark.parametrize("response", [{"active": False}, {"scope": "profile"}])
def test_validator_inactive_token(response):
    """A response where active is false or missing is refused."""
    validator = Validator(response)
    token = validator.authenticate_token("token")
    with pytest.raises(InvalidTokenError):
        validator.validate_token(token, [], None)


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
