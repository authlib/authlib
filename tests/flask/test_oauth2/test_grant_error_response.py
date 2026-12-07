"""An error of the application ends the authorization request like the errors
of the grant."""

import pytest

from authlib.common.urls import url_decode
from authlib.common.urls import urlparse
from authlib.oauth2.rfc6749 import AccessDeniedError
from authlib.oauth2.rfc6749.grants import (
    AuthorizationCodeGrant as _AuthorizationCodeGrant,
)
from authlib.oauth2.rfc6749.grants import ImplicitGrant

from .models import AuthorizationSession
from .models import CodeGrantMixin
from .models import save_authorization_code


class AuthorizationCodeGrant(CodeGrantMixin, _AuthorizationCodeGrant):
    def save_authorization_code(self, code, request):
        return save_authorization_code(code, request)


class RecordingSession(AuthorizationSession):
    """An authorization session that records the ended requests."""

    def __init__(self, user):
        super().__init__(user)
        self.ended = []

    def end_request(self, request):
        self.ended.append(request)


class UntrustedSession(AuthorizationSession):
    """An authorization session that does not trust the redirect URIs."""

    def can_redirect_error(self, request, error):
        return False


@pytest.fixture(autouse=True)
def client(client, db):
    client.set_client_metadata(
        {
            "redirect_uris": ["https://client.test/authorized"],
            "scope": "profile",
            "response_types": ["code", "token"],
            "grant_types": ["authorization_code", "implicit"],
        }
    )
    db.session.add(client)
    db.session.commit()
    return client


@pytest.fixture(autouse=True)
def server(server):
    server.register_grant(AuthorizationCodeGrant)
    server.register_grant(ImplicitGrant)
    server.scopes_supported = ["profile"]
    return server


def send_error(app, server, query, session, error=None):
    error = error or AccessDeniedError(description="The account is locked.")
    with app.test_request_context(f"/oauth/authorize?{query}"):
        grant = server.get_consent_grant(session=session)
        return server.create_authorization_response(grant=grant, error=error)


def test_implicit_grant_error_in_fragment(app, server, user):
    """Per RFC 6749 §4.2.2.1, the implicit grant errors are in the fragment."""
    rv = send_error(
        app,
        server,
        "response_type=token&client_id=client-id&state=bar",
        AuthorizationSession(user),
    )
    location = urlparse.urlparse(rv.location)
    assert location.query == ""
    params = dict(url_decode(location.fragment))
    assert params["error"] == "access_denied"
    assert params["state"] == "bar"


def test_code_grant_error_in_query(app, server, user):
    rv = send_error(
        app,
        server,
        "response_type=code&client_id=client-id&state=bar",
        AuthorizationSession(user),
    )
    assert rv.location.startswith("https://client.test/authorized?")
    params = dict(url_decode(urlparse.urlparse(rv.location).query))
    assert params["error"] == "access_denied"
    assert params["error_description"] == "The account is locked."
    assert params["state"] == "bar"


def test_default_error_description(app, server, user):
    rv = send_error(
        app,
        server,
        "response_type=code&client_id=client-id",
        AuthorizationSession(user),
        AccessDeniedError(),
    )
    params = dict(url_decode(urlparse.urlparse(rv.location).query))
    assert params["error_description"] == AccessDeniedError.description


def test_error_with_grant_user(app, server, user):
    with app.test_request_context(
        "/oauth/authorize?response_type=code&client_id=client-id"
    ):
        grant = server.get_consent_grant(session=AuthorizationSession(user))
        with pytest.raises(TypeError):
            server.create_authorization_response(
                grant=grant, grant_user=user, error=AccessDeniedError()
            )


def test_error_is_not_modified(app, server, user):
    """A shared error instance does not keep the values of a request."""
    error = AccessDeniedError()
    send_error(
        app,
        server,
        "response_type=code&client_id=client-id&state=bar",
        AuthorizationSession(user),
        error,
    )
    assert error.redirect_uri is None
    assert error.state is None


def test_deferred_error_of_anonymous_user(app, server):
    """Per RFC 9700 §4.11.2, the deferred error is returned instead of the
    application error. It is not redirected."""
    rv = send_error(
        app,
        server,
        "response_type=code&client_id=client-id&state=bar&scope=invalid",
        AuthorizationSession(None),
    )
    assert rv.status_code == 400
    assert rv.json["error"] == "invalid_scope"


def test_untrusted_redirect_uri(app, server, user):
    rv = send_error(
        app,
        server,
        "response_type=code&client_id=client-id&state=bar",
        UntrustedSession(user),
    )
    assert rv.status_code == 400
    assert rv.location is None
    assert rv.json["error"] == "access_denied"


def test_session_request_ended(app, server, user):
    session = RecordingSession(user)
    send_error(app, server, "response_type=code&client_id=client-id", session)
    assert len(session.ended) == 1
