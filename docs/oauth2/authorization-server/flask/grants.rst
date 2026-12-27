Register Grants
===============

.. module:: authlib.oauth2.rfc6749.grants
    :noindex:

There are four grant types defined by RFC 6749, you can also create your own
extended grant. Register the supported grant types to the authorization server.

.. _flask_oauth2_code_grant:

Authorization Code Grant
------------------------

Authorization Code Grant is a very common grant type, it is supported by almost
every OAuth 2 providers. It uses an authorization code to exchange access
tokens. In this case, we need a place to store the authorization code. It can
be kept in a database or a cache like redis. Here is a SQLAlchemy mixin for
**AuthorizationCode**:

.. code-block:: python

    from authlib.integrations.sqla_oauth2 import OAuth2AuthorizationCodeMixin

    class AuthorizationCode(db.Model, OAuth2AuthorizationCodeMixin):
        id = db.Column(db.Integer, primary_key=True)
        user_id = db.Column(
            db.Integer, db.ForeignKey('user.id', ondelete='CASCADE')
        )
        user = db.relationship('User')

Implement this grant by subclassing :class:`AuthorizationCodeGrant`:

.. code-block:: python

    from authlib.oauth2.rfc6749 import InvalidGrantError
    from authlib.oauth2.rfc6749 import grants

    class AuthorizationCodeGrant(grants.AuthorizationCodeGrant):
        def save_authorization_code(self, code, request):
            client = request.client
            auth_code = AuthorizationCode(
                code=code,
                client_id=client.client_id,
                redirect_uri=request.payload.redirect_uri,
                scope=request.scope,
                user_id=request.user.id,
            )
            db.session.add(auth_code)
            db.session.commit()
            return auth_code

        def query_authorization_code(self, code, client):
            item = AuthorizationCode.query.filter_by(
                code=code, client_id=client.client_id).first()
            if item and not item.is_expired():
                return item

        def delete_authorization_code(self, authorization_code):
            query = AuthorizationCode.query.filter_by(code=self.request.form['code'])
            # load the code before it is deleted: OpenID Connect reads it later
            if not query.first() or not query.delete():
                raise InvalidGrantError()

            db.session.commit()

        def authenticate_user(self, authorization_code):
            return db.session.get(User, authorization_code.user_id)

    # register it to grant endpoint
    server.register_grant(AuthorizationCodeGrant)

.. note:: AuthorizationCodeGrant is the most complex grant.

Default allowed :ref:`client_auth_methods` are:

1. client_secret_basic
2. client_secret_post

Public clients, such as mobile or browser applications, use ``none``. To
accept them, add ``none`` in the subclass, and register the ``CodeChallenge``
extension of :ref:`specs/rfc7636`. This extension requires PKCE for public
clients:

.. code-block:: python

    class AuthorizationCodeGrant(grants.AuthorizationCodeGrant):
        TOKEN_ENDPOINT_AUTH_METHODS = ['client_secret_basic', 'client_secret_post', 'none']

        # ... the methods of the previous example

Instead of setting ``TOKEN_ENDPOINT_AUTH_METHODS`` on each grant, you can
publish the methods in the metadata of the server, see :ref:`specs/rfc8414`.

Reused Codes
~~~~~~~~~~~~

A code can be exchanged only once. When the grant does not find a code, it
denies the request with ``invalid_grant``. Per :rfc:`6749#section-4.1.2`, if
the code was already used, the server should also revoke the tokens issued
with it. The grant calls
:meth:`~AuthorizationCodeGrant.revoke_authorization_code_tokens` with the code
string and the client before it denies the request. By default, this method
does nothing.

To revoke the tokens, link each token to its code. For instance, add an
``authorization_code`` column to the ``Token`` model, and fill it in
``save_token``. ``request.authorization_code`` is the code being exchanged.
A token issued by the refresh token grant takes the code of the previous
token, ``request.refresh_token``:

.. code-block:: python

    def get_authorization_code(request):
        if request.authorization_code:
            return request.authorization_code.code

        if request.refresh_token:
            return request.refresh_token.authorization_code

        return None

    def save_token(token_data, request):
        token = Token(
            client_id=request.client.client_id,
            user_id=request.user.get_user_id() if request.user else None,
            authorization_code=get_authorization_code(request),
            **token_data
        )
        db.session.add(token)
        db.session.commit()

Then revoke the tokens that carry the code:

.. code-block:: python

    class AuthorizationCodeGrant(grants.AuthorizationCodeGrant):
        # ... the methods of the previous example

        def revoke_authorization_code_tokens(self, code, client):
            now = int(time.time())
            Token.query.filter_by(authorization_code=code).update(
                {"access_token_revoked_at": now, "refresh_token_revoked_at": now}
            )
            db.session.commit()

The codes can be stored anywhere, for instance in a database or in a cache.
A used code can be deleted, or kept with a ``used`` flag. If it is kept,
``query_authorization_code`` must not return it.

Two requests can exchange the same code at the same time. Both find the code,
but only one of them can delete it. In the previous example,
``delete_authorization_code`` raises an ``InvalidGrantError`` when the code is
already deleted, so the second request does not get a token. The grant also
calls ``revoke_authorization_code_tokens``, as for any reused code. A lock taken
in ``query_authorization_code`` is not enough if ``save_token`` commits the
transaction, because the commit releases the lock.

Refresh Tokens
~~~~~~~~~~~~~~

By default, the grant issues a refresh token to a client that may use the
``refresh_token`` grant type. The server also needs
``OAUTH2_REFRESH_TOKEN_GENERATOR``. To decide for each code, re-implement
:meth:`~AuthorizationCodeGrant.should_issue_refresh_token`. For instance, to
issue a refresh token only for an ``offline`` scope:

.. code-block:: python

    from authlib.oauth2.rfc6749.util import scope_to_list

    class AuthorizationCodeGrant(grants.AuthorizationCodeGrant):
        # ... the methods of the previous example

        def should_issue_refresh_token(self, client, authorization_code):
            if not client.check_grant_type("refresh_token"):
                return False
            return "offline" in scope_to_list(authorization_code.get_scope() or "")

Implicit Grant
--------------

The implicit grant type is usually used in a browser, when resource
owner granted the access, an access token is issued in the redirect URI,
there is no missing implementation, which means it can be easily registered
with:

.. code-block:: python

    from authlib.oauth2.rfc6749 import grants

    # register it to grant endpoint
    server.register_grant(grants.ImplicitGrant)

The client does not authenticate, because the implicit flow does not use the
token endpoint. Its ``token_endpoint_auth_method`` does not matter.

Resource Owner Password Credentials Grant
-----------------------------------------

The resource owner uses its username and password to exchange an access
token. This grant type should be used only when the client is trustworthy;
implement it with a subclass of
:class:`ResourceOwnerPasswordCredentialsGrant`:

.. code-block:: python

    from authlib.oauth2.rfc6749 import grants

    class PasswordGrant(grants.ResourceOwnerPasswordCredentialsGrant):
        def authenticate_user(self, username, password):
            user = User.query.filter_by(username=username).first()
            if user and user.check_password(password):
                return user

    # register it to grant endpoint
    server.register_grant(PasswordGrant)


Default allowed :ref:`client_auth_methods`: ``client_secret_basic``.
You can add more in the subclass:

.. code-block:: python

    class PasswordGrant(grants.ResourceOwnerPasswordCredentialsGrant):
        TOKEN_ENDPOINT_AUTH_METHODS = [
            'client_secret_basic', 'client_secret_post'
        ]

Client Credentials Grant
------------------------

Client credentials grant type can access public resources and MAYBE the
client's creator's resources, depending on how you issue tokens to this
grant type. It can be easily registered with:

.. code-block:: python

    from authlib.oauth2.rfc6749 import grants

    # register it to grant endpoint
    server.register_grant(grants.ClientCredentialsGrant)

Default allowed :ref:`client_auth_methods`: ``client_secret_basic``.
You can add more in the subclass:

.. code-block:: python

    class ClientCredentialsGrant(grants.ClientCredentialsGrant):
        TOKEN_ENDPOINT_AUTH_METHODS = [
            'client_secret_basic', 'client_secret_post'
        ]

Refresh Token Grant
-------------------

Many OAuth 2 providers do not implement a refresh token endpoint. Authlib
provides it as a grant type; implement it with a subclass of
:class:`RefreshTokenGrant`. The server issues refresh tokens only when
``OAUTH2_REFRESH_TOKEN_GENERATOR`` is set, see :doc:`authorization-server`:

.. code-block:: python

    import time

    from authlib.oauth2.rfc6749 import InvalidGrantError
    from authlib.oauth2.rfc6749 import grants

    class RefreshTokenGrant(grants.RefreshTokenGrant):
        def authenticate_refresh_token(self, refresh_token):
            item = Token.query.filter_by(refresh_token=refresh_token).first()
            if item and item.is_refresh_token_active():
                return item

        def authenticate_user(self, refresh_token):
            return db.session.get(User, refresh_token.user_id)

        def revoke_old_credential(self, refresh_token):
            now = int(time.time())
            revoked = Token.query.filter_by(
                id=refresh_token.id, refresh_token_revoked_at=0
            ).update({'access_token_revoked_at': now, 'refresh_token_revoked_at': now})
            db.session.commit()
            if not revoked:
                raise InvalidGrantError()

    # register it to grant endpoint
    server.register_grant(RefreshTokenGrant)

Two requests can use the same refresh token at the same time. Only one of them
can revoke it. The other one gets an ``invalid_grant`` error, and the grant
calls ``revoke_refresh_token_tokens``, as for any reused refresh token, see
below.

Default allowed :ref:`client_auth_methods`: ``client_secret_basic``.
You can add more in the subclass:

.. code-block:: python

    class RefreshTokenGrant(grants.RefreshTokenGrant):
        TOKEN_ENDPOINT_AUTH_METHODS = [
            'client_secret_basic', 'client_secret_post'
        ]

By default, RefreshTokenGrant will not issue a ``refresh_token`` in the token
response. Developers can change this behavior with:

.. code-block:: python

    class RefreshTokenGrant(grants.RefreshTokenGrant):
        INCLUDE_NEW_REFRESH_TOKEN = True

Reused Refresh Tokens
~~~~~~~~~~~~~~~~~~~~~

With ``INCLUDE_NEW_REFRESH_TOKEN``, each refresh issues a new refresh token and
revokes the old one. If an old refresh token is used again, it may have been
stolen: either the attacker or the legitimate client already used it. Per
:rfc:`9700#section-4.14.2`, the server cannot tell them apart, so it should
revoke the active refresh token. The grant calls
:meth:`~RefreshTokenGrant.revoke_refresh_token_tokens` with the refresh token
string and the client before it denies the request. By default, this method
does nothing, because a client that sends the same request again, for instance
after a network error, must then ask the user for a new authorization.

To revoke the tokens, link the tokens issued for the same grant. For instance,
add a ``grant_id`` column to the ``Token`` model, and fill it in
``save_token``. A token issued by the refresh token grant takes the
``grant_id`` of the previous token, ``request.refresh_token``:

.. code-block:: python

    import uuid

    def save_token(token_data, request):
        if request.refresh_token:
            grant_id = request.refresh_token.grant_id
        else:
            grant_id = uuid.uuid4().hex

        token = Token(
            client_id=request.client.client_id,
            user_id=request.user.get_user_id() if request.user else None,
            grant_id=grant_id,
            **token_data
        )
        db.session.add(token)
        db.session.commit()

Then revoke the tokens that share the ``grant_id`` of the reused refresh token:

.. code-block:: python

    class RefreshTokenGrant(grants.RefreshTokenGrant):
        INCLUDE_NEW_REFRESH_TOKEN = True

        # ... the methods of the previous example

        def revoke_refresh_token_tokens(self, refresh_token, client):
            item = Token.query.filter_by(
                refresh_token=refresh_token, client_id=client.client_id
            ).first()
            if not item:
                return

            now = int(time.time())
            Token.query.filter_by(grant_id=item.grant_id).update(
                {"access_token_revoked_at": now, "refresh_token_revoked_at": now}
            )
            db.session.commit()

Only the tokens of the client that sent the refresh token are revoked. Another
client cannot use the refresh token, so its request is not a sign of theft.

``authenticate_refresh_token`` must not return a revoked refresh token, but
the revoked tokens must be kept, so that a reused one can be found.

.. _flask_oauth2_custom_grant_types:

Custom Grant Types
------------------

It is also possible to create your own grant types. In Authlib, a **Grant**
supports two endpoints:

1. Authorization Endpoint: which can handle requests with ``response_type``.
2. Token Endpoint: which is the endpoint to issue tokens.

Creating a custom grant type with **BaseGrant**:

.. code-block:: python

    from authlib.oauth2.rfc6749.grants import (
        BaseGrant, AuthorizationEndpointMixin, TokenEndpointMixin
    )


    class MyCustomGrant(BaseGrant, AuthorizationEndpointMixin, TokenEndpointMixin):
        GRANT_TYPE = 'custom-grant-type-name'

        def validate_authorization_request(self):
            # only needed if using AuthorizationEndpointMixin
            ...

        def create_authorization_response(self, redirect_uri, grant_user):
            # only needed if using AuthorizationEndpointMixin
            # return an AuthorizationResponse(redirect_uri, params)
            ...

        def validate_token_request(self):
            # only needed if using TokenEndpointMixin
            ...

        def create_token_response(self):
            # only needed if using TokenEndpointMixin
            # return a JsonResponse(token)
            ...

In ``validate_token_request``, resolve the requested scope with
``self.resolve_scope()``. It calls ``client.get_allowed_scope()``, which gives
the default scope of a request without scope, per :rfc:`6749#section-3.3`. It
raises ``InvalidScopeError`` when ``client.get_allowed_scope()`` returns
``None``. Pass the result to ``self.generate_token()``:

.. code-block:: python

    class MyCustomGrant(BaseGrant, TokenEndpointMixin):
        def validate_token_request(self):
            ...
            self.request.scope = self.resolve_scope(self.request.payload.scope)

        def create_token_response(self):
            token = self.generate_token(
                user=self.request.user, scope=self.request.scope
            )
            ...

The token generator does not give a default scope. It only removes the scopes
that the client may not use.

For a better understanding, you can read the source code of the built-in
grant types. And there are extended grant types defined by other specs:

1. :ref:`jwt_grant_type`


.. _flask_oauth2_grant_extensions:

Grant Extensions
----------------

.. versionadded:: 0.10

Grants can accept extensions. Developers can pass extensions when registering
grants. For instance, there is the ``CodeChallenge`` extension in Authlib:

.. code-block:: python

    server.register_grant(AuthorizationCodeGrant, [CodeChallenge()])

Learn more about ``CodeChallenge`` at :ref:`specs/rfc7636`.

An extension that adds parameters to the authorization request declares them,
with their JSON types. The server rejects a request that repeats one of them:

.. code-block:: python

    class MyExtension:
        def __call__(self, grant):
            grant.register_authorization_parameters({"my_parameter": str})

.. invisible-code-block: python

    db.create_all()
    user = User(username="alice", password="secret")
    db.session.add(user)
    db.session.commit()
    client = Client(user_id=user.id, client_id="client-id", client_secret="client-secret")
    client.set_client_metadata({"grant_types": ["password", "refresh_token"], "scope": "profile"})
    db.session.add(client)
    db.session.commit()
    http = app.test_client()

    response = http.post(
        "/test/token",
        data={"grant_type": "password", "username": "alice", "password": "secret"},
        auth=("client-id", "client-secret"),
    )
    assert response.status_code == 200, response.json

    data = {"grant_type": "refresh_token", "refresh_token": response.json["refresh_token"]}
    response = http.post("/test/token", data=data, auth=("client-id", "client-secret"))
    assert response.status_code == 200, response.json

    response = http.post("/test/token", data=data, auth=("client-id", "client-secret"))
    assert response.status_code == 400, "the old refresh token is still accepted"
