.. _starlette_client:

Starlette Integration
=====================

.. meta::
    :description: The built-in Starlette integrations for OAuth 2.0
        and OpenID Connect clients, powered by Authlib.

.. module:: authlib.integrations.starlette_client
    :noindex:

Starlette_ is a lightweight ASGI framework/toolkit, which is ideal for
building high performance asyncio services.

.. _Starlette: https://starlette.dev/

This documentation covers OAuth 2.0 and OpenID Connect Client support for
Starlette. Because all the frameworks integrations share the same API, it is
best to:

Read :ref:`frameworks_clients` at first.

The difference between Starlette and Flask/Django integrations is Starlette
is **async**. We will use ``await`` for the functions we need to call. But
first, let's create an :class:`OAuth` instance:

.. code-block:: python

    from authlib.integrations.starlette_client import OAuth

    oauth = OAuth()

The common use case for OAuth is authentication, e.g. let your users log in
with Twitter, GitHub, Google etc.

Register Remote Apps
--------------------

``oauth.register`` is the same as :ref:`frameworks_clients`:

.. code-block:: python

    oauth.register(
        'google',
        client_id='Your Google client ID',
        client_secret='Your Google client secret',
        server_metadata_url='https://accounts.google.com/.well-known/openid-configuration',
    )

However, unlike Flask/Django, Starlette OAuth registry uses HTTPX2
:class:`~authlib.integrations.httpx_client.AsyncOAuth2Client` as the OAuth 2.0
backend. While Flask and Django are using the Requests version of
:class:`~authlib.integrations.requests_client.OAuth2Session`.

Routes for Authorization
------------------------

Just like the examples in :ref:`frameworks_clients`, but Starlette is **async**,
the routes for authorization should look like:

.. code-block:: python

    from starlette.responses import RedirectResponse

    async def login_via_google(request):
        google = oauth.create_client('google')
        redirect_uri = request.url_for('authorize_google')
        return await google.authorize_redirect(request, redirect_uri)

    async def authorize_google(request):
        google = oauth.create_client('google')
        token = await google.authorize_access_token(request)
        # do something with the token and userinfo
        return RedirectResponse('/')

    app.add_route('/login/google', login_via_google)
    app.add_route('/auth/google', authorize_google)

Starlette OpenID Connect
------------------------

An OpenID Connect client is no different than a normal OAuth 2.0 client, just add
``openid`` scope when ``.register``. The built-in Starlette OAuth client will handle
everything automatically:

.. code-block:: python

    oauth.register(
        'google',
        client_id='Your Google client ID',
        client_secret='Your Google client secret',
        server_metadata_url='https://accounts.google.com/.well-known/openid-configuration',
        client_kwargs={'scope': 'openid profile email'}
    )

When we get the returned token:

.. skip: next "fragment of the callback view"

.. code-block:: python

    token = await oauth.google.authorize_access_token(request)

There should be a ``id_token`` in the response. Authlib has called `.parse_id_token`
automatically, we can get ``userinfo`` in the ``token``:

.. skip: next "fragment of the callback view"

.. code-block:: python

    userinfo = token['userinfo']

When the authorization request includes a nonce, the ID Token must contain the
same nonce. An ID Token claim ``nonce_supported=false`` does not disable this
check. Applications requiring a provider-specific compatibility exception must
implement that policy explicitly for the trusted provider; do not derive it from
claims in the received token. Passing ``nonce=None`` to ``parse_id_token()`` omits
nonce validation and should only be used when the application has deliberately
chosen a flow without an expected nonce.

The ID Token signature is checked with the algorithms of the provider
``id_token_signing_alg_values_supported`` metadata, or ``RS256`` when this
metadata is missing. Unsigned ID Tokens are always refused. If your provider
uses another algorithm and does not publish this metadata, set it when you
register the client. For ``HS256``, also add the client secret as an ``oct``
key in ``jwks``.

RP-Initiated Logout
-------------------

To implement `OpenID Connect RP-Initiated Logout`_, use the ``logout_redirect`` method
to redirect users to the provider's end session endpoint:

.. code-block:: python

    async def logout(request):
        # Retrieve the ID token you stored during login
        id_token = request.session.pop('id_token', None)
        redirect_uri = request.url_for('logged_out')
        return await oauth.google.logout_redirect(
            request,
            post_logout_redirect_uri=str(redirect_uri),
            id_token_hint=id_token,
        )

    async def logged_out(request):
        state_data = await oauth.google.validate_logout_response(request)
        return PlainTextResponse('You have been logged out.')

    app.add_route('/logout', logout)
    app.add_route('/logged-out', logged_out)

.. _OpenID Connect RP-Initiated Logout: https://openid.net/specs/openid-connect-rpinitiated-1_0.html

The ``logout_redirect`` method accepts:

- ``request``: The Starlette request object (required)
- ``post_logout_redirect_uri``: Where to redirect after logout (must be registered with the provider)
- ``id_token_hint``: The ID token previously issued (recommended)
- ``state``: Opaque value for CSRF protection (generated when ``post_logout_redirect_uri`` is given and ``state`` is not)
- ``client_id``: OAuth 2.0 Client Identifier (optional)
- ``logout_hint``: Hint about the user logging out (optional)
- ``ui_locales``: Preferred languages for the logout UI (optional)

.. note::

    You must store the ``id_token`` during login to use it later for logout.
    The ``id_token`` is available in ``token['id_token']`` after calling
    ``authorize_access_token()``.

.. _starlette_client_cache:

Run Several Instances
---------------------

A login takes two requests, and Authlib must remember some data between them:

1. ``authorize_redirect`` sends the user to the provider. Authlib saves the
   PKCE ``code_verifier``, the ``nonce`` and the ``redirect_uri``.
2. The provider sends the user back to your callback. ``authorize_access_token``
   reads this data to finish the login.

Behind a load balancer, a different instance of your application can receive
the second request. It must be able to read the data that the first one saved.

By default, Authlib saves this data in ``request.session``. The
``SessionMiddleware`` of Starlette keeps the session in a cookie, so this works
with several instances if they all use the same ``secret_key``. But this cookie
is signed, not encrypted: the user can read the ``code_verifier`` and the
``nonce`` in it.

To keep this data on your servers, give a cache to :class:`OAuth`. All the
instances must share it, for instance with Redis or a database. A cache that
stays in the memory of one instance does not work.

``logout_redirect`` and ``validate_logout_response`` work the same way, and use
the same cache.

Write a Shared Cache
~~~~~~~~~~~~~~~~~~~~

A cache is an object with three ``async`` methods:

- ``get(key)`` returns the saved value, or ``None`` if the key does not exist or
  has expired.
- ``set(key, value, expires_in)`` saves the value, a JSON string, for
  ``expires_in`` seconds. Authlib keeps it for one hour.
- ``delete(key)`` removes the value. Authlib calls it after it reads the value
  in the callback. When the user cancels the login, Authlib does not call it,
  and the value stays until it expires.

Here is a cache that uses Redis:

.. code-block:: python

    class RedisCache:
        def __init__(self, redis):
            self.redis = redis

        async def get(self, key):
            return await self.redis.get(key)

        async def set(self, key, value, expires_in):
            await self.redis.set(key, value, ex=expires_in)

        async def delete(self, key):
            await self.redis.delete(key)

Give it to the registry:

.. skip: next "requires a Redis server"

.. code-block:: python

    from redis.asyncio import Redis

    cache = RedisCache(Redis.from_url('redis://localhost:6379'))
    oauth = OAuth(cache=cache)

.. invisible-code-block: python

    class FakeRedis:
        def __init__(self):
            self.values = {}

        async def get(self, key):
            return self.values.get(key)

        async def set(self, key, value, ex):
            assert ex == 3600
            self.values[key] = value

        async def delete(self, key):
            self.values.pop(key, None)

    redis = FakeRedis()
    cache = RedisCache(redis)

    oauth = OAuth(cache=cache)
    oauth.register(
        'google',
        client_id='Your Google client ID',
        client_secret='Your Google client secret',
        server_metadata_url='https://accounts.google.com/.well-known/openid-configuration',
        client_kwargs={'scope': 'openid profile email'},
    )

Then register your clients and write your routes as before.

Redis removes the expired values itself. If you use a database, save the
expiration time with each value. ``get`` must return ``None`` for an expired
value. Many users never finish their login, so also delete the expired rows
regularly.

The Session Is Still Required
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

With a cache, the session only keeps a small marker for each login. In the
callback, Authlib checks that the session has this marker. This proves that the
same browser started the login. Without this check, an attacker could make a
user finish a login that the attacker started, see :rfc:`6749#section-10.12`.

So keep the ``SessionMiddleware``, with the same ``secret_key`` on all the
instances:

.. invisible-code-block: python

    import os

    os.environ['SECRET_KEY'] = 'secret-key'

.. code-block:: python

    import os

    from starlette.applications import Starlette
    from starlette.middleware import Middleware
    from starlette.middleware.sessions import SessionMiddleware

    app = Starlette(middleware=[
        Middleware(SessionMiddleware, secret_key=os.environ['SECRET_KEY']),
    ])

If the provider uses the ``form_post`` response mode, it sends the user back
with a ``POST`` request from its own site. By default, browsers do not send the
session cookie with this request, and Authlib refuses the login with
``mismatching_state``. Add ``same_site='none'`` and ``https_only=True`` to the
``SessionMiddleware``. Other sites can then send requests with the session
cookie, so protect your forms against CSRF.

.. invisible-code-block: python

    del os.environ['SECRET_KEY']

Check the Redirect URI
~~~~~~~~~~~~~~~~~~~~~~

Often, the load balancer receives HTTPS requests, and sends them to the instances
with HTTP. Then ``request.url_for`` returns an ``http://`` URL, and the provider
refuses it. Configure your ASGI server to trust the ``X-Forwarded-Proto`` header
of the load balancer, and only of the load balancer. With Uvicorn, use
``--forwarded-allow-ips``.

.. _starlette_client_own_data:

Keep Your Own Data During the Login
-----------------------------------

You may need to remember something during the login, for instance the plan that
the user chose before they logged in.

Do not pass this data to ``authorize_redirect``. Authlib does not save the extra
arguments: it adds them to the URL of the provider. The provider and the user
can read them, and you do not get them back in the callback.

Instead, save the data yourself. The ``state`` parameter identifies one login,
and the provider sends it back to your callback. Create the ``state``, and use it
in the key of your data. This example saves the data in the ``cache`` of
:ref:`starlette_client_cache`:

.. code-block:: python

    import json

    from authlib.common.security import generate_token
    from starlette.responses import RedirectResponse

    async def login_via_google(request):
        state = generate_token()
        data = {'plan': request.query_params.get('plan')}
        await cache.set(f'login_{state}', json.dumps(data), 3600)

        redirect_uri = request.url_for('authorize_google')
        return await oauth.google.authorize_redirect(request, redirect_uri, state=state)

    async def authorize_google(request):
        # Authlib checks the state here, so read your data after this line
        token = await oauth.google.authorize_access_token(request)

        key = f"login_{request.query_params['state']}"
        value = await cache.get(key)
        await cache.delete(key)
        data = json.loads(value) if value else {}
        # do something with the token and data.get('plan')
        return RedirectResponse('/')

    app.add_route('/login/google', login_via_google)
    app.add_route('/auth/google', authorize_google)

- Always create the ``state`` with ``generate_token``. It protects the login, so
  it must be random and different for each login. Never put your data in it.
- The data can be missing in the callback, if it has expired.
- With the ``form_post`` response mode, read the ``state`` with
  ``(await request.form())['state']``.
- Without a cache, you can save small data in ``request.session``, with the same
  key. The user can read it there. Remove it in the callback, because the size
  of a cookie is limited.
- The data comes from the request of the user. Check it before you use it, like
  any other user input.

.. invisible-code-block: python

    from starlette.testclient import TestClient

    http = TestClient(app)
    response = http.get('/login/google?plan=gold', follow_redirects=False)
    assert 'gold' not in response.headers['location']
    [saved] = [v for k, v in redis.values.items() if k.startswith('login_')]
    assert json.loads(saved) == {'plan': 'gold'}
    callback = consent(response.headers['location'])
    response = http.get(callback, follow_redirects=False)
    assert response.headers['location'] == '/'
    assert redis.values == {}

Examples
--------

We have Starlette demos at https://github.com/authlib/demo-oauth-client

1. `Starlette Google login <https://github.com/authlib/demo-oauth-client/tree/master/starlette-google-login>`_

.. invisible-code-block: python

    from starlette.testclient import TestClient

    http = TestClient(app)
    response = http.get("/login/google", follow_redirects=False)
    callback = consent(response.headers["location"])
    response = http.get(callback, follow_redirects=False)
    assert response.status_code == 307, response.text
    assert response.headers["location"] == "/"
