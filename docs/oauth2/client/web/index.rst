.. _frameworks_clients:

Web Clients
===========

.. module:: authlib.integrations
    :noindex:

This documentation covers OAuth 2.0 integrations for Python Web Frameworks like:

* Django: The web framework for perfectionists with deadlines
* Flask: The Python micro framework for building web applications
* Starlette: The little ASGI framework that shines


Authlib shares a common API design among these web frameworks. Instead
of introducing them one by one, this documentation contains the common
usage for them all.

We start with creating a registry with the ``OAuth`` class:

.. code-block:: python

    # for Flask framework
    from authlib.integrations.flask_client import OAuth

    # for Django framework
    from authlib.integrations.django_client import OAuth

    # for Starlette framework
    from authlib.integrations.starlette_client import OAuth

    oauth = OAuth()

.. invisible-code-block: python

    from authlib.integrations.django_client import OAuth

    oauth = OAuth()

There are little differences among each framework, you can read their
documentation later:

1. :class:`flask_client.OAuth` for :ref:`flask_client`
2. :class:`django_client.OAuth` for :ref:`django_client`
3. :class:`starlette_client.OAuth` for :ref:`starlette_client`

The common use case for OAuth is authentication, e.g. let your users log in
with GitHub, Google etc.

Using OAuth 2.0 to Log In
-------------------------

For instance, GitHub is an OAuth 2.0 service, you want your users to log in
your website with GitHub.

The first step is register a remote application on the ``OAuth`` registry via
``oauth.register`` method:

.. code-block:: python

    oauth.register(
        name='github',
        client_id='{{ your-github-client-id }}',
        client_secret='{{ your-github-client-secret }}',
        access_token_url='https://github.com/login/oauth/access_token',
        access_token_params=None,
        authorize_url='https://github.com/login/oauth/authorize',
        authorize_params=None,
        api_base_url='https://api.github.com/',
        client_kwargs={'scope': 'user:email'},
    )

The first parameter in ``register`` method is the **name** of the remote
application. You can access the remote application with:

.. code-block:: python

    github = oauth.create_client('github')
    # or simply with
    github = oauth.github

Registering the same name again replaces the remote application in
``oauth.github`` and ``oauth.create_client('github')``. A client object you
got before keeps the old configuration. Use ``oauth.remove_client('github')``
to remove the remote application.

The configuration of those parameters can be loaded from the framework
configuration. Each framework has its own config system, read the framework
specified documentation later.

The ``client_kwargs`` is a dict configuration to pass extra parameters to
:ref:`OAuth 2 Session <oauth_2_session>`, you can pass extra parameters like:

.. code-block:: python

    client_kwargs = {
        'scope': 'profile',
        'token_endpoint_auth_method': 'client_secret_basic',
        'token_placement': 'header',
    }

There are several ``token_endpoint_auth_method``, get a deep inside the
:ref:`client_auth_methods`.

Any other keyword argument accepted by ``OAuth2Session`` can be passed the
same way. For example, ``leeway`` is the number of seconds before the actual
expiration of an access token at which the token is considered expired and is
refreshed (the default is 60):

.. code-block:: python

    client_kwargs = {
        'scope': 'profile',
        'leeway': 30,
    }

This ``leeway`` only affects access token expiration. The clock skew tolerated
when validating the claims of an ``id_token`` (``exp``, ``iat`` and so on) is a
separate setting. It defaults to 120 seconds and is passed to
``authorize_access_token``:

.. skip: next "fragment of the callback view"

.. code-block:: python

    token = oauth.github.authorize_access_token(request, leeway=30)

To send HTTP headers with every request to the provider, for instance through
a gateway that requires them, pass ``headers``. They are also sent with the
``server_metadata_url`` and ``jwks_uri`` requests. They are sent to every host
the client contacts, so only put a secret there if all the endpoints are behind
the gateway:

.. code-block:: python

    client_kwargs = {
        'scope': 'profile',
        'headers': {'X-Api-Key': '...'},
    }

To check the provider certificate against your own certificate authority, pass
``verify``. It also applies to the ``server_metadata_url`` and ``jwks_uri``
requests. With the Flask and Django integrations, give the path of the CA
bundle:

.. code-block:: python

    client_kwargs = {
        'scope': 'profile',
        'verify': '/path/to/ca-bundle.pem',
    }

With the Starlette and FastAPI integrations, HTTPX expects an SSL context:

.. skip: next "the CA bundle file does not exist"

.. code-block:: python

    import ssl

    client_kwargs = {
        'scope': 'profile',
        'verify': ssl.create_default_context(cafile='/path/to/ca-bundle.pem'),
    }

Routes for Authorization
~~~~~~~~~~~~~~~~~~~~~~~~

After configuring the ``OAuth`` registry and the remote application, the
rest steps are much simpler. The only required parts are routes:

1. redirect to 3rd party provider (GitHub) for authentication
2. redirect back to your website to fetch access token and profile

Here is the example for GitHub login:

.. code-block:: python

    def login(request):
        github = oauth.create_client('github')
        redirect_uri = 'https://example.com/authorize'
        return github.authorize_redirect(request, redirect_uri)

    def authorize(request):
        token = oauth.github.authorize_access_token(request)
        resp = oauth.github.get('user', token=token)
        resp.raise_for_status()
        profile = resp.json()
        # do something with the token and profile
        return '...'

.. invisible-code-block: python

    from urllib.parse import urlsplit

    from django.contrib.sessions.backends.cache import SessionStore
    from django.test import RequestFactory

    factory = RequestFactory()
    session = SessionStore()
    request = factory.get("/login")
    request.session = session
    callback = urlsplit(consent(login(request)["Location"]))
    request = factory.get(f"{callback.path}?{callback.query}")
    request.session = session
    assert authorize(request) == "..."

The two routes take part in this flow:

.. mermaid::

    sequenceDiagram
        autonumber
        participant User as User's browser<br/>(User Agent)
        participant App as Your website<br/>(Client)
        participant AS as GitHub<br/>(Authorization Server)
        participant API as GitHub API<br/>(Resource Server)

        User->>App: GET /login
        Note over App: authorize_redirect()
        App-->>User: 302 Found → /login/oauth/authorize
        User->>AS: GET /login/oauth/authorize?state=…
        Note over User,AS: The user logs in and approves
        AS-->>User: 303 See Other → /authorize?code=…&state=…
        User->>App: GET /authorize?code=…&state=…
        Note over App: authorize_access_token()
        App->>AS: POST /login/oauth/access_token (code)
        AS-->>App: 200 OK + access token
        Note over App: oauth.github.get('user')
        App->>API: GET /user (bearer token)
        API-->>App: 200 OK + profile
        App-->>User: 200 OK

1. The user clicks a login button. The browser calls the ``login`` route.
2. ``authorize_redirect()`` generates a ``state`` and saves it in the session
   for one hour, with the ``redirect_uri``. It then redirects the browser to
   ``authorize_url``. With PKCE, it also saves a ``code_verifier``. With the
   ``openid`` scope, it also saves a ``nonce``.
3. The browser opens the GitHub authorization page. The user logs in and
   approves the access.
4. GitHub redirects the browser to ``redirect_uri``, with a ``code`` and the
   ``state``.
5. The browser calls the ``authorize`` route.
6. ``authorize_access_token()`` checks the ``state`` against the session. It
   raises ``MismatchingStateError`` if they do not match, or if the ``state``
   has expired. It then sends the ``code`` to ``access_token_url``, with the
   client credentials.
7. GitHub returns the access token. With the ``openid`` scope,
   ``authorize_access_token()`` also validates the ID Token.
8. ``oauth.github.get('user', token=token)`` calls the API. The ``user`` path
   is relative to ``api_base_url``.
9. The GitHub API returns the user profile.
10. The ``authorize`` route returns its response to the browser.

The ``/login`` path is an example.

After user confirmed on GitHub authorization page, it will redirect
back to your website ``authorize``. In this route, you can get your
user's GitHub profile information, you can store the user information
in your database, mark your user as logged in and etc.

Client Authentication Methods
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

When fetching access token, the authorization server will require a client
authentication, Authlib provides **three default methods** defined by RFC 7591:

- ``client_secret_basic``
- ``client_secret_post``
- ``none``

But if the remote provider does not support these three methods, we need to
register our own authentication methods, like :ref:`oauth2_client_auth`:

.. code-block:: python

    from authlib.oauth2.rfc7523 import ClientSecretJWT

    oauth.register(
        'name',
        client_id='your-client-id',
        client_secret='your-client-secret',
        client_auth_methods=[
            ClientSecretJWT(token_endpoint),  # client_secret_jwt
        ]
    )

.. versionadded:: v0.15

    Starting from v0.15, developers can add custom authentication methods
    directly to token endpoint:

    .. code-block:: python

        oauth.register(
            'name',
            client_id='your-client-id',
            client_secret='your-client-secret',
            token_endpoint_auth_method=ClientSecretJWT(token_endpoint),
        )

Identity providers may cap the lifetime of the client assertion. Auth0,
for instance, rejects ``client_secret_jwt`` and ``private_key_jwt``
assertions that live longer than 5 minutes. Both classes accept an
``expires_in`` parameter (in seconds) for that:

.. invisible-code-block: python

    def load_private_key():
        return rsa_key("private")

.. code-block:: python

    from authlib.oauth2.rfc7523 import PrivateKeyJWT

    # the private key of the client, as a joserfc key or a PEM string
    private_key = load_private_key()

    oauth.register(
        'name',
        client_id='your-client-id',
        client_secret=private_key,
        token_endpoint_auth_method=PrivateKeyJWT(
            token_endpoint, expires_in=300
        ),
    )

Accessing OAuth Resources
-------------------------

.. note::

    If your application ONLY needs login via 3rd party services like
    Google, Facebook and GitHub to login, you DON'T need to
    create the token database.

There are also chances that you need to access your user's 3rd party
OAuth provider resources. For instance, you want to display the logged
in user's GitHub repositories. You will use **access token** to fetch
the resources:

.. code-block:: python

    def get_github_repositories(request):
        token = OAuth2Token.find(
            name='github',
            user=request.user
        )
        # API URL: https://api.github.com/user/repos
        resp = oauth.github.get('user/repos', token=token.to_token())
        resp.raise_for_status()
        return resp.json()

In this case, we need a place to store the access token in order to use
it later. Usually we will save the token into database. In the previous
**Routes for Authorization** ``authorize`` part, we can save the token into
database.


Design Database
~~~~~~~~~~~~~~~

Here are some hints on how to design the OAuth 2.0 token database:

.. skip: next "uses your database models"

.. code-block:: python

    class OAuth2Token(Model):
        name = String(length=40)
        token_type = String(length=40)
        access_token = String(length=200)
        refresh_token = String(length=200)
        expires_at = PositiveIntegerField()
        user = ForeignKey(User)

        def to_token(self):
            return dict(
                access_token=self.access_token,
                token_type=self.token_type,
                refresh_token=self.refresh_token,
                expires_at=self.expires_at,
            )


And then we can save user's access token into database when user was redirected
back to our ``authorize`` page.


Fetch User OAuth Token
~~~~~~~~~~~~~~~~~~~~~~

You can always pass a ``token`` parameter to the remote application request
methods, like:

.. skip: next "uses your database models"

.. code-block:: python

    token = OAuth2Token.find(name='github', user=request.user)
    oauth.github.get(url, token=token)
    oauth.github.post(url, token=token)
    oauth.github.put(url, token=token)
    oauth.github.delete(url, token=token)

However, it is not a good practice to query the token database in every request
function. Authlib provides a way to fetch current user's token automatically for
you, just ``register`` with ``fetch_token`` function:

.. code-block:: python

    def fetch_github_token(request):
        token = OAuth2Token.find(
            name='github',
            user=request.user
        )
        return token.to_token()

    # we can registry this ``fetch_token`` with oauth.register
    oauth.register(
        'github',
        # ...
        fetch_token=fetch_github_token,
    )

There is also a shared way to fetch token:

.. code-block:: python

    def fetch_token(name, request):
        token = OAuth2Token.find(
            name=name,
            user=request.user
        )
        return token.to_token()

    # initialize OAuth registry with this fetch_token function
    oauth = OAuth(fetch_token=fetch_token)

Now, developers don't have to pass a ``token`` in the HTTP requests,
instead, they can pass the ``request``:

.. code-block:: python

    def get_github_repos(request):
        resp = oauth.github.get('user/repos', request=request)
        resp.raise_for_status()
        return resp.json()


.. note:: Flask is different, you don't need to pass the ``request`` either.


OAuth 2.0 Enhancement
---------------------

OAuth 1.0 is a protocol, while OAuth 2.0 is a framework. There are so many
features in OAuth 2.0 than OAuth 1.0. This section is designed for
OAuth 2.0 specially.


Auto Update Token
~~~~~~~~~~~~~~~~~

In OAuth 1.0, access token never expires. But in OAuth 2.0, a token can expire. If
there is a ``refresh_token`` value, Authlib will auto update the access token if
it is expired.

We do this by passing a ``update_token`` function to ``OAuth`` registry:

.. code-block:: python

    def update_token(name, token, refresh_token=None, access_token=None):
        if refresh_token:
            item = OAuth2Token.find(name=name, refresh_token=refresh_token)
        elif access_token:
            item = OAuth2Token.find(name=name, access_token=access_token)
        else:
            return

        # update old token
        item.access_token = token['access_token']
        item.refresh_token = token.get('refresh_token')
        item.expires_at = token['expires_at']
        item.save()

    oauth = OAuth(update_token=update_token)

In this way, OAuth 2.0 integration will update expired token automatically. There is
also a **signal** way to update token. Checkout the frameworks documentation.


OAuth 2.0 Code Challenge
~~~~~~~~~~~~~~~~~~~~~~~~

Adding ``code_challenge`` provided by :ref:`specs/rfc7636` is simple. You
register your remote app with a ``code_challenge_method`` in ``client_kwargs``:

.. code-block:: python

    oauth.register(
        'example',
        client_id='Example Client ID',
        client_secret='Example Client Secret',
        access_token_url='https://example.com/oauth/access_token',
        authorize_url='https://example.com/oauth/authorize',
        api_base_url='https://api.example.com/',
        client_kwargs={'code_challenge_method': 'S256'},
    )

The supported methods are ``S256`` and ``plain``. Prefer ``S256``, per
:rfc:`RFC 9700 §2.1.1 <9700#section-2.1.1>`. Use ``plain`` only for a provider that does not
support ``S256``.


Compliance Fix for OAuth 2.0
~~~~~~~~~~~~~~~~~~~~~~~~~~~~

For non standard OAuth 2.0 service, you can pass a ``compliance_fix`` when
``.register``. For example, Slack has a compliance problem, we can construct
a method to fix the requests session:

.. code-block:: python

    def slack_compliance_fix(session):
        def _fix(resp):
            resp.raise_for_status()
            token = resp.json()
            # slack returns no token_type
            token['token_type'] = 'Bearer'
            resp._content = to_unicode(json.dumps(token)).encode('utf-8')
            return resp
        session.register_compliance_hook('access_token_response', _fix)

Then pass this ``slack_compliance_fix`` into ``.register`` parameters:

.. code-block:: python

    oauth.register(
        'slack',
        client_id='...',
        client_secret='...',
        compliance_fix=slack_compliance_fix,
    )

Find all the available compliance hooks at :ref:`compliance_fix_oauth2`.


OpenID Connect & UserInfo
-------------------------

When logging in with OpenID Connect, "access_token" is not what developers
want. Instead, what developers want is **user info**, Authlib wrap it with
:class:`~authlib.oidc.core.UserInfo`.

There are two ways to fetch **userinfo** from 3rd party providers. If the
provider supports OpenID Connect, we can get the user info from the returned
``id_token``.


userinfo_endpoint
~~~~~~~~~~~~~~~~~

Passing a ``userinfo_endpoint`` when ``.register`` remote client:

.. code-block:: python

    oauth.register(
        'google',
        client_id='...',
        client_secret='...',
        userinfo_endpoint='https://openidconnect.googleapis.com/v1/userinfo',
    )

And later, when the client has obtained the access token, we can call:

.. code-block:: python

    def authorize(request):
        token = oauth.google.authorize_access_token(request)
        user = oauth.google.userinfo(token=token)
        return '...'

When the provider returns an ID token, the token returned by
``authorize_access_token`` holds its claims in ``token["userinfo"]``. When
``userinfo()`` uses this token, the ``sub`` of the response must be the
``sub`` of the ID token (`OpenID Connect Core §5.3.2`_). Otherwise,
``userinfo()`` raises an ``OAuthError``. This applies whether the token is
passed with ``token=``, or found by the client.


Signed UserInfo Responses
~~~~~~~~~~~~~~~~~~~~~~~~~

A provider can return the UserInfo claims as a signed JWT, with the
``application/jwt`` content type (`OpenID Connect Core §5.3.2`_).
``userinfo()`` then verifies the signature with the provider JWK set, as for
the ID token. It also checks that the ``sub``, ``iss`` and ``aud`` claims are
present, and that ``iss`` and ``aud`` match the issuer and the client ID.

The accepted algorithms come from ``userinfo_signing_alg_values_supported`` in
the provider metadata. Without this metadata, the default algorithms of
joserfc are accepted. The keys come from the provider JWK set, so HMAC
signatures made with the client secret are not supported. A client that registered a
``userinfo_signed_response_alg`` with the provider can pass it to
``register``. Only this algorithm is then accepted, and a JSON response is
refused:

.. code-block:: python

    oauth.register(
        'example',
        server_metadata_url='https://example.com/.well-known/openid-configuration',
        userinfo_signed_response_alg='ES256',
        client_kwargs={'scope': 'openid profile'},
    )

When the UserInfo response is invalid, ``userinfo()`` raises
``InvalidUserInfoError``, an ``OAuthError``. Its ``description`` attribute
tells what failed.

Encrypted UserInfo responses are not supported.

.. _`OpenID Connect Core §5.3.2`: https://openid.net/specs/openid-connect-core-1_0.html#UserInfoResponse


Parsing ``id_token``
~~~~~~~~~~~~~~~~~~~~

For OpenID Connect provider, when ``.authorize_access_token``, the provider
will include a ``id_token`` in the response. This ``id_token`` contains the
``UserInfo`` we need so that we don't have to fetch userinfo endpoint again.

The ``id_token`` is a JWT. Frameworks integrations decode and validate it
automatically if configurations are correct.

A simple solution is to provide the OpenID Connect Discovery Endpoint:

.. code-block:: python

    oauth.register(
        'google',
        client_id='...',
        client_secret='...',
        server_metadata_url='https://accounts.google.com/.well-known/openid-configuration',
        client_kwargs={'scope': 'openid email profile'},
    )

The discovery endpoint provides all the information we need so that we don't
have to add ``authorize_url`` and ``access_token_url``.

The client checks that the ``issuer`` of the discovery document is the issuer
the URL is built from, per :rfc:`RFC 8414 §3.3 <8414#section-3.3>` and
`OpenID Connect Discovery §4.3`_. Otherwise, it raises
``MismatchingIssuerError``. This stops a server from using the issuer of
another provider. A URL without a ``/.well-known/`` path is not checked.

Some providers serve another issuer:

* the Microsoft multi-tenant endpoints, such as ``common`` and
  ``organizations``, serve ``https://login.microsoftonline.com/{tenantid}/v2.0``;
* a Microsoft tenant given by its domain name serves the issuer of the tenant
  ID;
* Azure AD v1 and Azure AD B2C serve an issuer on another path or host;
* a server reached through an internal host name, for instance in Docker,
  serves its public issuer.

Pass this issuer to ``register``, or set ``{name}_ISSUER`` in the
configuration. The document must then have exactly this issuer:

.. code-block:: python

    oauth.register(
        'keycloak',
        client_id='...',
        client_secret='...',
        issuer='http://localhost:8080/realms/example',
        server_metadata_url='http://keycloak:8080/realms/example/.well-known/openid-configuration',
        client_kwargs={'scope': 'openid email profile'},
    )

This issuer is also the expected ``iss`` claim of the ID token. With the
Microsoft multi-tenant endpoints, the ``iss`` claim has the tenant ID, so check
it yourself with the ``claims_options`` parameter of ``authorize_access_token``.

Only pass the issuer of a provider you know. When the discovery URL comes from
another server, for instance from the metadata of a protected resource
(:rfc:`9728`), let the client check it.

.. _`OpenID Connect Discovery §4.3`: https://openid.net/specs/openid-connect-discovery-1_0.html#ProviderConfigurationValidation

Check out our client example: https://github.com/authlib/demo-oauth-client

Without a discovery endpoint, pass the missing values to ``register``:

* authorize_url
* access_token_url
* issuer, to check the ``iss`` claim of the ID token
* jwks_uri

``jwks_uri`` is the URL of the provider's public JWKs. ``jwks`` can replace
``jwks_uri`` and hold the keys directly:

.. code-block:: python

    oauth.register(
        'google',
        client_id='...',
        client_secret='...',
        access_token_url='https://example.com/oauth/access_token',
        authorize_url='https://example.com/oauth/authorize',
        issuer='https://example.com',
        jwks={"keys": [...]}
    )

When the ``id_token`` is invalid, ``authorize_access_token`` raises
``InvalidIDTokenError``. It is an ``OAuthError``. Its ``error`` and
``description`` attributes tell what failed, for instance ``expired_token`` or
``invalid_claim``::

    from authlib.integrations.base_client import InvalidIDTokenError

    try:
        token = oauth.google.authorize_access_token(request)
    except InvalidIDTokenError as error:
        return f"Login failed: {error.description}", 400


Custom claims
~~~~~~~~~~~~~

``token['userinfo']`` is a ``UserInfo`` object built from every claim in the
validated ``id_token``, so custom claims are available like any standard
claim:

.. skip: next "fragment of the callback view"

.. code-block:: python

    token = oauth.google.authorize_access_token(request)
    userinfo = token['userinfo']
    organization = userinfo.get('organization')

This only works when the provider puts the claim in the ``id_token`` itself.
Many providers expose extra claims only through the userinfo endpoint, or only
when the matching scope is requested. In that case, add the scope to
``client_kwargs`` and fetch the claims with the access token:

.. skip: next "fragment of the callback view"

.. code-block:: python

    oauth.register(
        'organization',
        server_metadata_url='https://example.com/.well-known/openid-configuration',
        client_kwargs={'scope': 'openid email profile organization'},
    )

    token = oauth.organization.authorize_access_token(request)
    userinfo = oauth.organization.userinfo(token=token)

Check the provider's documentation for the scope names and the claims each
endpoint returns.

Validating the claims
~~~~~~~~~~~~~~~~~~~~~

Authlib validates the claims of the ``id_token``, with ``CodeIDToken`` for the
authorization code flow. Some providers send a claim in a form that the
specification does not allow. For instance, ``amr`` must be an array of
strings (OpenID Connect Core §2), but a provider may send a single string. To
accept it, subclass ``CodeIDToken`` and override the ``validate_`` method of
this claim:

.. code-block:: python

    from joserfc.errors import InvalidClaimError
    from authlib.oidc.core import CodeIDToken

    class LenientIDToken(CodeIDToken):
        def validate_amr(self):
            amr = self.get('amr')
            if amr and not isinstance(amr, (list, str)):
                raise InvalidClaimError('amr')

Then pass the class to ``authorize_access_token`` with ``claims_cls``:

.. skip: next "fragment of the callback view"

.. code-block:: python

    token = oauth.example.authorize_access_token(request, claims_cls=LenientIDToken)


RP-Initiated Logout
-------------------

`OpenID Connect RP-Initiated Logout`_ allows users to log out from the
OpenID Provider when they log out from your application. This is useful
to ensure that the user's session at the provider is also terminated.

.. _OpenID Connect RP-Initiated Logout: https://openid.net/specs/openid-connect-rpinitiated-1_0.html

To use RP-Initiated Logout, the provider must support the ``end_session_endpoint``
in its OpenID Connect discovery document. Authlib provides a ``logout_redirect``
method to redirect users to this endpoint:

.. code-block:: python

    def logout(request):
        client = oauth.create_client('google')
        # Retrieve the ID token you stored during login
        id_token = get_stored_id_token(request.user)
        return client.logout_redirect(
            request,
            post_logout_redirect_uri='https://example.com/logged-out',
            id_token_hint=id_token,
        )

The ``logout_redirect`` method accepts:

- ``post_logout_redirect_uri``: Where to redirect after logout (must be registered with the provider)
- ``id_token_hint``: The ID token previously issued (recommended)
- ``state``: Opaque value for CSRF protection (generated when ``post_logout_redirect_uri`` is given and ``state`` is not)
- ``client_id``: OAuth 2.0 Client Identifier (optional)
- ``logout_hint``: Hint about the user logging out (optional)
- ``ui_locales``: Preferred languages for the logout UI (optional)

.. important::

    You must store the ``id_token`` during login to use it later for logout.
    The ``id_token`` is available in ``token['id_token']`` after calling
    ``authorize_access_token()``.

Each framework has slightly different syntax. See the framework-specific documentation
for detailed examples:

- :ref:`flask_client`
- :ref:`django_client`
- :ref:`starlette_client`

.. toctree::
    :maxdepth: 1

    flask
    django
    starlette
    fastapi
    api
