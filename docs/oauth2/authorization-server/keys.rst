.. _signing_keys:

Signing Keys
============

.. meta::
    :description: How an Authlib authorization server gets the keys that sign
        and verify JWTs: its own keys, and the keys and secrets of the clients.

The authorization server signs JWTs, like ID tokens, logout tokens, signed
UserInfo responses and JWT access tokens. It also verifies JWTs: the ones it
issued before, like an ``id_token_hint``, and the ones that clients sign, like
client assertions and Request Objects.

The keys of the server come from the server, and the keys of a client come
from the client model.

Server keys
-----------

Return every key that the server publishes, with their private part, from
:meth:`~authlib.oauth2.rfc6749.AuthorizationServer.resolve_jwks`. With Flask
and Django, pass a ``resolve_jwks`` function to the server:

.. code-block:: python

    import json

    from joserfc.jwk import KeySet


    def resolve_jwks():
        with open(jwks_file_path) as f:
            return KeySet.import_key_set(json.load(f))


    server.init_app(app, resolve_jwks=resolve_jwks)

The server signs with the key that can sign with the algorithm of the JWT.
Publish the public part of the keys at the ``jwks_uri`` of the server
metadata (:rfc:`8414#section-2`):

.. code-block:: python

    jwks = server.resolve_jwks().as_dict(private=False)

Return asymmetric keys only, like RSA, EC or OKP keys. ``as_dict(private=False)``
exports the secret of a symmetric ``OctKey``, so anyone could forge the JWTs of
the server. JWTs signed with an HMAC algorithm use the client secret instead,
see `Client keys`_.

Key rotation
~~~~~~~~~~~~

During a key rotation, the server publishes several keys: the active key, the
retired keys that verify the JWTs issued before, and the next keys. Give each
key a ``kid``, so that the verifier can choose the key in the JWK Set
(:rfc:`7517#section-4.5`). The JWTs that the server signs carry the ``kid`` of
their key.

When several keys can sign with an algorithm,
:meth:`~authlib.oauth2.rfc6749.AuthorizationServer.resolve_signing_key` raises
an error. Override it to return the active key:

.. code-block:: python

    class MyAuthorizationServer(AuthorizationServer):
        def resolve_signing_key(self, alg):
            return self.resolve_jwks().get_by_kid(load_active_kid(alg))

Keep publishing the retired keys for some time. The clients and the resource
servers still need them to verify the JWTs that the server issued before the
rotation.

Client keys
-----------

The client model returns the public keys of the client from
:meth:`~authlib.oauth2.rfc6749.ClientMixin.get_jwks`, and its secret from
:meth:`~authlib.oauth2.rfc6749.ClientMixin.get_client_secret`. The SQLAlchemy
:class:`~authlib.integrations.sqla_oauth2.OAuth2ClientMixin` reads the
``jwks`` client metadata (:rfc:`7591#section-2`) and the ``client_secret``
column. Other models implement them:

.. code-block:: python

    class MyClient(ClientMixin):
        def get_jwks(self):
            if jwks := self.client_metadata.get("jwks"):
                return KeySet.import_key_set(jwks)

            return None

        def get_client_secret(self):
            return self.client_secret

To read the ``jwks_uri`` client metadata, fetch it with a timeout, without
following redirects, and preferably from a cache. Request Objects are
verified at the authorization endpoint, before the client and the user are
authenticated.

The server must be able to read the secret, so it cannot be stored as a hash.
Return ``None`` when the secret is hashed or has expired.

HMAC algorithms
~~~~~~~~~~~~~~~

A JWT signed with ``HS256``, ``HS384`` or ``HS512`` is never verified with the
keys of the client. The OAuth 2.0 specifications do not say which key verifies
these JWTs, so the :rfc:`7523` and :rfc:`9101` modules reject them. To accept
them, override the ``resolve_client_secret`` method of the module:

.. code-block:: python

    from authlib.oauth2.rfc7523 import JWTBearerGrant


    class MyJWTBearerGrant(JWTBearerGrant):
        def resolve_client_secret(self, client):
            return client.get_client_secret()

OpenID Connect uses the client secret for these algorithms, see
:ref:`specs/oidc_signing_keys`.

Modules
-------

The modules that sign or verify JWTs have methods with the same names:
``resolve_jwks`` and ``resolve_signing_key`` for the keys of the server,
``resolve_client_jwks`` and ``resolve_client_secret`` for the keys of the
client. By default, they call the server and the client model. Override them
to use other keys in one module, for instance to sign the access tokens with
their own keys:

.. code-block:: python

    from authlib.oauth2.rfc9068 import JWTBearerTokenGenerator


    class MyJWTBearerTokenGenerator(JWTBearerTokenGenerator):
        def resolve_jwks(self):
            return load_access_token_keys()

When a module overrides ``resolve_jwks``, it signs with the key of these keys
that can sign with the algorithm.

The modules get the server when you register them on it, or on one of its
endpoints. A module that you do not register takes a ``server`` parameter.

API Reference
-------------

.. autoclass:: authlib.oauth2.rfc6749.keys.ServerKeysMixin
    :member-order: bysource
    :members:

.. autoclass:: authlib.oauth2.rfc6749.keys.ClientKeysMixin
    :member-order: bysource
    :members:
