.. _joserfc_upgrade:

joserfc migration
=================

joserfc_ is derived from Authlib and provides a cleaner design along with
first-class type hints. We strongly recommend using ``joserfc`` instead of
the ``authlib.jose`` module.

Starting with **Authlib 1.7.0**, the ``authlib.jose`` module is deprecated and
will emit deprecation warnings. Authlib 2.0 removes it. A comprehensive
`Migrating from Authlib <https://jose.authlib.org/en/migrations/authlib/>`_
guide is available in the joserfc_ documentation to help you transition.

.. _joserfc: https://jose.authlib.org/en/

The following modules are affected by this upgrade:

- ``authlib.oauth2.rfc7523``
- ``authlib.oauth2.rfc7591``
- ``authlib.oauth2.rfc7592``
- ``authlib.oauth2.rfc9068``
- ``authlib.oauth2.rfc9101``
- ``authlib.oidc.core``

Breaking Changes
----------------

A common breaking change involves the exceptions raised by the affected modules.
Since these modules now use ``joserfc``, all exceptions are ``joserfc``-based.
If your code previously caught exceptions from ``authlib.jose``, you should
update it to catch the corresponding exceptions from ``joserfc`` instead.

.. code-block:: diff

    -from authlib.jose.errors import JoseError
    +from joserfc.errors import JoseError

     try:
         do_something()
     except JoseError:
         pass

Since 1.10, the client integrations raise ``InvalidIDTokenError``, an
``OAuthError``, when an ID token is invalid. They raise
``InvalidUserInfoError`` when a UserInfo response is invalid. They no
longer raise ``joserfc`` errors for these tokens.

JWTAuthenticationRequest
~~~~~~~~~~~~~~~~~~~~~~~~


Starting with v1.7, ``authlib.oauth2.rfc9101.JWTAuthenticationRequest`` uses
only the recommended JWT algorithms by default. If you need to support additional
algorithms, you can explicitly include them in ``get_server_metadata``:

.. invisible-code-block: python

    from authlib.oauth2.rfc9101 import JWTAuthenticationRequest

.. code-block:: python

    class MyJWTAuthenticationRequest(JWTAuthenticationRequest):
        def get_server_metadata(self):
            return {
                # and the other values of your server metadata
                "request_object_signing_alg_values_supported": ["RS256", "PS256"],
            }


UserInfoEndpoint
~~~~~~~~~~~~~~~~

The signing algorithms supported by ``authlib.oidc.core.UserInfoEndpoint`` are
limited to the recommended JWT algorithms. If you need to support additional
algorithms, you can explicitly include them in ``get_supported_algorithms``:

.. code-block:: python

    class MyUserInfoEndpoint(UserInfoEndpoint):
        def get_supported_algorithms(self):
            return ["RS512"]

You can also publish them in your server metadata. The endpoint then uses
``userinfo_signing_alg_values_supported``:

.. code-block:: python

    class MyUserInfoEndpoint(UserInfoEndpoint):
        def get_server_metadata(self):
            return {
                # and the other values of your server metadata
                "userinfo_signing_alg_values_supported": ["RS256", "RS512"],
            }

Deprecating Messages
--------------------

Most deprecation warnings are triggered by how keys are imported. For security
reasons, joserfc_ requires explicit key types. Instead of passing raw strings or
bytes as keys, you should return ``OctKey``, ``RSAKey``, ``ECKey``, ``OKPKey``,
or ``KeySet`` instances directly.

``get_jwt_config``
------------------

``get_jwt_config`` is converted into 3 methods:

1. ``resolve_client_private_key``
2. ``get_client_claims``
3. ``get_client_algorithm``

``get_client_algorithm`` is optional. By default, it returns the
``id_token_signed_response_alg`` of the client, or ``RS256``. Override it only
to force an algorithm for every client.

.. invisible-code-block: python

    from authlib.oidc.core import grants

.. code-block:: python

    # before 1.7
    class OpenIDCode(grants.OpenIDCode):
        def get_jwt_config(self):
            return {
                'key': read_private_key_file(key_path),
                'alg': 'RS512',
                'iss': 'https://example.com',
                'exp': 3600
            }

    # authlib>=1.7
    class OpenIDCode(grants.OpenIDCode):
        def resolve_client_private_key(self, client):
            with open(jwks_file_path) as f:
                data = json.load(f)
            return KeySet.import_key_set(data)

        def get_client_claims(self, client):
            return {
                'iss': 'https://example.com',
            }

Since 1.10, ``resolve_client_private_key`` is deprecated. Return the keys from
the authorization server instead, see :ref:`signing_keys` and
:ref:`upgrade_1_10`.
