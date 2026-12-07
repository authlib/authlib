Added
~~~~~

- ``authlib.oidc.core`` provides ``ClientSecretJWTAuthentication`` and
  ``PrivateKeyJWTAuthentication`` for the ``client_secret_jwt`` and
  ``private_key_jwt`` client authentication methods (OpenID Connect Core 1.0
  §9). Each one only accepts the clients registered with its method, and only
  its own algorithms: HMAC for ``client_secret_jwt``, asymmetric algorithms
  such as ``PS256`` and ``Ed25519`` for ``private_key_jwt``. Servers that
  subclass ``JWTBearerClientAssertion`` for these methods should use them.

Changed
~~~~~~~

- A JWT client assertion from a client registered with another method gets the
  generic ``invalid_client`` error of the endpoint, instead of an error that
  names ``client_assertion_jwt``.
