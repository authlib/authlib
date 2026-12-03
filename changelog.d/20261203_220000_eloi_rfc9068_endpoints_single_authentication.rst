Fixed
~~~~~

- A client that authenticates with ``client_secret_jwt`` or ``private_key_jwt``
  can introspect or revoke an opaque token when ``JWTIntrospectionEndpoint`` or
  ``JWTRevocationEndpoint`` comes first. It used to get ``invalid_client``.
