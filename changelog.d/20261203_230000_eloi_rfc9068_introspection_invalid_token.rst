Fixed
~~~~~

- ``JWTIntrospectionEndpoint`` returns ``{"active": false}`` for a JWT access
  token with an invalid or missing claim, or a ``nbf`` in the future. It used
  to return a ``401 invalid_token`` error or crash (RFC 7662 §2.3). A token
  without ``scope`` no longer crashes the endpoint.
