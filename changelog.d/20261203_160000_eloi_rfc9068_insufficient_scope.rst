Fixed
~~~~~

- ``JWTBearerTokenValidator`` returns a 403 ``insufficient_scope`` error when
  the token lacks the required ``groups``, ``roles`` or ``entitlements``, instead
  of a 401 ``invalid_token`` error (RFC 6750 §3.1).
