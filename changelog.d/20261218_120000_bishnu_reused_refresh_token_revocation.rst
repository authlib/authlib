Added
~~~~~

- ``RefreshTokenGrant.revoke_refresh_token_tokens(refresh_token, client)`` is
  called when a refresh token is not found, or when ``revoke_old_credential``
  raises an ``InvalidGrantError``, before the request is denied. Implement it
  to revoke the tokens of the grant of a reused refresh token, per RFC 9700
  §4.14.2. :issue:`1102`
