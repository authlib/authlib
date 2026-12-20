Changed
~~~~~~~

- ``OAuth2Session``, ``OAuth2Client`` and ``AsyncOAuth2Client`` raise
  ``MissingTokenError`` when ``refresh_token``, ``revoke_token`` or
  ``ensure_active_token`` need the token of the client and it has none.
  ``MissingTokenError`` can be imported from ``authlib.oauth2``.
