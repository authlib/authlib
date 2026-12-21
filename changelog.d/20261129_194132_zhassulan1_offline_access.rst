Added
~~~~~

- With ``OpenIDCode(refresh_token_offline_access_only=True)``, an OpenID
  Connect request gets a refresh token only when the ``offline_access`` scope
  is granted, per OpenID Connect Core Section 11. :issue:`1074` :pr:`1113`
