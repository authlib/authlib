Added
~~~~~

- ``parse_refreshed_id_token`` validates the ID token of a refresh token
  response. It compares the ID token with the claims of the original one, per
  OpenID Connect Core §12.2. The rules are in the new ``RefreshIDToken`` claims
  class. :issue:`1044`
