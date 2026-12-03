Added
~~~~~

- ``AuthorizationCodeGrant.should_issue_refresh_token(client,
  authorization_code)`` tells whether the token response includes a refresh
  token. By default, it checks that the client may use the ``refresh_token``
  grant type, as before. Re-implement it instead of
  ``create_token_response`` to decide for each code. :issue:`1074`
