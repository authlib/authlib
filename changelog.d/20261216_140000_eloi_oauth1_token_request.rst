Fixed
~~~~~

- The OAuth 1 authorization server returns ``invalid_token`` when a client
  sends the temporary credential of another client. This was possible with the
  ``RSA-SHA1`` signature method.
