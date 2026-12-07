Fixed
~~~~~

- The password grant only issues a refresh token to a client that has the
  ``refresh_token`` grant type, like the authorization code grant. Other
  clients could not use it.
