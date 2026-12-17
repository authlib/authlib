Fixed
~~~~~

- The RFC 7592 documentation looked up the registration access token among
  the access tokens of the token endpoint, so any access token of a client was
  accepted at its client configuration endpoint. The example and the
  ``authenticate_token`` docstring now only accept registration access tokens.
  Check the ``authenticate_token`` method of your
  ``ClientConfigurationEndpoint``.
