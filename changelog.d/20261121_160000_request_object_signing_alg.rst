Fixed
~~~~~

- :class:`~authlib.oidc.core.OpenIDJWTAuthenticationRequest` rejects the
  request objects signed with an algorithm other than the
  ``request_object_signing_alg`` of the client, including unsigned ones
  (OpenID Connect Core §6.3.2). By default, the value is read from
  ``client.client_metadata``. Override
  ``get_client_algorithm()`` to read it elsewhere.
  :issue:`1021`
