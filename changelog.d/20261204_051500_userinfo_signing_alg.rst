Fixed
~~~~~

- ``UserInfoEndpoint.get_supported_algorithms`` now reads
  ``userinfo_signing_alg_values_supported`` from ``get_server_metadata`` before
  falling back to the ``joserfc`` recommended algorithms, and OpenID Connect
  client registration checks ``userinfo_signed_response_alg`` against the same
  default list when ``userinfo_signing_alg_values_supported`` is omitted.
  :issue:`1089`
