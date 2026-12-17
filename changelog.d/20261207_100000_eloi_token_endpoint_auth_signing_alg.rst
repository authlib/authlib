Added
~~~~~

- ``authlib.oidc.registration`` provides the ``TokenEndpointAuthSigningAlg``
  authorization server extension. At the token endpoint, it rejects the
  ``client_secret_jwt`` and ``private_key_jwt`` assertions signed with an
  algorithm other than the ``token_endpoint_auth_signing_alg`` of the client
  (OpenID Connect Dynamic Client Registration 1.0 §2).
