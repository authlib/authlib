Fixed
~~~~~

- ``JWTBearerGrant`` returns ``invalid_grant`` when
  ``resolve_issuer_client`` finds no client during the token request.
