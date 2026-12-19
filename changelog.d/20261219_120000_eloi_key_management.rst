Added
~~~~~

- The modules that sign or verify JWTs take the keys of the server from
  ``AuthorizationServer.resolve_jwks``, and the keys and secret of a client
  from ``ClientMixin.get_jwks`` and ``ClientMixin.get_client_secret``. The
  Flask and Django servers accept a ``resolve_jwks`` function, and the
  SQLAlchemy client mixin reads the ``jwks`` metadata and the
  ``client_secret`` column. The server signs with the only key that can sign
  with the algorithm, or with the key that ``resolve_signing_key`` returns
  during a key rotation. It verifies its own JWTs, like an ``id_token_hint``,
  with every key it publishes. See :ref:`signing_keys`. :issue:`856`
- The ID tokens, signed UserInfo responses and :rfc:`9068` access tokens carry
  the ``kid`` of their key, per OpenID Connect Core §10.1.
- ``get_client_algorithm`` reads the algorithm of the client from an attribute
  with the name of the metadata when ``client_metadata`` does not have it.

Deprecated
~~~~~~~~~~

- ``resolve_client_private_key``, ``resolve_private_key``,
  ``get_server_jwks``, ``get_jwks`` and ``resolve_client_public_key`` of the
  modules that sign or verify JWTs. Implement
  ``AuthorizationServer.resolve_jwks``, ``ClientMixin.get_jwks`` and
  ``ClientMixin.get_client_secret`` instead.

Changed
~~~~~~~

- Without ``resolve_client_public_key``, ``JWTBearerClientAssertion`` and
  ``JWTBearerGrant`` never verify a JWT signed with an HMAC algorithm with the
  keys of the client. They reject it, unless ``resolve_client_secret`` returns
  a secret.
