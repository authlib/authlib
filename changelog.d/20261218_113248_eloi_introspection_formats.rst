Added
~~~~~

- Revocation and introspection endpoints handle several token formats. Register
  them with :meth:`~authlib.oauth2.rfc6749.TokenEndpoint.register_token_format`.
  The endpoint authenticates the client once, then asks each format for the
  token. :rfc:`9068` JWT access tokens are available as
  :class:`~authlib.oauth2.rfc9068.JWTAccessTokens`. :issue:`1090`

Breaking changes
~~~~~~~~~~~~~~~~

- Revocation and introspection endpoints call
  :meth:`~authlib.oauth2.rfc6749.TokenEndpoint.query_token` for each type of
  :attr:`~authlib.oauth2.rfc6749.TokenEndpoint.SUPPORTED_TOKEN_TYPES`, the type
  of the hint first, and never with ``None``.
  :meth:`~authlib.oauth2.rfc6749.TokenEndpoint.query_token` must only search the
  given type. When the token is a refresh token, the endpoints save it as
  ``request.refresh_token``. :issue:`1053`
- Only the client that owns a refresh token can introspect it, and
  :meth:`~authlib.oauth2.rfc7662.IntrospectionEndpoint.check_permission` must
  accept it too. Resource servers accepted refresh tokens as access tokens.
  Override
  :meth:`~authlib.oauth2.rfc7662.IntrospectionEndpoint.check_refresh_token_permission`
  to change this rule. :issue:`1053`
- The introspection endpoint returns an active refresh token after its access
  token expired or was revoked. It calls the new
  :meth:`~authlib.oauth2.rfc6749.TokenMixin.is_refresh_token_active` method of
  the token model. ``OAuth2TokenMixin`` implements it without expiration: if
  your refresh tokens expire, override it. The response of a refresh token comes
  from the new
  :meth:`~authlib.oauth2.rfc7662.IntrospectionEndpoint.introspect_refresh_token`
  method, without the ``exp`` and ``token_type`` of the access token.
  :issue:`1053`

Deprecated
~~~~~~~~~~

- :class:`~authlib.oauth2.rfc9068.JWTIntrospectionEndpoint`,
  :class:`~authlib.oauth2.rfc9068.JWTRevocationEndpoint`, and endpoints
  registered several times with the same name. Register
  :class:`~authlib.oauth2.rfc9068.JWTAccessTokens` on your endpoints instead.
  :issue:`1090`
- Token models without
  :meth:`~authlib.oauth2.rfc6749.TokenMixin.is_refresh_token_active`. Until
  1.11, their refresh tokens expire and are revoked with their access tokens.
  :issue:`1053`
