Fixed
~~~~~

- The grants resolve the requested scope once, with
  ``client.get_allowed_scope()``. The token generators only remove the scopes
  that the client may not use. They no longer give the default scope to an
  empty scope, for instance after a refresh, and no longer add back ``openid``
  after OpenID Connect removed it. :issue:`1066`

Breaking changes
~~~~~~~~~~~~~~~~

- Custom grants must resolve the scope with ``BaseGrant.resolve_scope()``. The
  token generators no longer give a default scope or add the scopes that
  ``client.get_allowed_scope()`` adds.
- ``DeviceAuthorizationEndpoint`` passes the scope returned by
  ``client.get_allowed_scope()`` to ``save_device_credential``. It used to
  pass the requested scope. It responds with ``invalid_scope`` when
  ``get_allowed_scope()`` returns ``None``.
