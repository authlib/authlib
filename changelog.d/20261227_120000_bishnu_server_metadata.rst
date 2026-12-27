Added
~~~~~

- ``AuthorizationServer.get_server_metadata``. The published client
  authentication methods and PKCE methods replace the default ones of the
  grants, the revocation and introspection endpoints and ``CodeChallenge``.
  The methods set on a subclass win over the metadata. :issue:`1058`
- ``AuthorizationServer.has_client_auth_method``. :issue:`1058`

Changed
~~~~~~~

- If your authorization server class already has a ``get_server_metadata``
  method, Authlib now calls it, and the server accepts only the methods that it
  returns, unless a subclass sets them. Check these values before you upgrade.
  :issue:`1058`
- A client authentication method that is set on a grant or an endpoint, but not
  registered on the server, raises ``RuntimeError`` with its name, instead of
  ``KeyError``. The published methods that are not registered are ignored.
  :issue:`1058`
