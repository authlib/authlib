Added
~~~~~

- ``AuthorizationServer.get_server_metadata``. The published client
  authentication methods and PKCE methods replace the default ones of the
  grants, the revocation and introspection endpoints and ``CodeChallenge``.
  The methods set on a subclass win over the metadata. :issue:`1058`

Changed
~~~~~~~

- A client authentication method that is not registered on the server raises
  ``RuntimeError`` with its name, instead of ``KeyError``. :issue:`1058`
