Fixed
-----

- Validate ``redirect_uris`` against ``application_type`` during OpenID Connect
  dynamic client registration: reject non-``https`` or ``localhost`` redirect
  URIs for ``web`` clients using the implicit grant, and reject non-loopback
  ``http`` redirect URIs for ``native`` clients. :issue:`1096`
