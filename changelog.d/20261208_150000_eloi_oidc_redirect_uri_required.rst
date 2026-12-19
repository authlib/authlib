Fixed
~~~~~

- OpenID Connect authorization requests without ``redirect_uri`` are rejected
  with ``invalid_request``, per OpenID Connect Core §3.1.2.1. They used to be
  redirected to the default redirect URI of the client. The error is not
  redirected. Requests without the ``openid`` scope still use the default
  redirect URI. :issue:`712`
