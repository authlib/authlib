Security
~~~~~~~~

- A ``validate`` hook in a shared ``claims_options`` dict, such as the one
  given to ``authorize_access_token()``, runs for every token. It used to run
  only for the first token, because the claims classes removed it from the
  dict. In the OpenID Connect provider, a shared dict returned by
  ``get_client_claims`` no longer carries claims from one ID token to the
  next.
  `GHSA-j9px-qhmf-w8c3 <https://github.com/authlib/authlib/security/advisories/GHSA-j9px-qhmf-w8c3>`_
