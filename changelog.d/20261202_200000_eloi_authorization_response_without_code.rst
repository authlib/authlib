Security
~~~~~~~~

- ``fetch_token(authorization_response=...)`` raises ``MissingCodeException``
  when the callback URL has no ``code``. It used to skip the ``state`` check
  and fetch a token with the ``client_credentials`` grant.
  `GHSA-2c3j-qwxw-7hg9 <https://github.com/authlib/authlib/security/advisories/GHSA-2c3j-qwxw-7hg9>`_
