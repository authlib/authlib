Fixed
~~~~~

- The OAuth 1 servers and resource protectors return ``invalid_request`` when
  the ``Authorization`` header or the query string of a request is malformed.
  They return ``invalid_signature`` when the signature is malformed, or when
  the client has no RSA public key for ``RSA-SHA1``. These requests used to
  raise ``ValueError`` or ``TypeError``.
