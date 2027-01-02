Security
~~~~~~~~

- Added JOSE regression tests covering unsecured ``alg="none"`` JWT rejection,
  ignoring embedded ``jwk`` headers when ``key=None`` in JWS verification, and
  rejecting ``RSA1_5`` by default in JWE decryption. :issue:`1125`
