Security
~~~~~~~~

- ``JsonWebSignature.deserialize_json()`` rejects a JWS JSON Serialization
  with more than 16 signatures. Set ``JsonWebSignature.MAX_SIGNATURES`` to
  change the limit. Each signature used to hash the whole payload again, so
  one message could cost seconds of CPU.
  `GHSA-7j7q-pr24-2r3f <https://github.com/authlib/authlib/security/advisories/GHSA-7j7q-pr24-2r3f>`_
