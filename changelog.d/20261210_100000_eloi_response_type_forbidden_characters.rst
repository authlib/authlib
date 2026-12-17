Fixed
~~~~~

- An authorization request with a ``response_type`` that contains characters
  forbidden in ``error_description``, such as non-ASCII characters, ``"`` or
  ``\``, gets an ``unsupported_response_type`` error. It used to raise a
  ``ValueError``.
