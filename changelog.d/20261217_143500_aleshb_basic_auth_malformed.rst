Fixed
~~~~~

- ``extract_basic_authorization`` returns ``(None, None)`` instead of raising
  ``ValueError`` on whitespace-only, tokenless, or non-ASCII ``Authorization``
  headers.
