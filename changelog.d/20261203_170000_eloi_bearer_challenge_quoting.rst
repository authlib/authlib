Fixed
~~~~~

- The values of ``WWW-Authenticate`` headers are escaped as quoted-strings
  (RFC 9110 §5.6.4). A ``"`` or ``\`` in the ``realm`` or in the extra
  attributes of the token validator no longer breaks the header.
- The Bearer challenge has the ``error_uri`` attribute when the error has a
  ``uri`` (RFC 6750 §3).
