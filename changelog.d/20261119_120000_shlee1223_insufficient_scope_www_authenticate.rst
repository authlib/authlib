Fixed
~~~~~

- ``InsufficientScopeError`` responses include a ``WWW-Authenticate: Bearer``
  header with ``error="insufficient_scope"``, per :rfc:`6750#section-3`. The
  header has the ``realm`` and the extra attributes of the token validator, like
  the header of ``invalid_token`` errors.
