Changed
~~~~~~~

- With ``IntrospectTokenValidator``, ``current_token`` is an
  ``IntrospectionToken`` instead of a plain dict. The response members are
  also available as attributes.

Fixed
~~~~~

- ``IntrospectionToken`` implements ``check_client``, ``is_expired`` and
  ``is_revoked``. They used to raise ``NotImplementedError``. :issue:`508`
- ``IntrospectTokenValidator`` refuses an introspection response without
  ``active`` with ``invalid_token``. It used to raise a ``KeyError``.
