Fixed
~~~~~

- ``authlib.jose`` rejects ``NaN`` and ``Infinity`` values in ``exp``, ``nbf``,
  and ``iat`` JWT claims, and treats ``exp`` equal to the current time as
  expired per RFC 7519.
