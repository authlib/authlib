Fixed
~~~~~

- Reject falsy and non-numeric OIDC ID token claims (``at_hash``, ``c_hash``,
  ``auth_time``, ``amr``, ``azp``) instead of skipping validation on empty or
  falsy values, reject boolean ``auth_time`` values, and require ``auth_time``
  when ``max_age=0``.
