Fixed
~~~~~

- The password grant responds with ``invalid_grant`` to a wrong username or
  password, per :rfc:`6749#section-5.2`. It used to respond with
  ``invalid_request``.
