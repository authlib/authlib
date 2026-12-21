Fixed
~~~~~

- The RFC 7592 client configuration endpoint responds with HTTP 405 and an
  ``Allow: GET, PUT, DELETE`` header to the other methods, per
  :rfc:`7592#section-2`. It used to return ``None``, and the web framework
  failed to build a response.
