Fixed
~~~~~

- The OAuth 1.0 client and server keep every value of a repeated parameter
  when the body is given as a list of pairs, per :rfc:`5849#section-3.4.1.3`.
  They used to sign and read only the last value.
