Fixed
~~~~~

- Without a ``token_endpoint``, the Requests and HTTPX OAuth 2 clients fetch
  a new ``client_credentials`` token from the URL given to ``fetch_token``
  when the token expires. They used to send that request with no URL and
  fail. :issue:`650`
