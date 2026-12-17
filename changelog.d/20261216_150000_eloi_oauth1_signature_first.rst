Fixed
~~~~~

- The OAuth 1 servers and resource protectors check the signature of a request
  before they store its nonce. A token request with an invalid signature no
  longer deletes the temporary credential. Requests with several errors may
  get a different error than before.
