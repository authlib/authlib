Fixed
~~~~~

- ``AsyncOAuth2Client.fetch_token`` can be awaited when
  ``authorization_response`` has a fragment (implicit grant). Before, it
  returned the token and ``await`` raised a ``TypeError``. Code that called it
  without ``await`` must now await it.
