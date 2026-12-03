Fixed
~~~~~

- Dynamic client registration and client updates (RFC 7592) refuse a
  response type when ``grant_types`` lacks the grant type it needs, with
  ``invalid_client_metadata``: ``code`` needs ``authorization_code``,
  ``token`` and ``id_token`` need ``implicit`` (RFC 7591 §2.1, OpenID Connect
  Registration §2). The check only runs when the client sends both
  ``grant_types`` and ``response_types``. Such metadata used to be accepted.
