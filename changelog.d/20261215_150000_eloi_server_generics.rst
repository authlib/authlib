Added
~~~~~

- The authorization server, its grants, endpoints and token generators,
  ``OAuth2Request``, the resource protector and ``BearerTokenValidator`` take
  the models as type arguments, such as ``AuthorizationServer[Client, User]``,
  ``AuthorizationCodeGrant[Client, User, AuthorizationCode]`` or
  ``RevocationEndpoint[Client, User, Token]``. Type checkers
  then know the models in your grants and hooks. Without type arguments, the
  models are ``Any``.

Changed
~~~~~~~

- Authlib depends on ``typing-extensions`` with Python 3.11 and 3.12.
