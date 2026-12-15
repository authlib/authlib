Added
~~~~~

- The authorization server, its grants and endpoints, ``OAuth2Request`` and
  the resource protector take the models as type arguments, such as
  ``AuthorizationServer[Client, User]`` or
  ``AuthorizationCodeGrant[Client, User, AuthorizationCode]``. Type checkers
  then know the models in your grants and hooks. Without type arguments, the
  models are ``Any``.

Changed
~~~~~~~

- Authlib depends on ``typing-extensions`` with Python 3.11 and 3.12.
