Added
~~~~~

- The authorization server, its grants, endpoints and token generators,
  ``OAuth2Request``, the resource protector and ``BearerTokenValidator`` take
  the models as type arguments, such as ``AuthorizationServer[Client, User]``,
  ``AuthorizationCodeGrant[Client, User, AuthorizationCode]``,
  ``DeviceCodeGrant[Client, User, DeviceCredential]`` or
  ``OpenIDCode[Client, User]``. Type checkers
  then know the models in your grants and hooks. Without type arguments, the
  models are ``Any``.
- ``AuthorizationServer.register_endpoint`` accepts the endpoints that do not
  inherit from ``Endpoint`` for type checkers, such as
  ``ClientRegistrationEndpoint`` or ``UserInfoEndpoint``.
- Type checkers know the types of the columns of the SQLAlchemy mixins, such as
  ``str`` for ``client.client_id``. They also keep the signature of the views
  decorated with the Flask and Django ``ResourceProtector``.

Changed
~~~~~~~

- Authlib depends on ``typing-extensions`` with Python 3.11 and 3.12.
- The ``aud`` claim of a signed UserInfo response comes from
  ``client.get_client_id()``, like in the ID token. Before, it came from the
  ``client_id`` attribute of the client.
- ``OAuth2TokenMixin.is_revoked`` of the SQLAlchemy integration returns a
  boolean. Before, it returned the time of the revocation, or ``0``.
