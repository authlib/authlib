Fixed
~~~~~

- The OpenID Connect registration rejects a ``sector_identifier_uri`` or an
  ``initiate_login_uri`` that does not use the ``https`` scheme, per OpenID
  Connect Registration §2. ``AUTHLIB_INSECURE_TRANSPORT`` allows ``http`` for
  development.
