Fixed
~~~~~

- Dynamic client registration and client updates (RFC 7592) reject omitted
  metadata when the server does not support their default value (RFC 7591 §2).
  The defaults are ``client_secret_basic`` for ``token_endpoint_auth_method``,
  ``authorization_code`` for ``grant_types`` and ``code`` for
  ``response_types``. Per RFC 7591 §2.1, ``code`` goes with
  ``authorization_code``. So the default ``code`` is only checked for clients
  with the ``authorization_code`` grant type, and the default
  ``authorization_code`` only for clients with the ``code`` response type. An
  empty list is handled like an omitted one. Such clients used to be
  registered with metadata that the server does not support.
