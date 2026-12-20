Breaking changes
~~~~~~~~~~~~~~~~

- ``OAuth2Request.payload``, ``JsonRequest.payload``, the ``server`` of the
  endpoints and ``UserInfoEndpoint.resource_protector`` are no longer set to
  ``None`` before they get a value. Reading them earlier raises
  ``AttributeError``. The same goes for the callbacks of the Flask
  ``AuthorizationServer`` and ``ResourceProtector`` before ``init_app``.
