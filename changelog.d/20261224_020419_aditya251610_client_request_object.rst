Added
~~~~~

- :meth:`~authlib.oauth2.client.OAuth2Client.create_authorization_url` can
  send the authorization request parameters in a signed request object, with
  the ``request_object_key`` parameter. :func:`~authlib.oauth2.rfc9101.sign_request_object`
  builds the request object. :issue:`1045`
