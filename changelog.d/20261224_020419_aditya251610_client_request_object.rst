Added
~~~~~

- :meth:`~authlib.oauth2.client.OAuth2Client.create_authorization_url` can
  send the authorization request parameters in a signed request object, with
  the ``request_object_key`` parameter. The algorithm is chosen from the key,
  and the request object expires after 300 seconds.
  :func:`~authlib.oauth2.rfc9101.sign_request_object` builds the request object.
  The clients of the framework integrations use the ``issuer`` of the server
  metadata as audience. :issue:`1045`
