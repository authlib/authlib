Added
~~~~~

- ``AuthorizationServer.create_authorization_response`` accepts an ``error``
  that ends the request, for instance from the consent page. It is sent like
  the errors of the grant, with the ``state``, the redirect URI and the
  response mode of the request.
