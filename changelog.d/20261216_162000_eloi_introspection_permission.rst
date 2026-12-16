Changed
~~~~~~~

- The documented introspection endpoint checks that the token can be used at the
  resource server that sends the request (RFC 7662 §4). If you copied the previous
  example and have several resource servers, update your ``check_permission``
  method.
- With the documented introspection endpoint, only the client that owns a refresh
  token can introspect it. Resource servers accepted refresh tokens as access
  tokens. If you copied the previous example, update your ``check_permission``
  method.
