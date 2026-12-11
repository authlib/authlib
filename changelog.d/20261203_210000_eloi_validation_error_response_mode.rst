Fixed
~~~~~

- With ``MultipleResponseTypes``, the errors of the authorization request use
  the requested response mode once the redirect URI is valid. For example, a
  missing ``nonce`` with ``response_mode=form_post`` is sent with a form. They
  used to use the default response mode of the grant (OpenID Connect Core
  §3.1.2.6, OAuth 2.0 Multiple Response Type Encoding Practices §5). The
  errors raised before a grant is found use it too, such as a missing or
  unsupported ``response_type``, or an invalid request object (:rfc:`9101`).
  They used to use the query or the fragment. An error about a request object
  uses the ``response_mode`` of the query parameters. An error about the type
  of a parameter uses the one of the request object.
