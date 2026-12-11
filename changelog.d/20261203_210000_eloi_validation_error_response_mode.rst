Fixed
~~~~~

- With ``MultipleResponseTypes``, the errors of the authorization request use
  the requested response mode once the redirect URI is valid. For example, a
  missing ``nonce`` with ``response_mode=form_post`` is sent with a form. They
  used to use the default response mode of the grant (OpenID Connect Core
  §3.1.2.6, OAuth 2.0 Multiple Response Type Encoding Practices §5). A
  missing or unsupported ``response_type`` uses it too. It used to use the
  query.
