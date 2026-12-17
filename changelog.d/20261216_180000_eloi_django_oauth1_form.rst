Security
~~~~~~~~

- The Django OAuth 1 ``ResourceProtector`` verifies the form body of every
  request, per :rfc:`RFC 5849 §3.4.1.3.1 <5849#section-3.4.1.3.1>`. Only POST
  bodies were verified. With the other methods, such as PUT, PATCH and DELETE, a
  changed body was accepted, and a correctly signed body was refused.
