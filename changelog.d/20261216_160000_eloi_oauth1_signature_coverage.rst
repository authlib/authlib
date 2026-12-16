Security
~~~~~~~~

- The OAuth 1 servers and resource protectors collect the signed parameters
  per :rfc:`RFC 5849 §3.4.1.3 <5849#section-3.4.1.3>`. A signed request could
  be changed or sent again in three ways, and its signature was still valid:

  - with another percent-encoding of ``oauth_nonce``, which looked like a new
    nonce
  - with another value for a ``realm`` parameter in the query string or the
    body
  - with more values for a form parameter, in the Flask and Django
    integrations

  The signatures change for requests with a ``%`` in an ``oauth_`` parameter,
  such as some callback URLs, or with a ``realm`` parameter outside of the
  ``Authorization`` header. If your client and your server both use Authlib
  and send such requests, upgrade them together.
