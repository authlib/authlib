.. _specs/oidc:

OpenID Connect 1.0
==================

.. meta::
    :description: General implementation of OpenID Connect 1.0 in Python.
        Learn how to create a OpenID Connect provider in Python.

This part of the documentation covers the specification of OpenID Connect. Learn
how to use it in :ref:`flask_oidc_server` and :ref:`django_oidc_server`.

OpenID Grants
-------------

.. module:: authlib.oidc.core.grants

.. autoclass:: OpenIDToken
    :show-inheritance:
    :members:

.. autoclass:: OpenIDCode
    :show-inheritance:
    :members:

.. autoclass:: OpenIDImplicitGrant
    :show-inheritance:
    :members:

.. autoclass:: OpenIDHybridGrant
    :show-inheritance:
    :members:

OpenID Endpoints
----------------

.. module:: authlib.oidc.core

.. autoclass:: AuthorizationSessionMixin
    :show-inheritance:
    :members: is_account_selection_needed

.. autoclass:: UserInfoEndpoint
    :show-inheritance:
    :members:

.. autoclass:: ClaimsParameter
    :show-inheritance:
    :members:

.. autofunction:: get_requested_acr_values

.. autofunction:: get_requested_sub

.. autoclass:: AuthorizationCodeMixin
    :show-inheritance:
    :members: get_claims_request

.. _oidc_request_objects:

OpenID request objects
----------------------

For JWT-secured authorization requests, use
:class:`authlib.oidc.core.OpenIDJWTAuthenticationRequest` instead of the generic
:ref:`JAR extension <specs/rfc9101>`. When the provider's
``require_request_uri_registration`` metadata is true, ``request_uri`` must
exactly match a URI returned by ``get_client_request_uris(client)``. When the
metadata is false or omitted, registration is optional.

In both cases, the application must implement ``validate_request_uri()`` with a
secure retrieval policy. Registration does not establish that a destination is
safe. The default retrieval policy rejects all URIs. Missing registration or
policy approval returns ``invalid_request_uri`` before retrieval:

.. code-block:: python

    from authlib.oidc.core import OpenIDJWTAuthenticationRequest

    class MyAuthenticationRequest(OpenIDJWTAuthenticationRequest):
        def get_server_metadata(self):
            return {
                "require_signed_request_object": True,
                "require_request_uri_registration": True,
            }

        def get_client_request_uris(self, client):
            return client.request_uris

        def validate_request_uri(self, request_uri, client):
            return is_approved_request_uri(request_uri, client)

        def get_request_object(self, request_uri):
            return fetch_approved_request_object(request_uri)

    authorization_server.register_extension(MyAuthenticationRequest())

The functions ``is_approved_request_uri`` and
``fetch_approved_request_object`` must be implemented by the application. The
request objects are verified with the keys of the client, or with its secret
for an HMAC algorithm. See :ref:`signing_keys`.
Restrict network destinations, including resolved IP addresses, and enforce the
:ref:`retrieval safeguards described for JAR <specs/rfc9101>`. Registration is
checked before the custom validation policy, so an override cannot bypass a
provider's registration requirement. Inline ``request`` objects do not require
URI registration.

Per OpenID Connect Core §6.3.2, a request object must be signed with the
``request_object_signing_alg`` that the client registered. Other algorithms,
including ``none``, are rejected with ``invalid_request_object``. The
registered algorithm must still be accepted by
``get_request_object_signing_algorithms()``, and ``none`` is still rejected when
a signature is required. Clients that did not register an algorithm can use any
algorithm the server accepts.

By default, the algorithm is read from ``client.client_metadata``, or from an
attribute of the client with the same name. Override
``get_client_algorithm(client)`` when the client stores it
elsewhere:

.. code-block:: python

    class MyAuthenticationRequest(OpenIDJWTAuthenticationRequest):
        def get_client_algorithm(self, client):
            return client.request_object_signing_alg

Without this extension, an OpenID request with a ``request`` or
``request_uri`` parameter is rejected with ``request_not_supported`` or
``request_uri_not_supported``. Per OpenID Connect Discovery §3,
``request_uri_parameter_supported`` defaults to true, so set it to false in the
provider metadata.

.. autoclass:: OpenIDJWTAuthenticationRequest
    :show-inheritance:
    :members:

.. _oidc_client_authentication:

Client authentication with JWTs
-------------------------------

OpenID Connect Core 1.0 §9 defines two client authentication methods, based
on the JWTs of :ref:`RFC 7523 <jwt_client_authentication>`. Authlib provides
one class for each method:

* :class:`ClientSecretJWTAuthentication` for ``client_secret_jwt``. The client
  signs the JWT with its secret, using ``HS256``, ``HS384`` or ``HS512``.
* :class:`PrivateKeyJWTAuthentication` for ``private_key_jwt``. The client
  signs the JWT with its private key, using an asymmetric algorithm such as
  ``RS256``, ``PS256``, ``ES256`` or ``Ed25519``.

Each class only accepts the clients registered with its method, in their
``token_endpoint_auth_method``. A client registered with ``private_key_jwt``
cannot authenticate with its secret, and an HMAC key in its JWK set is never
used. Change ``ALGORITHMS`` to restrict the accepted algorithms:

.. code-block:: python

    import time

    class ClientSecretJWTAuth(ClientSecretJWTAuthentication):
        def get_audiences(self):
            # Per RFC 7523 §3, aud identifies the authorization server.
            return ['https://example.com/oauth/token', 'https://example.com']

        def validate_jti(self, claims, jti):
            # Per OpenID Connect Core 1.0 §9, jti is REQUIRED.
            key = 'jti:{}-{}'.format(claims['sub'], jti)
            timeout = claims['exp'] - int(time.time()) + self.leeway
            return cache.add(key, 1, timeout=max(timeout, 1))

    class PrivateKeyJWTAuth(PrivateKeyJWTAuthentication):
        def get_audiences(self):
            return ['https://example.com/oauth/token', 'https://example.com']

        def validate_jti(self, claims, jti):
            ...

    authorization_server.register_client_auth_method(
        ClientSecretJWTAuth.CLIENT_AUTH_METHOD, ClientSecretJWTAuth()
    )
    authorization_server.register_client_auth_method(
        PrivateKeyJWTAuth.CLIENT_AUTH_METHOD, PrivateKeyJWTAuth()
    )

The JWTs are verified with the client secret for ``client_secret_jwt``, and
with the keys of the client for ``private_key_jwt``. See :ref:`signing_keys`.
``client_secret_jwt`` needs the secret of the client in plain text, so the
server cannot store it as a hash.

``get_audiences`` and ``validate_jti`` work as in
:ref:`RFC 7523 <jwt_client_authentication>`. Publish the methods in the
metadata of the server, see :ref:`specs/rfc8414`:

.. code-block:: python

    from authlib.integrations.flask_oauth2 import AuthorizationServer

    class MyAuthorizationServer(AuthorizationServer):
        def get_server_metadata(self):
            return {
                # and the other values of your server metadata
                "token_endpoint_auth_methods_supported": [
                    "client_secret_basic",
                    "client_secret_jwt",
                    "private_key_jwt",
                ],
                "token_endpoint_auth_signing_alg_values_supported": ["HS256", "RS256"],
            }

Or add them to the grants that accept them:

.. code-block:: python

    from authlib.oauth2.rfc6749 import grants

    class AuthorizationCodeGrant(grants.AuthorizationCodeGrant):
        TOKEN_ENDPOINT_AUTH_METHODS = [
            'client_secret_basic',
            'client_secret_jwt',
            'private_key_jwt',
        ]
        # ...

.. autoclass:: ClientSecretJWTAuthentication
    :show-inheritance:
    :members:

.. autoclass:: PrivateKeyJWTAuthentication
    :show-inheritance:
    :members:

.. _specs/oidc_signing_keys:

Signing keys
------------

The OpenID Connect modules sign and verify JWTs with the keys of the server
and of the client, see :ref:`signing_keys`. OpenID Connect adds rules on top
of them.

Per OpenID Connect Core §10.1, a JWT signed with ``HS256``, ``HS384`` or
``HS512`` uses the octets of the client secret as its key. The OpenID Connect
modules take it from
:meth:`~authlib.oauth2.rfc6749.ClientMixin.get_client_secret`: ID tokens,
signed UserInfo responses, logout tokens, ``client_secret_jwt`` and the
Request Objects of :class:`~authlib.oidc.core.OpenIDJWTAuthenticationRequest`.
Per OpenID Connect Core §10.1, public clients MUST NOT use them.

Per OpenID Connect Registration §2, each kind of JWT has its own client
metadata for its algorithm, like ``id_token_signed_response_alg`` for the ID
tokens and ``userinfo_signed_response_alg`` for the UserInfo responses. The
modules read it with their ``get_client_algorithm`` method. Without it, they
use the default of the specification.

.. autoclass:: authlib.oidc.core.keys.OpenIDClientKeysMixin
    :member-order: bysource
    :members:

.. autoclass:: authlib.oidc.core.keys.ClientAlgorithmMixin
    :member-order: bysource
    :members:

OpenID Claims
-------------

.. module:: authlib.oidc.core.claims

.. autoclass:: IDToken
    :show-inheritance:
    :members:


.. autoclass:: CodeIDToken
    :show-inheritance:
    :members:


.. autoclass:: RefreshIDToken
    :show-inheritance:
    :members:


.. autoclass:: ImplicitIDToken
    :show-inheritance:
    :members:


.. autoclass:: HybridIDToken
    :show-inheritance:
    :members:

.. autoclass:: UserInfo
    :members:

Dynamic client registration
---------------------------

The `OpenID Connect Dynamic Client Registration <https://openid.net/specs/openid-connect-registration-1_0.html>`__ implementation is based on :ref:`RFC 7591: OAuth 2.0 Dynamic Client Registration Protocol <specs/rfc7591>`. To handle OIDC client registration, you can extend your RFC 7591 registration endpoint with OIDC claims:

.. code-block:: python

    from authlib.oauth2.rfc7591 import ClientMetadataClaims as OAuth2ClientMetadataClaims
    from authlib.oauth2.rfc7591 import ClientRegistrationEndpoint
    from authlib.oidc.registration import ClientMetadataClaims as OIDCClientMetadataClaims

    class MyClientRegistrationEndpoint(ClientRegistrationEndpoint):
        ...

        def get_server_metadata(self):
            ...

    authorization_server.register_endpoint(
        MyClientRegistrationEndpoint(
            claims_classes=[OAuth2ClientMetadataClaims, OIDCClientMetadataClaims]
        )
    )

Per `OpenID Connect Registration §5
<https://openid.net/specs/openid-connect-registration-1_0.html#SectorIdentifierValidation>`__,
the server checks the document of a ``sector_identifier_uri`` at
registration. Each ``redirect_uri`` of the client must be in it. Authlib does
not fetch the document. Override
:meth:`~authlib.oidc.registration.ClientMetadataClaims.fetch_sector_identifier_document`
to return it:

.. code-block:: python

    import requests

    class MyOIDCClientMetadataClaims(OIDCClientMetadataClaims):
        def fetch_sector_identifier_document(self, uri):
            response = requests.get(uri, timeout=5, allow_redirects=False)
            response.raise_for_status()
            return response.json()

    authorization_server.register_endpoint(
        MyClientRegistrationEndpoint(
            claims_classes=[
                OAuth2ClientMetadataClaims,
                MyOIDCClientMetadataClaims,
            ]
        )
    )

The client chooses this URL, and the server fetches it. A client can then make
the server send requests to the hosts of your internal network (SSRF). The
example only sets a timeout and does not follow redirects. Also limit the size
of the response, and refuse the internal hosts, for instance with an outgoing
proxy.

The registration fails with ``invalid_client_metadata`` in these cases:

- the method raises an exception;
- the document is not a list of strings;
- a ``redirect_uri`` of the client is missing from the document.

Without an override, Authlib only checks the URI, not the document. Per OpenID
Connect Core §8.1, the pairwise ``sub`` values depend on the host of this URI.
A client can then claim the ``sector_identifier_uri`` of another client, and
get the same pairwise ``sub`` values.

A client can register a ``token_endpoint_auth_signing_alg``. Then, at the
token endpoint, it must sign its ``client_secret_jwt`` or ``private_key_jwt``
assertions with this algorithm. To reject the other algorithms with
``invalid_client``, register the
:class:`~authlib.oidc.registration.TokenEndpointAuthSigningAlg` extension:

.. code-block:: python

    from authlib.oidc.registration import TokenEndpointAuthSigningAlg

    authorization_server.register_extension(TokenEndpointAuthSigningAlg())

The algorithm must also be in the ``ALGORITHMS`` of the
:ref:`client authentication method <oidc_client_authentication>`. By default,
it is read from ``client.client_metadata``. Override
``get_client_token_endpoint_auth_signing_alg`` when the client stores it
elsewhere. Per OpenID Connect Dynamic Client Registration 1.0 §2, the
algorithm only applies at the token endpoint. It is not checked at the
introspection and revocation endpoints.


.. automodule:: authlib.oidc.registration
    :show-inheritance:
    :members:
