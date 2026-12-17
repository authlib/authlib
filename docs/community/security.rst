Security Vulnerability
======================

If you think you have found a potential security vulnerability in Authlib,
report it through `GitHub private vulnerability reporting
<https://github.com/authlib/authlib/security/advisories/new>`_.

.. warning:: Do not file a public issue.

Please do not disclose this to anyone else. We will retrieve a CVE identifier
if necessary and give you full credit under whatever name or alias you provide.
We will only request an identifier when we have a fix and can publish it in
a release.

Writing a Report
----------------

You may use AI tools to find or describe an issue. In all cases:

1. A human must check the finding before it is reported.
2. The report must include a proof of concept that uses the public Authlib
   API.
3. The report must explain what an attacker can do, and under which
   conditions.
4. The proof of concept must reproduce the issue with the latest stable release
   or with the ``main`` branch. Say which.
5. The proof of concept must set up the application as the documentation
   shows, or as a reasonable application would do. Say which. It must show
   separately what the application does and what the attacker sends.
6. The issue must be possible with the :ref:`attacker-model`, and must not be
   in the list of :ref:`not-a-vulnerability`.

Reports that do not follow these rules may be closed without reply.

If you are not sure that an issue is only hardening, report it privately. We
will tell you if it can go in a public issue.

.. _attacker-model:

Attacker Model
--------------

Authlib is a library. The application configures it, and implements some of
its methods. The attacker:

- sends any HTTP request to the application, with any parameter, token,
  assertion or client metadata;
- sends a link to a victim, so that a request comes from the browser of the
  victim;
- has seen a request that was sent before, but cannot break TLS;
- runs an authorization server or an identity provider only if the application
  lets its users choose one, for instance an issuer that the user enters and
  that the client discovers with OpenID Connect Discovery.

A provider that the application registers is trusted for its own users: it
already decides who they are. It is not trusted for the users of another
provider. Tokens of several providers, and tokens of a tenant that the attacker
administers, are in scope.

The application trusts its own configuration and code. An attacker who can
change them does not need a flaw in Authlib:

- the keys, secrets, endpoint URLs and providers that the application sets;
- the code of the methods that the application implements, such as
  ``query_token`` or ``check_permission``.

Some protections are the responsibility of the application or of its
infrastructure: the logic of these methods, the size limits of the requests,
the rate limits. Authlib cannot know the rules of the application, or the
traffic it can handle. A report is still valid if Authlib documents an unsafe
contract or example, if the cost of a request grows faster than its size, or if
a request blocks a resource that other users share.

Values that come from a client or a provider are attacker input, even when
Authlib stores them as configuration: the metadata of a dynamically registered
client, such as ``jwks_uri`` or ``request_uri``, and the discovered metadata of
a provider that a user can choose. Authlib must validate them like any other
input.

.. _not-a-vulnerability:

Not a Vulnerability
-------------------

We close these reports:

- An algorithm confusion with a key value that Authlib cannot load as an
  asymmetric key, such as a DER key or an ``sk-ssh-*`` key. With such a value,
  Authlib cannot verify the legitimate RS256, ES256 or EdDSA tokens of the
  application. It is a vulnerability only if the same key value verifies a
  legitimate asymmetric token, and also lets an attacker forge an HS256 token.
- An attack that needs a secret, a key or a privilege that the attacker does not
  have. With it, the attacker can already do what the attack gives.
- A protection that the application or its infrastructure must provide, as
  described in the :ref:`attacker-model`. For instance, the CSRF token of a form
  that Authlib does not render, such as the consent form, is up to the web
  framework of the application. Authlib cannot know which clients may register.
  Authlib does not block private network addresses in its outgoing requests:
  this is the network policy of the deployment. It is still a vulnerability if
  Authlib fetches a URL that the specification does not ask it to fetch, or
  without the checks that the specification requires.
- A behavior that a specification requires or explicitly allows, when it gives
  the attacker nothing dangerous. For instance, HTTP on a loopback address
  (``127.0.0.0/8``, ``::1``) in the redirect URI of a native client
  (RFC 8252 §7.3): a stricter default would break these clients. A dangerous
  value, such as a ``javascript:`` URI, is in scope even when the specification
  does not forbid it. A host that only looks like a loopback address is in scope
  too.
- A risky option that the application sets itself, when the documentation says
  that it is risky. The application made this choice. If the attacker sends the
  value, in a request, client metadata, provider metadata or a token, this rule
  does not apply.
- A missing check on a token that a trusted provider signs, when the attacker
  cannot get such a token from it. For instance, an ID token without ``aud``:
  the attacker cannot forge it, and the provider does not issue it.
- A call to the Authlib API that does not follow its documentation. The
  documentation defines what Authlib expects, and the application controls its
  own calls.
- A ``500`` error or an exception that only fails the request of the attacker,
  costs no more than a normal request of the same size, and leaves no state
  behind. The other users are not affected. Report it in a public issue.
- A known vulnerability of a dependency, such as cryptography or requests.
  Report it to the dependency: the fix belongs there.
- An issue that a published advisory, a public issue or a commit on the ``main``
  branch already covers, with the same cause. It is already public.

Hardening means that no attack works against an application that follows the
documentation. It is welcome in a public issue: as no application is
exploitable, there is nothing to keep private.

A wrong example in the documentation goes in a public issue. If an application
that copies it is exploitable, report it privately.

``authlib.jose`` is deprecated in favor of joserfc. We fix its vulnerabilities,
including a denial of service on a shared resource. We do not fix its robustness
or hardening issues: joserfc receives them, and the applications should move to
it. Robustness means an error that only fails the request of the attacker.

The Process
-----------

When we receive a security report, we try to reproduce it. If we need more
information, we ask you in the advisory. Once the issue is confirmed, we fix
it, publish a release, and then publish the advisory.

Supported Versions
------------------

Only Authlib 1.9 receives security fixes.

Published Advisories
--------------------

The published advisories and their CVE identifiers are listed on the
`GitHub security page <https://github.com/authlib/authlib/security/advisories>`_.
