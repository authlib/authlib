Security
~~~~~~~~

- The client registration and configuration endpoints reject a
  ``client_uri``, ``logo_uri``, ``tos_uri`` or ``policy_uri`` whose scheme is
  not ``http`` or ``https``, per :rfc:`RFC 7591 §2 <7591#section-2>`. A
  ``javascript:`` URL used to be accepted, and could run a script on a consent
  page that shows these links. Clients registered before keep their values:
  check them, as an update with the same value is now rejected.
  `GHSA-vg67-6p2g-mfhc <https://github.com/authlib/authlib/security/advisories/GHSA-vg67-6p2g-mfhc>`_
