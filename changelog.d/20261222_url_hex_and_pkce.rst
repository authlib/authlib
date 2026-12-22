.. scriv-start-description

Fixed
-----

- Reject truncated percent-escapes (such as ``%`` or ``%A`` at end-of-string) in ``authlib.common.urls.url_decode`` and anchor PKCE ``CODE_VERIFIER_PATTERN`` / ``CODE_CHALLENGE_PATTERN`` with ``\Z`` so trailing newlines are rejected.

.. scriv-end-description
