Fixed
~~~~~

- ``CodeChallenge`` can be registered on ``OpenIDHybridGrant``. The hybrid
  grant checks the ``code_challenge``, and ``AuthorizationCodeGrant`` checks the
  ``code_verifier`` when the code is exchanged. Every hybrid authorization
  request used to fail with an ``AttributeError``.
