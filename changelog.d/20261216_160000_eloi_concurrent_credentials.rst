Fixed
~~~~~

- The documented grants issued several tokens when simultaneous requests used
  the same authorization code or refresh token. In your grants,
  ``delete_authorization_code`` and ``revoke_old_credential`` should delete or
  revoke the credential in one atomic operation, and raise an
  ``InvalidGrantError`` if it was already used. See the Flask and Django guides.
- ``revoke_authorization_code_tokens`` is also called when
  ``delete_authorization_code`` raises an ``InvalidGrantError``.
