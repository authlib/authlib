Fixed
~~~~~

- ``UserInfoEndpoint`` works with the Django ``ResourceProtector`` and with the
  base ``ResourceProtector``. It used to work only with the Flask one. It now
  calls ``validate_request`` on the resource protector instead of
  ``acquire_token``. With Flask, a UserInfo request no longer sets
  ``current_token`` nor sends ``token_authenticated``.
