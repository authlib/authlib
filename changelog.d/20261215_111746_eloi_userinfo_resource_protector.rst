Fixed
~~~~~

- ``UserInfoEndpoint`` works with the Django ``ResourceProtector`` and with the
  base ``ResourceProtector``. It used to work only with the Flask one. It now
  calls the new ``ResourceProtector.acquire_request_token`` method. Custom
  resource protectors with their own ``acquire_token`` method must implement
  ``acquire_request_token`` to keep using it for UserInfo requests.
