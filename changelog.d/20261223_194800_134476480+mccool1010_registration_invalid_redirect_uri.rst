Fixed
~~~~~

- The client registration and configuration endpoints return
  ``invalid_redirect_uri`` instead of ``invalid_client_metadata`` when a
  redirect URI is invalid. :issue:`1097`
