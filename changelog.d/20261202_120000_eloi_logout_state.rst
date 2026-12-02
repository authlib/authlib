Fixed
~~~~~

- In the Flask, Django and Starlette clients, ``authorize_access_token()``
  refuses the state of an RP-initiated logout with ``mismatching_state``, and
  ``validate_logout_response()`` refuses the state of an authorization
  request. Applications that save the authorization state themselves must add
  ``"flow": "authorize"`` to it.
