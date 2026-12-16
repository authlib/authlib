Fixed
~~~~~

- The Flask, Django and Starlette clients refuse a callback when the state saved
  in the session has expired. It expires after one hour.
- Abandoned logins no longer make the session grow without limit with the Flask
  and Django clients. A new login removes the expired states, and the session
  keeps the 10 most recent ones for each client.
