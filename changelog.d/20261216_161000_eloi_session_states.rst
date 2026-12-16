Fixed
~~~~~

- The Flask, Django and Starlette clients refuse a callback when the state saved
  in the session has expired. It expires after one hour.
- Abandoned logins no longer make the session grow without limit with the Flask
  and Django clients. A new login removes the expired states, and the session
  keeps the 10 most recent ones for each client.
- With the Starlette client, users can log in from several tabs at the same time.
  A new login no longer cancels the previous ones. The session keeps the 5 most
  recent states, or the 10 most recent ones for each client with a cache. It no
  longer contains the authorization URL, to keep the session cookie small.
