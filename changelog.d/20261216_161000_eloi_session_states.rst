Fixed
~~~~~

- The Flask, Django and Starlette clients refuse a callback when the state saved
  in the session has expired. It expires after one hour.
- Abandoned logins no longer make the session grow without limit with the Flask
  and Django clients. A new login removes the expired states. With Django, the
  session keeps the 10 most recent states for each client. With Flask, it keeps
  the 5 most recent states, or 10 with a cache.
- With the Starlette client, users can log in from several tabs at the same time.
  A new login no longer cancels the previous ones. The session keeps the 5 most
  recent states, or 10 with a cache.
- The Flask and Starlette clients no longer save the authorization URL in the
  session, to keep the session cookie small.
