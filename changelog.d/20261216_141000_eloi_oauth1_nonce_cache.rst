Fixed
~~~~~

- Two simultaneous OAuth 1 requests can no longer use the same nonce with the
  Flask and Django cache helpers, if the ``add`` method of the cache is
  atomic. The Flask helpers now call ``add`` instead of ``has`` and ``set``.
