Fixed
~~~~~

- ``EndSessionEndpoint`` finds the client of an ``id_token_hint`` whose ``aud``
  is a list of one audience. With several audiences, it uses the audience named
  by the ``azp`` claim (OpenID Connect Core §2). Without ``client_id``, these
  clients used to get no post-logout redirection.
- An ``id_token_hint`` whose ``aud`` is neither a string nor a list no longer
  crashes ``EndSessionEndpoint`` when ``client_id`` is given.
