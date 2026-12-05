Added
~~~~~

- OpenID Connect client registration checks the ``sector_identifier_uri``
  document: when the application provides
  ``ClientMetadataClaims.fetch_sector_identifier_document``, every
  registered ``redirect_uri`` must be listed in the document, per OpenID
  Connect Registration §5. A document that cannot be fetched, is not a
  list of URIs, or misses a redirect URI rejects the registration with
  ``invalid_client_metadata``. :issue:`1073`
