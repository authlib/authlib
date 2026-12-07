Added
~~~~~

- OpenID Connect registration checks the document of the
  ``sector_identifier_uri`` when
  ``ClientMetadataClaims.fetch_sector_identifier_document`` returns it. The
  registration fails with ``invalid_client_metadata`` when a ``redirect_uri``
  of the client is missing from the document (OpenID Connect Registration
  §5). :issue:`1073`
