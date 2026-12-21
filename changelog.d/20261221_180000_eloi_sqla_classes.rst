Added
~~~~~

- ``authlib.integrations.sqla_oauth2`` has ``SQLAlchemyRevocationEndpoint``
  and ``SQLAlchemyBearerTokenValidator``. Subclass them and set their
  ``session`` and ``token_model`` attributes. ``create_revocation_endpoint``
  and ``create_bearer_token_validator`` return subclasses of them.
