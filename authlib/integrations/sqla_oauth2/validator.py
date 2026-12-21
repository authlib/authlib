from authlib.oauth2.rfc6750 import BearerTokenValidator


class SQLAlchemyBearerTokenValidator(BearerTokenValidator):
    """A bearer token validator for the tokens of a SQLAlchemy model. Set
    the ``session`` and ``token_model`` attributes in a subclass::

        class MyBearerTokenValidator(SQLAlchemyBearerTokenValidator):
            session = db.session
            token_model = Token


        require_oauth.register_token_validator(MyBearerTokenValidator())

    ``session`` is the SQLAlchemy session. ``token_model`` is the token model,
    such as a model built on
    :class:`~authlib.integrations.sqla_oauth2.OAuth2TokenMixin`.
    """

    def authenticate_token(self, token_string):
        q = self.session.query(self.token_model)
        return q.filter_by(access_token=token_string).first()
