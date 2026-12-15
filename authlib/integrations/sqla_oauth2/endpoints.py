import time
from typing import Any

from sqlalchemy.orm import Session
from sqlalchemy.orm import scoped_session

from authlib.oauth2.rfc7009 import RevocationEndpoint


class SQLAlchemyRevocationEndpoint(RevocationEndpoint):
    """A revocation endpoint for the tokens of a SQLAlchemy model. Set the
    ``session`` and ``token_model`` attributes in a subclass::

        class MyRevocationEndpoint(SQLAlchemyRevocationEndpoint):
            session = db.session
            token_model = Token


        authorization_server.register_endpoint(MyRevocationEndpoint)

    ``session`` is the SQLAlchemy session. ``token_model`` is the token model,
    such as a model built on
    :class:`~authlib.integrations.sqla_oauth2.OAuth2TokenMixin`.
    """

    session: Session | scoped_session[Any]
    token_model: type[Any]

    def query_token(self, token_string, token_type_hint):
        return _query_token(
            self.session, self.token_model, token_string, token_type_hint
        )

    def revoke_token(self, token, request):
        now = int(time.time())
        token.access_token_revoked_at = now
        # Per RFC 7009 §2.1, revoking a refresh token also invalidates
        # the access token.
        if request.refresh_token is not None:
            token.refresh_token_revoked_at = now

        self.session.add(token)
        self.session.commit()


def _query_token(session, token_model, token_string, token_type_hint):
    """Find a token by its access token or refresh token string."""
    q = session.query(token_model)
    if token_type_hint == "access_token":
        return q.filter_by(access_token=token_string).first()

    if token_type_hint == "refresh_token":
        return q.filter_by(refresh_token=token_string).first()

    item = q.filter_by(access_token=token_string).first()
    if item:
        return item

    return q.filter_by(refresh_token=token_string).first()
