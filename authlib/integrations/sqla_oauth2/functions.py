from .endpoints import SQLAlchemyRevocationEndpoint
from .endpoints import _query_token
from .validator import SQLAlchemyBearerTokenValidator


def create_query_client_func(session, client_model):
    """Create an ``query_client`` function that can be used in authorization
    server.

    :param session: SQLAlchemy session
    :param client_model: Client model class
    """

    def query_client(client_id):
        q = session.query(client_model)
        return q.filter_by(client_id=client_id).first()

    return query_client


def create_save_token_func(session, token_model):
    """Create an ``save_token`` function that can be used in authorization
    server.

    :param session: SQLAlchemy session
    :param token_model: Token model class
    """

    def save_token(token, request):
        if request.user:
            user_id = request.user.get_user_id()
        else:
            user_id = None
        client = request.client
        item = token_model(client_id=client.client_id, user_id=user_id, **token)
        session.add(item)
        session.commit()

    return save_token


def create_query_token_func(session, token_model):
    """Create an ``query_token`` function for revocation, introspection
    token endpoints.

    :param session: SQLAlchemy session
    :param token_model: Token model class
    """

    def query_token(token, token_type_hint):
        return _query_token(session, token_model, token, token_type_hint)

    return query_token


def create_revocation_endpoint(session, token_model):
    """Create a revocation endpoint class with SQLAlchemy session
    and token model. It is a subclass of :class:`SQLAlchemyRevocationEndpoint`.

    :param session: SQLAlchemy session
    :param token_model: Token model class
    """
    return type(
        "_RevocationEndpoint",
        (SQLAlchemyRevocationEndpoint,),
        {"session": session, "token_model": token_model},
    )


def create_bearer_token_validator(session, token_model):
    """Create an bearer token validator class with SQLAlchemy session
    and token model. It is a subclass of :class:`SQLAlchemyBearerTokenValidator`.

    :param session: SQLAlchemy session
    :param token_model: Token model class
    """
    return type(
        "_BearerTokenValidator",
        (SQLAlchemyBearerTokenValidator,),
        {"session": session, "token_model": token_model},
    )
