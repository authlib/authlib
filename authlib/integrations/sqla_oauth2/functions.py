from __future__ import annotations

from collections.abc import Callable
from typing import Any

from sqlalchemy.orm import Session
from sqlalchemy.orm import scoped_session

from authlib.oauth2.rfc6749 import OAuth2Request
from authlib.oauth2.rfc6749._typevars import ClientT
from authlib.oauth2.rfc6749._typevars import TokenT

from .endpoints import SQLAlchemyRevocationEndpoint
from .endpoints import _query_token
from .validator import SQLAlchemyBearerTokenValidator


def create_query_client_func(
    session: Session | scoped_session[Any], client_model: type[ClientT]
) -> Callable[[str], ClientT | None]:
    """Create an ``query_client`` function that can be used in authorization
    server.

    :param session: SQLAlchemy session
    :param client_model: Client model class
    """

    def query_client(client_id: str) -> ClientT | None:
        q = session.query(client_model)
        return q.filter_by(client_id=client_id).first()

    return query_client


def create_save_token_func(
    session: Session | scoped_session[Any], token_model: type[Any]
) -> Callable[[dict[str, Any], OAuth2Request[Any, Any]], None]:
    """Create an ``save_token`` function that can be used in authorization
    server.

    :param session: SQLAlchemy session
    :param token_model: Token model class
    """

    def save_token(token: dict[str, Any], request: OAuth2Request[Any, Any]) -> None:
        if request.user:
            user_id = request.user.get_user_id()
        else:
            user_id = None
        client: Any = request.client
        item = token_model(client_id=client.client_id, user_id=user_id, **token)
        session.add(item)
        session.commit()

    return save_token


def create_query_token_func(
    session: Session | scoped_session[Any], token_model: type[TokenT]
) -> Callable[[str, str | None], TokenT | None]:
    """Create an ``query_token`` function for revocation, introspection
    token endpoints.

    :param session: SQLAlchemy session
    :param token_model: Token model class
    """

    def query_token(token: str, token_type_hint: str | None) -> TokenT | None:
        return _query_token(session, token_model, token, token_type_hint)

    return query_token


def create_revocation_endpoint(
    session: Session | scoped_session[Any], token_model: type[TokenT]
) -> type[SQLAlchemyRevocationEndpoint[Any, Any, TokenT]]:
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


def create_bearer_token_validator(
    session: Session | scoped_session[Any], token_model: type[TokenT]
) -> type[SQLAlchemyBearerTokenValidator[TokenT]]:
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
