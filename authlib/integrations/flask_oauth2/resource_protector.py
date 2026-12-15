import functools
from collections.abc import Callable
from collections.abc import Collection
from collections.abc import Generator
from contextlib import contextmanager
from typing import Any
from typing import ParamSpec
from typing import TypeVar
from typing import overload

from flask import g
from flask import json
from flask import request as _req
from werkzeug.local import LocalProxy

from authlib.oauth2 import OAuth2Error
from authlib.oauth2 import ResourceProtector as _ResourceProtector
from authlib.oauth2.rfc6749 import MissingAuthorizationError
from authlib.oauth2.rfc6749 import OAuth2Request
from authlib.oauth2.rfc6749._typevars import AccessTokenT

from .errors import raise_http_exception
from .requests import FlaskJsonRequest
from .signals import token_authenticated

_P = ParamSpec("_P")
_R = TypeVar("_R")


class ResourceProtector(_ResourceProtector[AccessTokenT]):
    """A protecting method for resource servers. Creating a ``require_oauth``
    decorator easily with ResourceProtector::

        from authlib.integrations.flask_oauth2 import ResourceProtector

        require_oauth = ResourceProtector()

        # add bearer token validator
        from authlib.oauth2.rfc6750 import BearerTokenValidator
        from project.models import Token


        class MyBearerTokenValidator(BearerTokenValidator):
            def authenticate_token(self, token_string):
                return Token.query.filter_by(access_token=token_string).first()


        require_oauth.register_token_validator(MyBearerTokenValidator())

        # protect resource with require_oauth


        @app.route("/user")
        @require_oauth(["profile"])
        def user_profile():
            user = User.get(current_token.user_id)
            return jsonify(user.to_dict())

    """

    def raise_error_response(self, error: OAuth2Error) -> Any:
        """Raise HTTPException for OAuth2Error. Developers can re-implement
        this method to customize the error response.

        :param error: OAuth2Error
        :raise: HTTPException
        """
        status = error.status_code
        body = json.dumps(dict(error.get_body()))
        headers = error.get_headers()
        raise_http_exception(status, body, headers)

    def acquire_token(
        self, scopes: str | Collection[str] | None = None, **kwargs: Any
    ) -> AccessTokenT:
        """A method to acquire current valid token with the given scope.

        :param scopes: a list of scope values
        :return: token object
        """
        request = FlaskJsonRequest(_req)
        # backward compatibility
        kwargs["scopes"] = scopes
        for claim in kwargs:
            if isinstance(kwargs[claim], str):
                kwargs[claim] = [kwargs[claim]]
        token = self.validate_request(request=request, **kwargs)
        token_authenticated.send(self, token=token)
        g.authlib_server_oauth2_token = token
        return token

    def acquire_request_token(
        self, request: OAuth2Request[Any, Any], scopes: Collection[str] | None = None
    ) -> AccessTokenT:
        """Acquire the token of the current Flask request with
        :meth:`acquire_token`.

        :param request: OAuth2Request instance
        :param scopes: a list of scope values
        :return: token object
        """
        return self.acquire_token(scopes)

    @contextmanager
    def acquire(
        self, scopes: str | Collection[str] | None = None
    ) -> Generator[AccessTokenT, None, None]:
        """The with statement of ``require_oauth``. Instead of using a
        decorator, you can use a with statement instead::

            @app.route("/api/user")
            def user_api():
                with require_oauth.acquire("profile") as token:
                    user = User.get(token.user_id)
                    return jsonify(user.to_dict())
        """
        try:
            yield self.acquire_token(scopes)
        except OAuth2Error as error:
            self.raise_error_response(error)

    @overload
    def __call__(
        self, scopes: Callable[_P, _R], optional: bool = False, **kwargs: Any
    ) -> Callable[_P, _R]: ...

    @overload
    def __call__(
        self,
        scopes: str | Collection[str] | None = None,
        optional: bool = False,
        **kwargs: Any,
    ) -> Callable[[Callable[_P, _R]], Callable[_P, _R]]: ...

    def __call__(
        self, scopes: Any = None, optional: bool = False, **kwargs: Any
    ) -> Any:
        claims = kwargs
        claims["scopes"] = scopes if not callable(scopes) else None

        def decorator(f: Callable[_P, _R]) -> Callable[_P, _R]:
            @functools.wraps(f)
            def decorated(*args: _P.args, **kwargs: _P.kwargs) -> _R:
                try:
                    self.acquire_token(**claims)
                except MissingAuthorizationError as error:
                    if optional:
                        return f(*args, **kwargs)
                    return self.raise_error_response(error)
                except OAuth2Error as error:
                    return self.raise_error_response(error)
                return f(*args, **kwargs)

            return decorated

        if callable(scopes):
            return decorator(scopes)
        return decorator


def _get_current_token() -> Any:
    return g.get("authlib_server_oauth2_token")


current_token: Any = LocalProxy(_get_current_token)
