import functools
from collections.abc import Callable
from collections.abc import Collection
from typing import Any
from typing import Concatenate
from typing import Generic
from typing import ParamSpec
from typing import TypeVar
from typing import cast
from typing import overload

from django.http import HttpRequest
from django.http import JsonResponse

from authlib.oauth2 import OAuth2Error
from authlib.oauth2 import ResourceProtector as _ResourceProtector
from authlib.oauth2.rfc6749 import MissingAuthorizationError
from authlib.oauth2.rfc6749 import OAuth2Request
from authlib.oauth2.rfc6749._typevars import AccessTokenT
from authlib.oauth2.rfc6749._typevars import TokenT
from authlib.oauth2.rfc6750 import BearerTokenValidator as _BearerTokenValidator

from .requests import DjangoJsonRequest
from .requests import DjangoOAuth2Request
from .signals import token_authenticated

_P = ParamSpec("_P")
_R = TypeVar("_R")
_RequestT = TypeVar("_RequestT", bound=HttpRequest)


class ResourceProtector(_ResourceProtector[AccessTokenT]):
    def acquire_token(
        self,
        request: HttpRequest,
        scopes: str | Collection[str] | None = None,
        **kwargs: Any,
    ) -> AccessTokenT:
        """A method to acquire current valid token with the given scope.

        :param request: Django HTTP request instance
        :param scopes: a list of scope values
        :return: token object
        """
        req = DjangoJsonRequest(request)
        # backward compatibility
        kwargs["scopes"] = scopes
        for claim in kwargs:
            if isinstance(kwargs[claim], str):
                kwargs[claim] = [kwargs[claim]]
        token = self.validate_request(request=req, **kwargs)
        token_authenticated.send(sender=self.__class__, token=token)
        return token

    def acquire_request_token(
        self, request: OAuth2Request[Any, Any], scopes: Collection[str] | None = None
    ) -> AccessTokenT:
        """Acquire the token of the Django request with :meth:`acquire_token`.

        :param request: OAuth2Request instance
        :param scopes: a list of scope values
        :return: token object
        """
        django_request = cast(DjangoOAuth2Request[Any, Any], request).framework_request
        return self.acquire_token(django_request, scopes)

    @overload
    def __call__(
        self,
        scopes: Callable[Concatenate[_RequestT, _P], _R],
        optional: bool = False,
        **kwargs: Any,
    ) -> Callable[Concatenate[_RequestT, _P], _R | JsonResponse]: ...

    @overload
    def __call__(
        self,
        scopes: str | Collection[str] | None = None,
        optional: bool = False,
        **kwargs: Any,
    ) -> Callable[
        [Callable[Concatenate[_RequestT, _P], _R]],
        Callable[Concatenate[_RequestT, _P], _R | JsonResponse],
    ]: ...

    def __call__(
        self, scopes: Any = None, optional: bool = False, **kwargs: Any
    ) -> Any:
        claims = kwargs
        claims["scopes"] = scopes if not callable(scopes) else None

        def decorator(
            f: Callable[Concatenate[Any, _P], _R],
        ) -> Callable[Concatenate[Any, _P], _R | JsonResponse]:
            @functools.wraps(f)
            def decorated(
                request: Any, *args: _P.args, **kwargs: _P.kwargs
            ) -> _R | JsonResponse:
                try:
                    token = self.acquire_token(request, **claims)
                    request.oauth_token = token
                except MissingAuthorizationError as error:
                    if optional:
                        request.oauth_token = None
                        return f(request, *args, **kwargs)
                    return return_error_response(error)
                except OAuth2Error as error:
                    return return_error_response(error)
                return f(request, *args, **kwargs)

            return decorated

        if callable(scopes):
            return decorator(scopes)
        return decorator


class BearerTokenValidator(_BearerTokenValidator[TokenT], Generic[TokenT]):
    def __init__(
        self,
        token_model: type[TokenT],
        realm: str | None = None,
        **extra_attributes: Any,
    ):
        self.token_model: Any = token_model
        super().__init__(realm, **extra_attributes)

    def authenticate_token(self, token_string: str) -> TokenT | None:
        try:
            return self.token_model.objects.get(access_token=token_string)
        except self.token_model.DoesNotExist:
            return None


def return_error_response(error: OAuth2Error) -> JsonResponse:
    body = dict(error.get_body())
    resp = JsonResponse(body, status=error.status_code)
    headers = error.get_headers()
    for k, v in headers:
        resp[k] = v
    return resp
