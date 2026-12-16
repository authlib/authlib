import functools
from collections.abc import Callable
from typing import Any
from typing import Concatenate
from typing import ParamSpec
from typing import TypeVar
from typing import cast
from typing import overload

from django.conf import settings
from django.http import HttpRequest
from django.http import JsonResponse

from authlib.oauth1 import ClientMixin
from authlib.oauth1 import OAuth1Request
from authlib.oauth1 import ResourceProtector as _ResourceProtector
from authlib.oauth1 import TokenCredentialMixin
from authlib.oauth1.errors import OAuth1Error

from ..django_helpers import get_form
from .nonce import exists_nonce_in_cache

_P = ParamSpec("_P")
_R = TypeVar("_R")
_RequestT = TypeVar("_RequestT", bound=HttpRequest)


class ResourceProtector(_ResourceProtector):
    def __init__(self, client_model: Any, token_model: Any):
        self.client_model = client_model
        self.token_model = token_model

        config = getattr(settings, "AUTHLIB_OAUTH1_PROVIDER", {})
        methods = config.get("signature_methods", [])
        if methods and isinstance(methods, (list, tuple)):
            self.SUPPORTED_SIGNATURE_METHODS = methods

        self._nonce_expires_in = config.get("nonce_expires_in", 86400)

    def get_client_by_id(self, client_id: str) -> ClientMixin | None:
        try:
            return self.client_model.objects.get(client_id=client_id)
        except self.client_model.DoesNotExist:
            return None

    def get_token_credential(
        self, request: OAuth1Request
    ) -> TokenCredentialMixin | None:
        try:
            return self.token_model.objects.get(
                client_id=request.client_id, oauth_token=request.token
            )
        except self.token_model.DoesNotExist:
            return None

    def exists_nonce(self, nonce: str, request: OAuth1Request) -> bool:
        return exists_nonce_in_cache(nonce, request, self._nonce_expires_in)

    def acquire_credential(self, request: HttpRequest) -> Any:
        body = [(k, v) for k, values in get_form(request).lists() for v in values]
        url = request.build_absolute_uri()
        req = self.validate_request(
            cast(str, request.method), url, body, request.headers
        )
        return req.credential

    @overload
    def __call__(
        self, realm: Callable[Concatenate[_RequestT, _P], _R]
    ) -> Callable[Concatenate[_RequestT, _P], _R | JsonResponse]: ...

    @overload
    def __call__(
        self, realm: str | None = None
    ) -> Callable[
        [Callable[Concatenate[_RequestT, _P], _R]],
        Callable[Concatenate[_RequestT, _P], _R | JsonResponse],
    ]: ...

    def __call__(self, realm: Any = None) -> Any:
        def decorator(
            f: Callable[Concatenate[Any, _P], _R],
        ) -> Callable[Concatenate[Any, _P], _R | JsonResponse]:
            @functools.wraps(f)
            def decorated(
                request: Any, *args: _P.args, **kwargs: _P.kwargs
            ) -> _R | JsonResponse:
                try:
                    credential = self.acquire_credential(request)
                    request.oauth1_credential = credential
                except OAuth1Error as error:
                    body = dict(error.get_body())
                    resp = JsonResponse(body, status=error.status_code)
                    resp["Cache-Control"] = "no-store"
                    resp["Pragma"] = "no-cache"
                    return resp
                return f(request, *args, **kwargs)

            return decorated

        if callable(realm):
            return decorator(realm)
        return decorator
