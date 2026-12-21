from __future__ import annotations

from collections import defaultdict
from functools import cached_property
from typing import Any

from flask.wrappers import Request
from werkzeug.datastructures import CombinedMultiDict
from werkzeug.datastructures import ImmutableMultiDict
from werkzeug.datastructures import MultiDict

from authlib.oauth2.rfc6749 import JsonPayload
from authlib.oauth2.rfc6749 import JsonRequest
from authlib.oauth2.rfc6749 import OAuth2Payload
from authlib.oauth2.rfc6749 import OAuth2Request
from authlib.oauth2.rfc6749._typevars import ClientT
from authlib.oauth2.rfc6749._typevars import UserT


class FlaskOAuth2Payload(OAuth2Payload):
    def __init__(self, request: Request):
        self._request = request

    @property
    def data(self) -> CombinedMultiDict[str, str]:
        return self._request.values

    @cached_property
    def datalist(self) -> dict[str, list[str]]:
        values: defaultdict[str, list[str]] = defaultdict(list)
        for k in self.data:
            values[k].extend(self.data.getlist(k))
        return values


class FlaskOAuth2Request(OAuth2Request[ClientT, UserT]):
    def __init__(self, request: Request):
        super().__init__(
            method=request.method, uri=request.url, headers=request.headers
        )
        self._request = request
        self.payload = FlaskOAuth2Payload(request)

    @property
    def framework_request(self) -> Request:
        """The Flask request of this OAuth 2.0 request."""
        return self._request

    @property
    def args(self) -> MultiDict[str, str]:
        return self._request.args

    @property
    def form(self) -> ImmutableMultiDict[str, str]:
        return self._request.form


class FlaskJsonPayload(JsonPayload):
    def __init__(self, request: Request):
        self._request = request

    @cached_property
    def data(self) -> Any:
        try:
            return self._request.get_json(force=True, silent=True)
        except RecursionError:
            return None


class FlaskJsonRequest(JsonRequest):
    def __init__(self, request: Request):
        super().__init__(request.method, request.url, request.headers)
        self._request = request
        self.payload = FlaskJsonPayload(request)

    @property
    def form(self) -> ImmutableMultiDict[str, str]:
        return self._request.form
