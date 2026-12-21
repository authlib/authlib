from collections.abc import Iterable
from collections.abc import Iterator
from typing import Any
from urllib.request import parse_http_list
from urllib.request import parse_keqv_list

from authlib.common._typing import Headers
from authlib.common.urls import extract_params
from authlib.common.urls import url_decode
from authlib.common.urls import urlparse

from .errors import DuplicatedOAuthProtocolParameterError
from .errors import InsecureTransportError
from .errors import InvalidRequestError
from .signature import SIGNATURE_TYPE_BODY
from .signature import SIGNATURE_TYPE_HEADER
from .signature import SIGNATURE_TYPE_QUERY
from .util import unescape


class OAuth1Request:
    query: str
    query_params: list[tuple[str, str]]
    body_params: list[tuple[str, str]]
    auth_params: list[tuple[str, str]]
    realm: str | None
    signature_type: str | None
    oauth_params: dict[str, str]
    params: list[tuple[str, str]]

    def __init__(
        self,
        method: str,
        uri: str,
        body: Any = None,
        headers: Headers | None = None,
    ):
        InsecureTransportError.check(uri)
        self.method = method
        self.uri = uri
        self.body = body
        self.headers: Headers = headers or {}

        # states namespaces
        self.client: Any = None
        self.credential: Any = None
        self.user: Any = None

        self.query = urlparse.urlparse(uri).query
        try:
            self.query_params = url_decode(self.query)
        except ValueError as exc:
            raise InvalidRequestError("Malformed query string") from exc

        self.body_params = extract_params(body) or []

        self.auth_params, self.realm = _parse_authorization_header(self.headers)
        self.signature_type, self.oauth_params = _parse_oauth_params(
            self.query_params, self.body_params, self.auth_params
        )

        params: list[tuple[str, str]] = []
        params.extend(self.query_params)
        params.extend(self.body_params)
        # Per RFC 5849 §3.4.1.3.1, the "realm" parameter of the "Authorization"
        # header is excluded from the signature.
        params.extend((k, v) for k, v in self.auth_params if k != "realm")
        self.params = params

    @property
    def client_id(self) -> str | None:
        return self.oauth_params.get("oauth_consumer_key")

    @property
    def client_secret(self) -> str | None:
        if self.client:
            return self.client.get_client_secret()

    @property
    def rsa_public_key(self) -> str | bytes | None:
        if self.client:
            return self.client.get_rsa_public_key()

    @property
    def timestamp(self) -> str | None:
        return self.oauth_params.get("oauth_timestamp")

    @property
    def redirect_uri(self) -> str | None:
        return self.oauth_params.get("oauth_callback")

    @property
    def signature(self) -> str | None:
        return self.oauth_params.get("oauth_signature")

    @property
    def signature_method(self) -> str | None:
        return self.oauth_params.get("oauth_signature_method")

    @property
    def token(self) -> str | None:
        return self.oauth_params.get("oauth_token")

    @property
    def token_secret(self) -> str | None:
        if self.credential:
            return self.credential.get_oauth_token_secret()


def _filter_oauth(params: Iterable[tuple[str, str]]) -> Iterator[tuple[str, str]]:
    for k, v in params:
        if k.startswith("oauth_"):
            yield (k, v)


def _parse_authorization_header(
    headers: Headers,
) -> tuple[list[tuple[str, str]], str | None]:
    """Parse an OAuth authorization header into a list of 2-tuples."""
    authorization_header = headers.get("Authorization")
    if not authorization_header:
        return [], None

    auth_scheme = "oauth "
    if authorization_header.lower().startswith(auth_scheme):
        items = parse_http_list(authorization_header[len(auth_scheme) :])
        try:
            items = parse_keqv_list(items).items()
            auth_params = [(unescape(k), unescape(v)) for k, v in items]
            realm = dict(auth_params).get("realm")
            return auth_params, realm
        except (IndexError, ValueError):
            pass

    raise InvalidRequestError("Malformed authorization header")


def _parse_oauth_params(
    query_params: list[tuple[str, str]],
    body_params: list[tuple[str, str]],
    auth_params: list[tuple[str, str]],
) -> tuple[str | None, dict[str, str]]:
    oauth_params_set = [
        (SIGNATURE_TYPE_QUERY, list(_filter_oauth(query_params))),
        (SIGNATURE_TYPE_BODY, list(_filter_oauth(body_params))),
        (SIGNATURE_TYPE_HEADER, list(_filter_oauth(auth_params))),
    ]
    oauth_params_set = [params for params in oauth_params_set if params[1]]
    if len(oauth_params_set) > 1:
        found_types = [p[0] for p in oauth_params_set]
        raise DuplicatedOAuthProtocolParameterError(
            '"oauth_" params must come from only 1 signature type '
            "but were found in {}".format(",".join(found_types))
        )

    if oauth_params_set:
        signature_type = oauth_params_set[0][0]
        oauth_params = dict(oauth_params_set[0][1])
    else:
        signature_type = None
        oauth_params = {}
    return signature_type, oauth_params
