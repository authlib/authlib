from typing import Any
from typing import NoReturn
from typing import cast

from requests import PreparedRequest
from requests import Response
from requests import Session
from requests.auth import AuthBase

from authlib.common._typing import URLObject
from authlib.common.encoding import to_native
from authlib.oauth1 import SIGNATURE_HMAC_SHA1
from authlib.oauth1 import SIGNATURE_TYPE_HEADER
from authlib.oauth1 import ClientAuth
from authlib.oauth1.client import OAuth1Client

from ..base_client import OAuthError
from .utils import update_session_configure


class OAuth1Auth(AuthBase, ClientAuth):
    """Signs the request using OAuth 1 (RFC5849)."""

    def __call__(self, r: PreparedRequest) -> PreparedRequest:
        url, headers, body = self.prepare(
            cast(str, r.method), cast(str, r.url), cast(Any, r.headers), r.body
        )

        r.url = to_native(url)
        r.prepare_headers(headers)
        if body:
            r.body = body
        return r


class OAuth1Session(OAuth1Client[dict[str, Any]], Session):
    auth_class: type[ClientAuth] = OAuth1Auth

    def __init__(
        self,
        client_id: str,
        client_secret: str | None = None,
        token: str | None = None,
        token_secret: str | None = None,
        redirect_uri: str | URLObject | None = None,
        rsa_key: str | bytes | None = None,
        verifier: str | None = None,
        signature_method: str = SIGNATURE_HMAC_SHA1,
        signature_type: str = SIGNATURE_TYPE_HEADER,
        force_include_body: bool = False,
        **kwargs: Any,
    ):
        Session.__init__(self)
        update_session_configure(self, kwargs)
        OAuth1Client.__init__(
            self,
            session=self,
            client_id=client_id,
            client_secret=client_secret,
            token=token,
            token_secret=token_secret,
            redirect_uri=redirect_uri,
            rsa_key=rsa_key,
            verifier=verifier,
            signature_method=signature_method,
            signature_type=signature_type,
            force_include_body=force_include_body,
            **kwargs,
        )

    def rebuild_auth(
        self, prepared_request: PreparedRequest, response: Response
    ) -> None:
        """When being redirected we should always strip Authorization
        header, since nonce may not be reused as per OAuth spec.
        """
        if "Authorization" in prepared_request.headers:
            # If we get redirected to a new host, we should strip out
            # any authentication headers.
            prepared_request.headers.pop("Authorization", True)
            prepared_request.prepare_auth(self.auth)

    @staticmethod
    def handle_error(error_type: str, error_description: str) -> NoReturn:
        raise OAuthError(error_type, error_description)
