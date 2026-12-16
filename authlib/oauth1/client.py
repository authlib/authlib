from collections.abc import Mapping
from typing import Any
from typing import Generic
from typing import NoReturn
from typing import cast

from authlib.common._typing import TokenResultT
from authlib.common._typing import URLObject
from authlib.common.encoding import json_loads
from authlib.common.encoding import to_unicode
from authlib.common.urls import add_params_to_uri
from authlib.common.urls import url_decode
from authlib.common.urls import urlparse

from .rfc5849 import SIGNATURE_HMAC_SHA1
from .rfc5849 import SIGNATURE_TYPE_HEADER
from .rfc5849 import ClientAuth


class OAuth1Client(Generic[TokenResultT]):
    """An OAuth 1 client. Its type argument is what the methods that fetch a
    token return: a token, or a coroutine of a token."""

    auth_class: type[ClientAuth] = ClientAuth

    def __init__(
        self,
        session: Any,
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
        realm: str | None = None,
        **kwargs: Any,
    ):
        if not client_id:
            raise ValueError('Missing "client_id"')

        self.session = session
        self.auth: Any = self.auth_class(
            client_id,
            client_secret=client_secret,
            token=token,
            token_secret=token_secret,
            redirect_uri=to_unicode(redirect_uri),
            signature_method=signature_method,
            signature_type=signature_type,
            rsa_key=rsa_key,
            verifier=verifier,
            realm=realm,
            force_include_body=force_include_body,
        )
        self._kwargs = kwargs

    @property
    def redirect_uri(self) -> str | None:
        return self.auth.redirect_uri

    @redirect_uri.setter
    def redirect_uri(self, uri: str | URLObject | None) -> None:
        self.auth.redirect_uri = to_unicode(uri)

    @property
    def token(self) -> dict[str, Any]:
        return dict(
            oauth_token=self.auth.token,
            oauth_token_secret=self.auth.token_secret,
            oauth_verifier=self.auth.verifier,
        )

    @token.setter
    def token(self, token: Mapping[str, Any] | None) -> None:
        """This token setter is designed for an easy integration for
        OAuthClient. Make sure both OAuth1Session and OAuth2Session
        have token setters.
        """
        if token is None:
            self.auth.token = None
            self.auth.token_secret = None
            self.auth.verifier = None
        elif "oauth_token" in token:
            self.auth.token = token["oauth_token"]
            if "oauth_token_secret" in token:
                self.auth.token_secret = token["oauth_token_secret"]
            if "oauth_verifier" in token:
                self.auth.verifier = token["oauth_verifier"]
        else:
            message = f"oauth_token is missing: {token!r}"
            self.handle_error("missing_token", message)

    def create_authorization_url(
        self, url: str | URLObject, request_token: str | None = None, **kwargs: Any
    ) -> str:
        """Create an authorization URL by appending request_token and optional
        kwargs to url.

        This is the second step in the OAuth 1 workflow. The user should be
        redirected to this authorization URL, grant access to you, and then
        be redirected back to you. The redirection back can either be specified
        during client registration or by supplying a callback URI per request.

        :param url: The authorization endpoint URL.
        :param request_token: The previously obtained request token.
        :param kwargs: Optional parameters to append to the URL.
        :returns: The authorization URL with new parameters embedded.
        """
        kwargs["oauth_token"] = request_token or self.auth.token
        if self.auth.redirect_uri:
            kwargs["oauth_callback"] = self.auth.redirect_uri
        return add_params_to_uri(to_unicode(url), kwargs.items())

    def fetch_request_token(self, url: str | URLObject, **kwargs: Any) -> TokenResultT:
        """Method for fetching an access token from the token endpoint.

        This is the first step in the OAuth 1 workflow. A request token is
        obtained by making a signed post request to url. The token is then
        parsed from the application/x-www-form-urlencoded response and ready
        to be used to construct an authorization url.

        :param url: Request Token endpoint.
        :param kwargs: Extra parameters to include for fetching token.
        :return: A Request Token dict.
        """
        return self._fetch_token(url, **kwargs)

    def fetch_access_token(
        self, url: str | URLObject, verifier: str | None = None, **kwargs: Any
    ) -> TokenResultT:
        """Method for fetching an access token from the token endpoint.

        This is the final step in the OAuth 1 workflow. An access token is
        obtained using all previously obtained credentials, including the
        verifier from the authorization step.

        :param url: Access Token endpoint.
        :param verifier: A verifier string to prove authorization was granted.
        :param kwargs: Extra parameters to include for fetching access token.
        :return: A token dict.
        """
        if verifier:
            self.auth.verifier = verifier
        if not self.auth.verifier:
            self.handle_error("missing_verifier", 'Missing "verifier" value')
        return self._fetch_token(url, **kwargs)

    def parse_authorization_response(self, url: str | URLObject) -> dict[str, str]:
        """Extract parameters from the post authorization redirect
        response URL.

        :param url: The full URL that resulted from the user being redirected
                    back from the OAuth provider to you, the client.
        :returns: A dict of parameters extracted from the URL.
        """
        token = dict(url_decode(urlparse.urlparse(to_unicode(url)).query))
        self.token = token
        return token

    def _fetch_token(self, url: str | URLObject, **kwargs: Any) -> TokenResultT:
        resp = self.session.post(to_unicode(url), auth=self.auth, **kwargs)
        token = self.parse_response_token(resp.status_code, resp.text)
        self.token = token
        self.auth.verifier = None
        return cast(TokenResultT, token)

    def parse_response_token(self, status_code: int, text: str) -> dict[str, Any]:
        if status_code >= 400:
            message = (
                f"Token request failed with code {status_code}, response was '{text}'."
            )
            self.handle_error("fetch_token_denied", message)

        try:
            text = text.strip()
            if text.startswith("{"):
                token = json_loads(text)
            else:
                token = dict(url_decode(text))
        except (TypeError, ValueError) as e:
            error = (
                "Unable to decode token from token response. "
                "This is commonly caused by an unsuccessful request where"
                " a non urlencoded error message is returned. "
                f"The decoding error was {e}"
            )
            raise ValueError(error) from e
        return token

    @staticmethod
    def handle_error(error_type: str, error_description: str) -> NoReturn:
        raise ValueError(f"{error_type}: {error_description}")

    def __del__(self) -> None:
        try:
            del self.session
        except AttributeError:
            pass
