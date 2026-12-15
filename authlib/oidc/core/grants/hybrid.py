import logging
from typing import Any
from typing import ClassVar

from authlib.common.security import generate_token
from authlib.oauth2.rfc6749 import InvalidScopeError
from authlib.oauth2.rfc6749 import OAuth2Error
from authlib.oauth2.rfc6749 import OAuth2Request
from authlib.oauth2.rfc6749._typevars import ClientT
from authlib.oauth2.rfc6749._typevars import UserT
from authlib.oauth2.rfc6749.grants.authorization_code import (
    validate_code_authorization_request,
)

from .implicit import OpenIDImplicitGrant
from .util import is_openid_scope
from .util import set_id_token_hint_sub
from .util import validate_nonce
from .util import validate_request_object_support
from .util import validate_response_mode

log = logging.getLogger(__name__)


class OpenIDHybridGrant(OpenIDImplicitGrant[ClientT, UserT]):
    #: Generated "code" length
    AUTHORIZATION_CODE_LENGTH: ClassVar[int] = 48

    RESPONSE_TYPES = {"code id_token", "code token", "code id_token token"}
    GRANT_TYPE = "code"

    def generate_authorization_code(self) -> str:
        """ "The method to generate "code" value for authorization code data.
        Developers may rewrite this method, or customize the code length with::

            class MyAuthorizationCodeGrant(AuthorizationCodeGrant):
                AUTHORIZATION_CODE_LENGTH = 32  # default is 48
        """
        return generate_token(self.AUTHORIZATION_CODE_LENGTH)

    def save_authorization_code(
        self, code: str, request: OAuth2Request[ClientT, UserT]
    ) -> None:
        """Save authorization_code for later use. Developers MUST implement
        it in subclass. Here is an example::

            def save_authorization_code(self, code, request):
                client = request.client
                auth_code = AuthorizationCode(
                    code=code,
                    client_id=client.client_id,
                    redirect_uri=request.payload.redirect_uri,
                    scope=request.scope,
                    nonce=request.payload.data.get("nonce"),
                    auth_time=request.auth_time,
                    acr=request.acr,
                    amr=request.amr,
                    user_id=request.user.id,
                )
                auth_code.save()
        """
        raise NotImplementedError()

    def validate_authorization_request(self) -> str:
        redirect_uri = validate_code_authorization_request(self)
        validate_response_mode(self, redirect_uri)
        if not is_openid_scope(self.request.scope):
            raise InvalidScopeError(
                "Missing 'openid' scope",
                redirect_uri=redirect_uri,
                redirect_fragment=True,
            )

        # Per OpenID Connect Core §3.3.2.1, nonce is REQUIRED if the Response
        # Type of the request is code id_token or code id_token token and
        # OPTIONAL when the Response Type of the request is code token.
        assert self.request.payload.response_type is not None
        response_types = self.request.payload.response_type.split()
        try:
            validate_request_object_support(self.request)
            validate_nonce(
                self.request, self.exists_nonce, required="id_token" in response_types
            )
        except OAuth2Error as error:
            error.redirect_uri = redirect_uri
            error.redirect_fragment = True
            raise error

        set_id_token_hint_sub(
            self.request, self, redirect_uri=redirect_uri, redirect_fragment=True
        )
        return redirect_uri

    def create_granted_params(self, grant_user: UserT) -> list[tuple[str, Any]]:
        self.request.user = grant_user
        client = self.request.client
        code = self.generate_authorization_code()
        self.save_authorization_code(code, self.request)
        params: list[tuple[str, Any]] = [("code", code)]
        token = self.generate_token(
            grant_type="implicit",
            user=grant_user,
            scope=self.request.scope,
            include_refresh_token=False,
        )

        assert self.request.payload.response_type is not None
        response_types = self.request.payload.response_type.split()
        if "token" in response_types:
            log.debug("Grant token %r to %r", token, client)
            self.server.save_token(token, self.request)
            if "id_token" in response_types:
                token = self.process_implicit_token(token, code)
        else:
            # response_type is "code id_token"
            token = {"expires_in": token["expires_in"], "scope": token["scope"]}
            token = self.process_implicit_token(token, code)

        params.extend([(k, token[k]) for k in token])
        return params
