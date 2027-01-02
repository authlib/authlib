"""Asynchronous authorization code grant."""

import logging
from typing import Any
from typing import ClassVar
from typing import Generic

from authlib.common.security import generate_token
from authlib.oauth2.rfc6749._typevars import ClientT
from authlib.oauth2.rfc6749._typevars import CodeT
from authlib.oauth2.rfc6749._typevars import UserT
from authlib.oauth2.rfc6749.errors import AccessDeniedError
from authlib.oauth2.rfc6749.errors import InvalidGrantError
from authlib.oauth2.rfc6749.errors import InvalidRequestError
from authlib.oauth2.rfc6749.errors import OAuth2Error
from authlib.oauth2.rfc6749.errors import UnauthorizedClientError
from authlib.oauth2.rfc6749.responses import AuthorizationResponse
from authlib.oauth2.rfc6749.responses import JsonResponse

from .._utils import maybe_await
from .base import AuthorizationEndpointMixin
from .base import BaseGrant
from .base import TokenEndpointMixin

log = logging.getLogger(__name__)


class AuthorizationCodeGrant(
    BaseGrant[ClientT, UserT],
    AuthorizationEndpointMixin[ClientT, UserT],
    TokenEndpointMixin[ClientT, UserT],
    Generic[ClientT, UserT, CodeT],
):
    """Asynchronous counterpart of
    :class:`authlib.oauth2.rfc6749.grants.AuthorizationCodeGrant`.
    """

    TOKEN_ENDPOINT_AUTH_METHODS: list[str] = [
        "client_secret_basic",
        "client_secret_post",
    ]
    AUTHORIZATION_CODE_LENGTH: int = 48
    RESPONSE_TYPES: ClassVar[set[str]] = {"code"}
    GRANT_TYPE: ClassVar[str] = "authorization_code"

    async def validate_authorization_request(self) -> str:
        request = self.request
        log.debug("Validate authorization request of %r", request.payload.client_id)
        client = await maybe_await(self.query_authorization_client())
        redirect_uri = self.validate_authorization_redirect_uri(request, client)
        response_type = request.payload.response_type
        assert response_type is not None
        if not await maybe_await(client.check_response_type(response_type)):
            raise UnauthorizedClientError(
                f"The client is not authorized to use 'response_type={response_type}'",
                redirect_uri=redirect_uri,
                redirect_fragment=self.ERROR_RESPONSE_FRAGMENT,
            )

        request.client = client

        try:
            await self.validate_authorization_request_payload(redirect_uri)
        except OAuth2Error as error:
            error.redirect_uri = redirect_uri
            error.redirect_fragment = self.ERROR_RESPONSE_FRAGMENT
            raise error
        return redirect_uri

    async def create_authorization_response(
        self, redirect_uri: str, grant_user: UserT | None
    ) -> AuthorizationResponse:
        if not grant_user:
            raise AccessDeniedError(redirect_uri=redirect_uri)

        self.request.user = grant_user

        code = await maybe_await(self.generate_authorization_code())
        await maybe_await(self.save_authorization_code(code, self.request))

        params = [("code", code)]
        if self.request.payload.state:
            params.append(("state", self.request.payload.state))

        return AuthorizationResponse(
            redirect_uri, params, self.response_mode or self.RESPONSE_MODE
        )

    async def validate_token_request(self) -> None:
        client = await self.authenticate_token_endpoint_client()

        log.debug("Validate token request of %r", client)
        if not await maybe_await(client.check_grant_type(self.GRANT_TYPE)):
            raise UnauthorizedClientError(
                f"The client is not authorized to use 'grant_type={self.GRANT_TYPE}'"
            )

        code = self.request.form.get("code")
        if code is None:
            raise InvalidRequestError("Missing 'code' in request.")

        authorization_code = await maybe_await(
            self.query_authorization_code(code, client)
        )
        if not authorization_code:
            await maybe_await(self.revoke_authorization_code_tokens(code, client))
            raise InvalidGrantError("Invalid 'code' in request.")

        log.debug("Validate token redirect_uri of %r", client)
        redirect_uri = self.request.payload.redirect_uri
        original_redirect_uri = await maybe_await(authorization_code.get_redirect_uri())
        if original_redirect_uri and redirect_uri != original_redirect_uri:
            raise InvalidGrantError("Invalid 'redirect_uri' in request.")

        self.request.client = client
        self.request.authorization_code = authorization_code

    async def create_token_response(self) -> JsonResponse:
        client = self.request.client
        authorization_code = self.request.authorization_code

        user = await maybe_await(self.authenticate_user(authorization_code))
        if not user:
            raise InvalidGrantError("There is no 'user' for this code.")
        self.request.user = user

        scope = await maybe_await(authorization_code.get_scope())
        token = await self.generate_token(
            user=user,
            scope=scope,
            include_refresh_token=await maybe_await(
                self.should_issue_refresh_token(client, authorization_code)
            ),
        )
        log.debug("Issue token %r to %r", token, client)

        await self.save_token(token)
        try:
            await maybe_await(self.delete_authorization_code(authorization_code))
        except InvalidGrantError:
            await maybe_await(
                self.revoke_authorization_code_tokens(self.request.form["code"], client)
            )
            raise

        return JsonResponse(token, headers=self.TOKEN_RESPONSE_HEADER)

    async def generate_authorization_code(self) -> str:
        return generate_token(self.AUTHORIZATION_CODE_LENGTH)

    async def save_authorization_code(self, code: str, request: Any) -> object:
        raise NotImplementedError()

    async def query_authorization_code(
        self, code: str, client: ClientT
    ) -> CodeT | None:
        raise NotImplementedError()

    async def delete_authorization_code(self, authorization_code: CodeT) -> None:
        raise NotImplementedError()

    async def revoke_authorization_code_tokens(
        self, code: str, client: ClientT
    ) -> None:
        """Revoke tokens issued with a reused authorization code."""

    async def authenticate_user(self, authorization_code: CodeT) -> UserT | None:
        raise NotImplementedError()

    async def should_issue_refresh_token(
        self, client: ClientT, authorization_code: CodeT
    ) -> bool:
        return bool(await maybe_await(client.check_grant_type("refresh_token")))
