from collections.abc import Callable
from collections.abc import Mapping
from typing import Any
from typing import cast

from django.conf import settings
from django.http import HttpResponse
from django.utils.module_loading import import_string
from joserfc.jwk import Key
from joserfc.jwk import KeySet

from authlib.common.encoding import json_dumps
from authlib.common.security import generate_token as _generate_token
from authlib.oauth2 import AuthorizationServer as _AuthorizationServer
from authlib.oauth2.rfc6749 import OAuth2Request
from authlib.oauth2.rfc6749._typevars import ClientT
from authlib.oauth2.rfc6749._typevars import UserT
from authlib.oauth2.rfc6750 import BearerTokenGenerator

from .requests import DjangoJsonRequest
from .requests import DjangoOAuth2Request
from .signals import client_authenticated
from .signals import token_revoked


class AuthorizationServer(_AuthorizationServer[ClientT, UserT, HttpResponse]):
    """Django implementation of :class:`authlib.oauth2.rfc6749.AuthorizationServer`.
    Initialize it with client model and token model::

        from authlib.integrations.django_oauth2 import AuthorizationServer
        from your_project.models import OAuth2Client, OAuth2Token

        server = AuthorizationServer(OAuth2Client, OAuth2Token)

    To sign JWTs, like ID tokens, pass a ``resolve_jwks`` function that
    returns the keys of the server. See
    :meth:`~authlib.oauth2.rfc6749.AuthorizationServer.resolve_jwks`::

        def resolve_jwks():
            return KeySet.import_key_set(load_private_jwks())


        server = AuthorizationServer(OAuth2Client, OAuth2Token, resolve_jwks)

    The client model must implement
    :meth:`~authlib.oauth2.rfc6749.ClientMixin.get_jwks` and
    :meth:`~authlib.oauth2.rfc6749.ClientMixin.get_client_secret` to verify
    the JWTs of the clients.
    """

    def __init__(
        self,
        client_model: type[ClientT],
        token_model: type[Any],
        resolve_jwks: Callable[[], Any] | None = None,
    ):
        super().__init__()
        self.client_model: Any = client_model
        self.token_model = token_model
        self._resolve_jwks = resolve_jwks
        self.load_config(getattr(settings, "AUTHLIB_OAUTH2_PROVIDER", {}))

    def load_config(self, config: Mapping[str, Any]) -> None:
        self.config = config
        scopes_supported = self.config.get("scopes_supported")
        self.scopes_supported = scopes_supported
        # add default token generator
        self.register_token_generator("default", self.create_bearer_token_generator())

    def query_client(self, client_id: str) -> ClientT | None:
        """Default method for ``AuthorizationServer.query_client``. Developers MAY
        rewrite this function to meet their own needs.
        """
        try:
            return self.client_model.objects.get(client_id=client_id)
        except self.client_model.DoesNotExist:
            return None

    def resolve_jwks(self) -> Key | KeySet | None:
        if self._resolve_jwks is None:
            return None

        return self._resolve_jwks()

    def save_token(
        self, token: dict[str, Any], request: OAuth2Request[ClientT, UserT]
    ) -> Any:
        """Default method for ``AuthorizationServer.save_token``. Developers MAY
        rewrite this function to meet their own needs.
        """
        client: Any = request.client
        user: Any = request.user
        if user:
            user_id = user.pk
        else:
            user_id = client.user_id
        item = self.token_model(client_id=client.client_id, user_id=user_id, **token)
        item.save()
        return item

    def create_oauth2_request(
        self, request: Any
    ) -> "DjangoOAuth2Request[ClientT, UserT]":
        return DjangoOAuth2Request(request)

    def create_json_request(self, request: Any) -> DjangoJsonRequest:
        return DjangoJsonRequest(request)

    def handle_response(
        self,
        status: int | None,
        body: dict[str, Any] | str | None,
        headers: list[tuple[str, str]],
    ) -> HttpResponse:
        if isinstance(body, dict):
            body = json_dumps(body)
        resp = HttpResponse(body, status=status)
        # Per RFC 9110 §15.3.5, a 204 response has no content.
        if status == 204:
            del resp["Content-Type"]

        for k, v in headers:
            resp[k] = v

        return resp

    def send_signal(self, name: str, *args: Any, **kwargs: Any) -> None:
        if name == "after_authenticate_client":
            client_authenticated.send(*args, sender=self.__class__, **kwargs)
        elif name == "after_revoke_token":
            token_revoked.send(*args, sender=self.__class__, **kwargs)

    def create_bearer_token_generator(self) -> BearerTokenGenerator[ClientT, UserT]:
        """Default method to create BearerToken generator."""
        conf = self.config.get("access_token_generator", True)
        access_token_generator = cast(
            Callable[..., str], create_token_generator(conf, 42)
        )

        conf = self.config.get("refresh_token_generator", False)
        refresh_token_generator = create_token_generator(conf, 48)

        conf = self.config.get("token_expires_in")
        expires_generator = create_token_expires_in_generator(conf)

        return BearerTokenGenerator(
            access_token_generator=access_token_generator,
            refresh_token_generator=refresh_token_generator,
            expires_generator=expires_generator,
        )


def create_token_generator(
    token_generator_conf: Any, length: int = 42
) -> Callable[..., str] | None:
    if callable(token_generator_conf):
        return token_generator_conf

    if isinstance(token_generator_conf, str):
        return import_string(token_generator_conf)
    elif token_generator_conf is True:

        def token_generator(*args: Any, **kwargs: Any) -> str:
            return _generate_token(length)

        return token_generator


def create_token_expires_in_generator(
    expires_in_conf: Mapping[str, int] | None = None,
) -> Callable[[Any, str], int]:
    data: dict[str, int] = {}
    data.update(BearerTokenGenerator.GRANT_TYPES_EXPIRES_IN)
    if expires_in_conf:
        data.update(expires_in_conf)

    def expires_in(client: Any, grant_type: str) -> int:
        return data.get(grant_type, BearerTokenGenerator.DEFAULT_EXPIRES_IN)

    return expires_in
