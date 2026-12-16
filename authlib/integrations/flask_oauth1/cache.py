from collections.abc import Callable
from typing import Any

from authlib.oauth1 import TemporaryCredential

from .authorization_server import AuthorizationServer


def register_temporary_credential_hooks(
    authorization_server: AuthorizationServer,
    cache: Any,
    key_prefix: str = "temporary_credential:",
) -> None:
    """Register temporary credential related hooks to authorization server.

    :param authorization_server: AuthorizationServer instance
    :param cache: Cache instance
    :param key_prefix: key prefix for temporary credential
    """

    def create_temporary_credential(
        token: dict[str, Any], client_id: str, redirect_uri: str | None
    ) -> TemporaryCredential:
        key = key_prefix + token["oauth_token"]
        token["client_id"] = client_id
        if redirect_uri:
            token["oauth_callback"] = redirect_uri

        cache.set(key, token, timeout=86400)  # cache for one day
        return TemporaryCredential(token)

    def get_temporary_credential(oauth_token: str | None) -> TemporaryCredential | None:
        if not oauth_token:
            return None
        key = key_prefix + oauth_token
        value = cache.get(key)
        if value:
            return TemporaryCredential(value)

    def delete_temporary_credential(oauth_token: str | None) -> None:
        if oauth_token:
            key = key_prefix + oauth_token
            cache.delete(key)

    def create_authorization_verifier(
        credential: TemporaryCredential, grant_user: Any, verifier: str
    ) -> TemporaryCredential:
        key = key_prefix + credential.get_oauth_token()
        credential["oauth_verifier"] = verifier
        credential["user_id"] = grant_user.get_user_id()
        cache.set(key, credential, timeout=86400)
        return credential

    authorization_server.register_hook(
        "create_temporary_credential", create_temporary_credential
    )
    authorization_server.register_hook(
        "get_temporary_credential", get_temporary_credential
    )
    authorization_server.register_hook(
        "delete_temporary_credential", delete_temporary_credential
    )
    authorization_server.register_hook(
        "create_authorization_verifier", create_authorization_verifier
    )


def create_exists_nonce_func(
    cache: Any, key_prefix: str = "nonce:", expires: int = 86400
) -> Callable[[str, str, str, str | None], bool]:
    """Create an ``exists_nonce`` function that can be used in hooks and
    resource protector.

    .. warning::

        The cache must define an atomic ``add`` method. With a custom cache class
        that does not define it, replayed requests can be accepted.

    :param cache: Cache instance
    :param key_prefix: key prefix for temporary credential
    :param expires: Expire time for nonce
    """

    def exists_nonce(
        nonce: str, timestamp: str, client_id: str, oauth_token: str | None
    ) -> bool:
        key = f"{key_prefix}{nonce}-{timestamp}-{client_id}"
        if oauth_token:
            key = f"{key}-{oauth_token}"

        return not cache.add(key, 1, timeout=expires)

    return exists_nonce


def register_nonce_hooks(
    authorization_server: AuthorizationServer,
    cache: Any,
    key_prefix: str = "nonce:",
    expires: int = 86400,
) -> None:
    """Register nonce related hooks to authorization server.

    .. warning::

        The cache must define an atomic ``add`` method. With a custom cache class
        that does not define it, replayed requests can be accepted.

    :param authorization_server: AuthorizationServer instance
    :param cache: Cache instance
    :param key_prefix: key prefix for temporary credential
    :param expires: Expire time for nonce
    """
    exists_nonce = create_exists_nonce_func(cache, key_prefix, expires)
    authorization_server.register_hook("exists_nonce", exists_nonce)
