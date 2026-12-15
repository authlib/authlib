import time
from typing import Any

from ..rfc6749 import TokenMixin


class IntrospectionToken(dict[str, Any], TokenMixin):
    """The introspection response of RFC 7662 §2.2.

    It is a dict. The members of the response are also available as
    attributes, such as ``token.sub``.
    """

    def get_client_id(self) -> str | None:
        return self.get("client_id")

    def get_scope(self) -> str | None:
        return self.get("scope")

    def get_expires_in(self) -> int:
        # this method is only used in refresh token,
        # no need to implement it
        return 0

    def get_expires_at(self) -> int:
        return self.get("exp", 0)

    def check_client(self, client: Any) -> bool:
        """Check that the token was issued to the given client.

        :param client: the client to compare with the ``client_id`` member.
        """
        return self.get("client_id") == client.get_client_id()

    def is_expired(self) -> bool:
        """Check that the ``exp`` member is in the past.

        Per RFC 7662 §2.2, ``exp`` is optional. A token without it does not
        expire.
        """
        exp = self.get("exp")
        return exp is not None and exp < time.time()

    def is_revoked(self) -> bool:
        """Check that the token is not active.

        Per RFC 7662 §2.2, ``active`` is false for every token that cannot be
        used: revoked, expired, unknown, or issued to another resource server.
        """
        return not self.get("active")

    def __getattr__(self, key: str) -> Any:
        # https://tools.ietf.org/html/rfc7662#section-2.2
        available_keys = {
            "active",
            "scope",
            "client_id",
            "username",
            "token_type",
            "exp",
            "iat",
            "nbf",
            "sub",
            "aud",
            "iss",
            "jti",
        }
        try:
            return object.__getattribute__(self, key)
        except AttributeError as error:
            if key in available_keys:
                return self.get(key)
            raise error
