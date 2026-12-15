import sys
import time
from typing import Any

if sys.version_info >= (3, 13):
    from typing import TypeVar
else:
    from typing_extensions import TypeVar


class DeviceCredentialMixin:
    def get_client_id(self) -> str:
        raise NotImplementedError()

    def get_scope(self) -> str | None:
        raise NotImplementedError()

    def get_user_code(self) -> str:
        raise NotImplementedError()

    def is_expired(self) -> bool:
        raise NotImplementedError()


#: The device credential model of :class:`DeviceCodeGrant`.
DeviceCredentialT = TypeVar(
    "DeviceCredentialT", bound=DeviceCredentialMixin, default=Any
)


class DeviceCredentialDict(dict[str, Any], DeviceCredentialMixin):
    def get_client_id(self) -> str:
        return self["client_id"]

    def get_scope(self) -> str | None:
        return self.get("scope")

    def get_user_code(self) -> str:
        return self["user_code"]

    def get_nonce(self) -> str | None:
        return self.get("nonce")

    def get_auth_time(self) -> int | None:
        return self.get("auth_time")

    def is_expired(self) -> bool:
        expires_at = self.get("expires_at")
        if expires_at is not None:
            return expires_at < time.time()

        return False
