import time
from collections.abc import Mapping
from typing import Any
from typing import Self
from typing import overload


class OAuth2Token(dict[str, Any]):
    def __init__(self, params: dict[str, Any]):
        if params.get("expires_at") is not None:
            try:
                params["expires_at"] = int(params["expires_at"])
            except ValueError:
                # If expires_at is not parseable, fall back to expires_in if available
                # Otherwise leave expires_at untouched
                if params.get("expires_in"):
                    params["expires_at"] = int(time.time()) + int(params["expires_in"])

        elif params.get("expires_in"):
            params["expires_at"] = int(time.time()) + int(params["expires_in"])

        super().__init__(params)

    def is_expired(self, leeway: int = 60) -> bool | None:
        expires_at = self.get("expires_at")
        if expires_at is None:
            return None
        # Only check expiration if expires_at is an integer
        if not isinstance(expires_at, int):
            return None
        # small timedelta to consider token as expired before it actually expires
        expiration_threshold = expires_at - leeway
        return expiration_threshold < time.time()

    @overload
    @classmethod
    def from_dict(cls, token: Mapping[str, Any]) -> Self: ...

    @overload
    @classmethod
    def from_dict(cls, token: None) -> None: ...

    @classmethod
    def from_dict(cls, token: Mapping[str, Any] | None) -> Self | None:
        if token is None or isinstance(token, cls):
            return token

        return cls(token if isinstance(token, dict) else dict(token))
