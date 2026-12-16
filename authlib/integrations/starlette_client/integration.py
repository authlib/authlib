import json
import time
from collections.abc import Hashable
from collections.abc import Iterable
from typing import Any

from ..base_client import FrameworkIntegration


class StarletteIntegration(FrameworkIntegration):
    _session_in_cookie = True

    async def _get_cache_data(self, key: Hashable) -> Any:
        value = await self.cache.get(key)
        if not value:
            return None
        try:
            return json.loads(value)
        except (TypeError, ValueError):
            return None

    async def get_state_data(
        self, session: dict[str, Any] | None, state: str | None
    ) -> Any:
        key = f"_state_{self.name}_{state}"
        if self.cache:
            # require a session-bound marker to prove the callback originates
            # from the user-agent that started the flow (RFC 6749 §10.12)
            marker = session.get(key) if session is not None else None
            if marker is None or self._is_state_expired(marker):
                return None

            value = await self._get_cache_data(key)
        elif session is not None:
            value = session.get(key)
            if value and self._is_state_expired(value):
                return None
        else:
            value = None

        if value:
            return value.get("data")
        return None

    async def set_state_data(
        self, session: dict[str, Any] | None, state: str, data: Any
    ) -> None:
        key = f"_state_{self.name}_{state}"
        now = time.time()
        if self.cache:
            await self.cache.set(key, json.dumps({"data": data}), self.expires_in)
            if session is not None:
                self._limit_session_state(session)
                session[key] = {"exp": now + self.expires_in, "client": self.name}
        elif session is not None:
            self._limit_session_state(session)
            session[key] = {
                "data": data,
                "exp": now + self.expires_in,
                "client": self.name,
            }

    async def clear_state_data(
        self, session: dict[str, Any] | None, state: str | None
    ) -> None:
        key = f"_state_{self.name}_{state}"
        if self.cache and session is not None and key in session:
            await self.cache.delete(key)

        if session is not None:
            session.pop(key, None)
            self._clear_session_state(session)

    def update_token(
        self,
        token: dict[str, Any],
        refresh_token: str | None = None,
        access_token: str | None = None,
    ) -> None:
        pass

    @staticmethod
    def load_config(oauth: Any, name: str, params: Iterable[str]) -> dict[str, Any]:
        if not oauth.config:
            return {}

        rv = {}
        for k in params:
            conf_key = f"{name}_{k}".upper()
            v = oauth.config.get(conf_key, default=None)
            if v is not None:
                rv[k] = v
        return rv
