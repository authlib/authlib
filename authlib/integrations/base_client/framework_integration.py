import json
import time


class FrameworkIntegration:
    expires_in = 3600
    _max_states = 10

    def __init__(self, name, cache=None):
        self.name = name
        self.cache = cache

    def _get_cache_data(self, key):
        value = self.cache.get(key)
        if not value:
            return None
        try:
            return json.loads(value)
        except (TypeError, ValueError):
            return None

    @staticmethod
    def _is_state_expired(session_data):
        """Tell if the expiration time of a session entry is in the past."""
        exp = session_data.get("exp")
        return exp is not None and exp < time.time()

    def _clear_session_state(self, session):
        """Remove the expired entries of this client from the session."""
        now = time.time()
        prefix = f"_state_{self.name}_"
        for key in dict(session):
            if key.startswith(prefix):
                value = session[key]
                exp = value.get("exp")
                if not exp or exp < now:
                    session.pop(key)

    def _limit_session_state(self, session):
        """Make room for a new entry by removing the oldest ones of this client."""
        self._clear_session_state(session)
        prefix = f"_state_{self.name}_"
        keys = [
            key
            for key in dict(session)
            if key.startswith(prefix)
            and session[key].get("client", self.name) == self.name
        ]
        keys.sort(key=lambda key: session[key]["exp"], reverse=True)
        for key in keys[self._max_states - 1 :]:
            session.pop(key)

    def get_state_data(self, session, state):
        key = f"_state_{self.name}_{state}"
        session_data = session.get(key)
        if not session_data or self._is_state_expired(session_data):
            return None

        if self.cache:
            cached_value = self._get_cache_data(key)
        else:
            cached_value = session_data
        if cached_value:
            return cached_value.get("data")
        return None

    def set_state_data(self, session, state, data):
        key = f"_state_{self.name}_{state}"
        now = time.time()
        self._limit_session_state(session)
        if self.cache:
            self.cache.set(key, json.dumps({"data": data}), self.expires_in)
            session[key] = {"exp": now + self.expires_in, "client": self.name}
        else:
            session[key] = {
                "data": data,
                "exp": now + self.expires_in,
                "client": self.name,
            }

    def clear_state_data(self, session, state):
        key = f"_state_{self.name}_{state}"
        if self.cache and key in session:
            self.cache.delete(key)

        session.pop(key, None)
        self._clear_session_state(session)

    def update_token(self, token, refresh_token=None, access_token=None):
        raise NotImplementedError()

    @staticmethod
    def load_config(oauth, name, params):
        raise NotImplementedError()
