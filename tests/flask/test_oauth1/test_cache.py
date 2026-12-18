from authlib.integrations.flask_oauth1 import create_exists_nonce_func

from ..cache import SimpleCache


class ConcurrentCache:
    """Cache that runs another request between two operations."""

    def __init__(self):
        self.cache = SimpleCache()
        self.other_request = None

    def _run_other_request(self):
        other_request, self.other_request = self.other_request, None
        if other_request:
            other_request()

    def has(self, key):
        rv = self.cache.has(key)
        self._run_other_request()
        return rv

    def set(self, key, value, timeout=None):
        return self.cache.set(key, value, timeout)

    def add(self, key, value, timeout=None):
        self._run_other_request()
        return self.cache.add(key, value, timeout)


def test_concurrent_requests_with_the_same_nonce():
    """Only one of two simultaneous requests can use a nonce."""
    cache = ConcurrentCache()
    exists_nonce = create_exists_nonce_func(cache)
    results = []

    def send_request():
        results.append(exists_nonce("nonce", "1", "client", "token"))

    cache.other_request = send_request
    send_request()
    assert sorted(results) == [False, True]
