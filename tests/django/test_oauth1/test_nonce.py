from types import SimpleNamespace

from django.core.cache import cache

from authlib.integrations.django_oauth1 import nonce


class ConcurrentCache:
    """Cache that runs another request between two operations."""

    other_request = None

    def _run_other_request(self):
        other_request, self.other_request = self.other_request, None
        if other_request:
            other_request()

    def get(self, key):
        rv = cache.get(key)
        self._run_other_request()
        return rv

    def set(self, key, value, timeout=None):
        return cache.set(key, value, timeout)

    def add(self, key, value, timeout=None):
        self._run_other_request()
        return cache.add(key, value, timeout)


def test_concurrent_requests_with_the_same_nonce(monkeypatch):
    """Only one of two simultaneous requests can use a nonce."""
    concurrent_cache = ConcurrentCache()
    monkeypatch.setattr(nonce, "cache", concurrent_cache)
    request = SimpleNamespace(timestamp="1", client_id="client", token="token")
    results = []

    def send_request():
        results.append(nonce.exists_nonce_in_cache("concurrent", request, 60))

    concurrent_cache.other_request = send_request
    send_request()
    assert sorted(results) == [False, True]
