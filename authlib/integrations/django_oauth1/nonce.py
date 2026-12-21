from django.core.cache import cache

from authlib.oauth1 import OAuth1Request


def exists_nonce_in_cache(nonce: str, request: OAuth1Request, timeout: int) -> bool:
    key_prefix = "nonce:"
    timestamp = request.timestamp
    client_id = request.client_id
    token = request.token
    key = f"{key_prefix}{nonce}-{timestamp}-{client_id}"
    if token:
        key = f"{key}-{token}"

    return not cache.add(key, 1, timeout=timeout)
