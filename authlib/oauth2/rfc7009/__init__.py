"""authlib.oauth2.rfc7009.
~~~~~~~~~~~~~~~~~~~~~~

This module represents a direct implementation of
OAuth 2.0 Token Revocation.

:rfc:`7009`
"""

from .parameters import prepare_revoke_token_request
from .revocation import RevocationEndpoint
from .revocation import RevocationTokenFormat

__all__ = [
    "prepare_revoke_token_request",
    "RevocationEndpoint",
    "RevocationTokenFormat",
]
