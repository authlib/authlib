"""Type variables of the server models.

They default to ``Any``, so classes used without type arguments keep
working with any model.
"""

import sys
from typing import Any

from .models import AuthorizationCodeMixin
from .models import ClientMixin
from .models import TokenMixin

if sys.version_info >= (3, 13):
    from typing import TypeVar
else:
    from typing_extensions import TypeVar

ClientT = TypeVar("ClientT", bound=ClientMixin, default=Any)
UserT = TypeVar("UserT", default=Any)
CodeT = TypeVar("CodeT", bound=AuthorizationCodeMixin, default=Any)
TokenT = TypeVar("TokenT", bound=TokenMixin, default=Any)
#: The access token that a resource server validates. It is not always a
#: :class:`TokenMixin`: JWT access tokens are claims.
AccessTokenT = TypeVar("AccessTokenT", default=Any)
#: The HTTP response of the web framework.
ResponseT = TypeVar("ResponseT", default=Any)
