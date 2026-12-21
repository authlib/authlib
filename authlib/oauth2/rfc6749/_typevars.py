"""Type variables of the server models.

They default to ``Any``, so classes used without type arguments keep
working with any model.
"""

from typing import Any

from authlib.common._typing import TypeVar

from .models import AuthorizationCodeMixin
from .models import ClientMixin
from .models import TokenMixin

ClientT = TypeVar("ClientT", bound=ClientMixin, default=Any)
UserT = TypeVar("UserT", default=Any)
CodeT = TypeVar("CodeT", bound=AuthorizationCodeMixin, default=Any)
TokenT = TypeVar("TokenT", bound=TokenMixin, default=Any)
#: The access token that a resource server validates. It is not always a
#: :class:`TokenMixin`: JWT access tokens are claims.
AccessTokenT = TypeVar("AccessTokenT", default=Any)
#: The HTTP response of the web framework.
ResponseT = TypeVar("ResponseT", default=Any)
