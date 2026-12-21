from collections.abc import Iterable
from collections.abc import Mapping
from typing import Any

from django.conf import settings
from django.dispatch import Signal

from ..base_client import FrameworkIntegration

token_update = Signal()


class DjangoIntegration(FrameworkIntegration):
    def update_token(
        self,
        token: dict[str, Any],
        refresh_token: str | None = None,
        access_token: str | None = None,
    ) -> None:
        token_update.send(
            sender=self.__class__,
            name=self.name,
            token=token,
            refresh_token=refresh_token,
            access_token=access_token,
        )

    @staticmethod
    def load_config(
        oauth: Any, name: str, params: Iterable[str]
    ) -> Mapping[str, Any] | None:
        config = getattr(settings, "AUTHLIB_OAUTH_CLIENTS", None)
        if config:
            return config.get(name)
