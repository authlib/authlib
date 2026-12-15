import secrets
from typing import TYPE_CHECKING
from typing import Any

from joserfc.jwk import KeySet
from sqlalchemy import Column
from sqlalchemy import Integer
from sqlalchemy import String
from sqlalchemy import Text
from sqlalchemy.orm import Mapped

from authlib.common.encoding import json_dumps
from authlib.common.encoding import json_loads
from authlib.common.encoding import to_bytes
from authlib.oauth2.rfc6749 import ClientMixin
from authlib.oauth2.rfc6749 import list_to_scope
from authlib.oauth2.rfc6749 import normalize_response_type
from authlib.oauth2.rfc6749 import scope_to_list


class OAuth2ClientMixin(ClientMixin):
    if TYPE_CHECKING:
        client_id: Mapped[str]
        client_secret: Mapped[str | None]
        client_id_issued_at: Mapped[int]
        client_secret_expires_at: Mapped[int]
        _client_metadata: Mapped[str | None]
    else:
        client_id = Column(String(48), index=True)
        client_secret = Column(String(120))
        client_id_issued_at = Column(Integer, nullable=False, default=0)
        client_secret_expires_at = Column(Integer, nullable=False, default=0)
        _client_metadata = Column("client_metadata", Text)

    @property
    def client_info(self) -> dict[str, Any]:
        """Implementation for Client Info in OAuth 2.0 Dynamic Client
        Registration Protocol via :rfc:`7591#section-3.2.1`.
        """
        client_info: dict[str, Any] = {
            "client_id": self.client_id,
            "client_id_issued_at": self.client_id_issued_at,
        }
        # Per RFC 7591 §3.2.1, client_secret_expires_at is only required if a
        # client_secret is issued.
        if not self.client_secret:
            return client_info

        client_info["client_secret"] = self.client_secret
        client_info["client_secret_expires_at"] = self.client_secret_expires_at
        return client_info

    @property
    def client_metadata(self) -> dict[str, Any]:
        if "client_metadata" in self.__dict__:
            return self.__dict__["client_metadata"]
        if self._client_metadata:
            data = json_loads(self._client_metadata)
            self.__dict__["client_metadata"] = data
            return data
        return {}

    def set_client_metadata(self, value: dict[str, Any]) -> None:
        self._client_metadata = json_dumps(value)
        if "client_metadata" in self.__dict__:
            del self.__dict__["client_metadata"]

    @property
    def redirect_uris(self) -> list[str]:
        return self.client_metadata.get("redirect_uris", [])

    @property
    def token_endpoint_auth_method(self) -> str:
        return self.client_metadata.get(
            "token_endpoint_auth_method", "client_secret_basic"
        )

    @property
    def grant_types(self) -> list[str]:
        return self.client_metadata.get("grant_types", [])

    @property
    def response_types(self) -> list[str]:
        return self.client_metadata.get("response_types", [])

    @property
    def client_name(self) -> str | None:
        return self.client_metadata.get("client_name")

    @property
    def client_uri(self) -> str | None:
        return self.client_metadata.get("client_uri")

    @property
    def logo_uri(self) -> str | None:
        return self.client_metadata.get("logo_uri")

    @property
    def scope(self) -> str:
        return self.client_metadata.get("scope", "")

    @property
    def contacts(self) -> list[str]:
        return self.client_metadata.get("contacts", [])

    @property
    def tos_uri(self) -> str | None:
        return self.client_metadata.get("tos_uri")

    @property
    def policy_uri(self) -> str | None:
        return self.client_metadata.get("policy_uri")

    @property
    def jwks_uri(self) -> str | None:
        return self.client_metadata.get("jwks_uri")

    @property
    def jwks(self) -> Any:
        return self.client_metadata.get("jwks", [])

    @property
    def software_id(self) -> str | None:
        return self.client_metadata.get("software_id")

    @property
    def software_version(self) -> str | None:
        return self.client_metadata.get("software_version")

    @property
    def id_token_signed_response_alg(self) -> str | None:
        return self.client_metadata.get("id_token_signed_response_alg")

    @property
    def default_max_age(self) -> int | float | None:
        return self.client_metadata.get("default_max_age")

    def get_client_id(self) -> str:
        return self.client_id

    def get_default_redirect_uri(self) -> str | None:
        if self.redirect_uris:
            return self.redirect_uris[0]

    def get_allowed_scope(self, scope: str | None) -> str:
        if not scope:
            return ""
        allowed = set(self.scope.split())
        scopes = scope_to_list(scope)
        return list_to_scope([s for s in scopes if s in allowed])

    def check_redirect_uri(self, redirect_uri: str) -> bool:
        return redirect_uri in self.redirect_uris

    def check_client_secret(self, client_secret: str) -> bool:
        if not self.client_secret:
            return False

        return secrets.compare_digest(
            to_bytes(self.client_secret),
            to_bytes(client_secret),
        )

    def get_jwks(self) -> KeySet | None:
        if jwks := self.client_metadata.get("jwks"):
            return KeySet.import_key_set(jwks)

        return None

    def get_client_secret(self) -> str | None:
        return self.client_secret or None

    def check_endpoint_auth_method(self, method: str, endpoint: str) -> bool:
        if endpoint == "token":
            return self.token_endpoint_auth_method == method
        # TODO
        return True

    def check_response_type(self, response_type: str) -> bool:
        return normalize_response_type(response_type) in [
            normalize_response_type(allowed) for allowed in self.response_types
        ]

    def check_grant_type(self, grant_type: str) -> bool:
        return grant_type in self.grant_types
