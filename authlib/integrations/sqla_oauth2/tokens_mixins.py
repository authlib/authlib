import time
from typing import TYPE_CHECKING

from sqlalchemy import Column
from sqlalchemy import Integer
from sqlalchemy import String
from sqlalchemy import Text
from sqlalchemy.orm import Mapped

from authlib.oauth2.rfc6749 import AuthorizationCodeMixin
from authlib.oauth2.rfc6749 import ClientMixin
from authlib.oauth2.rfc6749 import TokenMixin


class OAuth2AuthorizationCodeMixin(AuthorizationCodeMixin):
    if TYPE_CHECKING:
        code: Mapped[str]
        client_id: Mapped[str]
        redirect_uri: Mapped[str | None]
        response_type: Mapped[str | None]
        scope: Mapped[str | None]
        nonce: Mapped[str | None]
        issued_at: Mapped[int]
        auth_time: Mapped[int | None]
        acr: Mapped[str | None]
        amr: Mapped[str | None]
        code_challenge: Mapped[str | None]
        code_challenge_method: Mapped[str | None]
    else:
        code = Column(String(120), unique=True, nullable=False)
        client_id = Column(String(48))
        redirect_uri = Column(Text, default="")
        response_type = Column(Text, default="")
        scope = Column(Text, default="")
        nonce = Column(Text)
        issued_at = Column(Integer, nullable=False, default=lambda: int(time.time()))
        auth_time = Column(Integer, nullable=True)
        acr = Column(Text, nullable=True)
        amr = Column(Text, nullable=True)

        code_challenge = Column(Text)
        code_challenge_method = Column(String(48))

    def is_expired(self) -> bool:
        return self.issued_at + 300 < time.time()

    def get_redirect_uri(self) -> str | None:
        return self.redirect_uri

    def get_scope(self) -> str | None:
        return self.scope

    def get_auth_time(self) -> int | None:
        return self.auth_time

    def get_acr(self) -> str | None:
        return self.acr

    def get_amr(self) -> list[str]:
        return self.amr.split() if self.amr else []

    def get_nonce(self) -> str | None:
        return self.nonce


class OAuth2TokenMixin(TokenMixin):
    if TYPE_CHECKING:
        client_id: Mapped[str]
        token_type: Mapped[str | None]
        access_token: Mapped[str]
        refresh_token: Mapped[str | None]
        scope: Mapped[str | None]
        issued_at: Mapped[int]
        access_token_revoked_at: Mapped[int]
        refresh_token_revoked_at: Mapped[int]
        expires_in: Mapped[int]
    else:
        client_id = Column(String(48))
        token_type = Column(String(40))
        access_token = Column(String(255), unique=True, nullable=False)
        refresh_token = Column(String(255), index=True)
        scope = Column(Text, default="")
        issued_at = Column(Integer, nullable=False, default=lambda: int(time.time()))
        access_token_revoked_at = Column(Integer, nullable=False, default=0)
        refresh_token_revoked_at = Column(Integer, nullable=False, default=0)
        expires_in = Column(Integer, nullable=False, default=0)

    def check_client(self, client: ClientMixin) -> bool:
        return self.client_id == client.get_client_id()

    def get_scope(self) -> str | None:
        return self.scope

    def get_expires_in(self) -> int:
        return self.expires_in

    def is_revoked(self) -> bool:
        return bool(self.access_token_revoked_at or self.refresh_token_revoked_at)

    def is_refresh_token_active(self) -> bool:
        return not self.refresh_token_revoked_at

    def is_expired(self) -> bool:
        if not self.expires_in:
            return False

        expires_at = self.issued_at + self.expires_in
        return expires_at < time.time()
