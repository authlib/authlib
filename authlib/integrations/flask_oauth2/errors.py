from typing import Any
from typing import NoReturn

from werkzeug.exceptions import HTTPException
from werkzeug.sansio.response import Response


class _HTTPException(HTTPException):
    def __init__(
        self,
        code: int,
        body: str,
        headers: list[tuple[str, str]],
        response: Response | None = None,
    ):
        super().__init__(None, response)
        self.code = code

        self.body = body
        self.headers = headers

    def get_body(
        self, environ: dict[str, Any] | None = None, scope: dict[str, Any] | None = None
    ) -> str:
        return self.body

    def get_headers(
        self, environ: dict[str, Any] | None = None, scope: dict[str, Any] | None = None
    ) -> list[tuple[str, str]]:
        return self.headers


def raise_http_exception(
    status: int, body: str, headers: list[tuple[str, str]]
) -> NoReturn:
    raise _HTTPException(status, body, headers)
