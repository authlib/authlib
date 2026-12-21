from typing import Any

from authlib.consts import default_json_headers


class AuthlibBaseError(Exception):
    """Base Exception for all errors in Authlib."""

    #: short-string error code
    error: str | None = None
    #: long-string to describe this error
    description: str = ""
    #: web page that describes this error
    uri: str | None = None

    def __init__(
        self,
        error: str | None = None,
        description: str | None = None,
        uri: str | None = None,
    ):
        if error is not None:
            self.error = error
        if description is not None:
            self.description = description
        if uri is not None:
            self.uri = uri

        message = f"{self.error}: {self.description}"
        super().__init__(message)

    def __repr__(self) -> str:
        return f'<{self.__class__.__name__} "{self.error}">'


class OAuthError(AuthlibBaseError):
    """Base Exception for the errors of the OAuth clients."""

    error = "oauth_error"


class AuthlibHTTPError(AuthlibBaseError):
    #: HTTP status code
    status_code: int = 400

    def __init__(
        self,
        error: str | None = None,
        description: str | None = None,
        uri: str | None = None,
        status_code: int | None = None,
    ):
        super().__init__(error, description, uri)
        if status_code is not None:
            self.status_code = status_code

    def get_error_description(self) -> str:
        return self.description

    def get_body(self) -> list[tuple[str, Any]]:
        error: list[tuple[str, Any]] = [("error", self.error)]

        if self.description:
            error.append(("error_description", self.description))

        if self.uri:
            error.append(("error_uri", self.uri))
        return error

    def get_headers(self) -> list[tuple[str, str]]:
        return default_json_headers[:]

    def __call__(
        self, uri: str | None = None
    ) -> tuple[int, dict[str, Any] | str, list[tuple[str, str]]]:
        self.uri = uri
        body = dict(self.get_body())
        headers = self.get_headers()
        return self.status_code, body, headers


class ContinueIteration(AuthlibBaseError):
    pass
