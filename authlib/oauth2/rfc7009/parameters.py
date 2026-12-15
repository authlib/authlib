from collections.abc import MutableMapping

from authlib.common.urls import add_params_to_qs


def prepare_revoke_token_request(
    token: str,
    token_type_hint: str | None = None,
    body: str | None = None,
    headers: MutableMapping[str, str] | None = None,
) -> tuple[str, MutableMapping[str, str]]:
    """Construct request body and headers for revocation endpoint.

    :param token: access_token or refresh_token string.
    :param token_type_hint: Optional, `access_token` or `refresh_token`.
    :param body: current request body.
    :param headers: current request headers.
    :return: tuple of (body, headers)

    :rfc:`7009#section-2.1`
    """
    params = [("token", token)]
    if token_type_hint:
        params.append(("token_type_hint", token_type_hint))

    body = add_params_to_qs(body or "", params)
    if headers is None:
        headers = {}

    headers["Content-Type"] = "application/x-www-form-urlencoded"
    return body, headers
