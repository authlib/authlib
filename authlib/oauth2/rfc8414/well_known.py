from authlib.common.urls import urlparse


def get_well_known_url(
    issuer: str, external: bool = False, suffix: str = "oauth-authorization-server"
) -> str:
    """Get well-known URI with issuer via :rfc:`8414#section-3.1`.

    :param issuer: URL of the issuer
    :param external: return full external url or not
    :param suffix: well-known URI suffix for RFC8414
    :return: URL
    """
    parsed = urlparse.urlparse(issuer)
    path = parsed.path
    if path and path != "/":
        url_path = f"/.well-known/{suffix}{path}"
    else:
        url_path = f"/.well-known/{suffix}"
    if not external:
        return url_path
    return parsed.scheme + "://" + parsed.netloc + url_path
