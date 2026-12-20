from django.http import HttpRequest
from django.http import QueryDict

_URLENCODED = "application/x-www-form-urlencoded"


def get_form(request: HttpRequest) -> QueryDict:
    """Return the form of the request, for any method.

    Django only parses the form of POST requests.

    :raises django.http.RawPostDataException: if the body was already read as
        a stream.
    """
    if (request.content_type or "").lower() != _URLENCODED:
        return request.POST

    return QueryDict(request.body, encoding="utf-8")
