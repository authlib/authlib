from __future__ import annotations

from collections.abc import Callable
from typing import Any
from typing import ClassVar
from typing import cast

from joserfc.errors import InvalidClaimError
from joserfc.jwt import BaseClaimsRegistry
from joserfc.jwt import Claims
from joserfc.jwt import ClaimsOption as _ClaimsOption
from joserfc.jwt import JWTClaimsRegistry
from joserfc.registry import Header


class ClaimsOption(_ClaimsOption, total=False):
    validate: Callable[[BaseClaims, Any], bool]


#: Expected type of a claim: a type, a tuple of types, or ``[type]`` for a
#: list of values of this type.
_ClaimType = type | tuple[type, ...] | list[type]


def _has_type(value: object, expected: _ClaimType) -> bool:
    """Tell if the value has the expected type, such as ``str`` or ``[str]``."""
    if isinstance(expected, list):
        return isinstance(value, list) and all(
            _has_type(item, expected[0]) for item in value
        )

    if isinstance(value, bool) and expected is not bool:
        return False

    return isinstance(value, expected)


class BaseClaims(dict[str, Any]):
    registry_cls: type[BaseClaimsRegistry] = BaseClaimsRegistry
    REGISTERED_CLAIMS: ClassVar[list[str]] = []

    #: Expected type of each claim, such as ``str``, ``(int, float)`` or
    #: ``[str]`` for a list of strings. A claim with another type is invalid,
    #: and a ``null`` claim is removed.
    CLAIM_TYPES: dict[str, _ClaimType] = {}

    def __init__(
        self,
        claims: Claims,
        header: Header,
        options: dict[str, ClaimsOption] | None = None,
        params: dict[str, Any] | None = None,
    ):
        super().__init__(claims)
        self._validate_hooks: dict[str, Callable[[BaseClaims, Any], bool]] = {}
        self.header = header
        self.options: dict[str, ClaimsOption] = {
            key: cast(ClaimsOption, dict(option))
            for key, option in (options or {}).items()
        }
        self._extract_validate_hooks(self.options)
        self.params: dict[str, Any] = params or {}

    def _extract_validate_hooks(self, options: dict[str, ClaimsOption]) -> None:
        for key in options:
            validate = options[key].pop("validate", None)
            if validate:
                self._validate_hooks[key] = validate

    def _run_validate_hooks(self) -> None:
        for key in self._validate_hooks:
            validate = self._validate_hooks[key]
            if key in self and not validate(self, self[key]):
                raise InvalidClaimError(key)

    def _validate_claim_types(self) -> None:
        for key, expected in self.CLAIM_TYPES.items():
            if key not in self:
                continue

            if self[key] is None:
                del self[key]
            elif not _has_type(self[key], expected):
                raise InvalidClaimError(key)

    def get_registered_claims(self) -> dict[str, Any]:
        rv = {}
        for k in self.REGISTERED_CLAIMS:
            if k in self:
                rv[k] = self[k]
        return rv

    def validate(self, now: int | None = None, leeway: int = 0) -> None:
        self._validate_claim_types()
        validator = self.registry_cls(**self.options)
        validator.validate(self)
        self._run_validate_hooks()


class JWTClaims(BaseClaims):
    registry_cls = JWTClaimsRegistry
    REGISTERED_CLAIMS = ["iss", "sub", "aud", "exp", "nbf", "iat", "jti"]

    def validate(self, now: int | None = None, leeway: int = 0) -> None:
        self._validate_claim_types()
        registry_cls = cast(type[JWTClaimsRegistry], self.registry_cls)
        validator = registry_cls(now, leeway, **self.options)
        validator.validate(self)
        self._run_validate_hooks()
