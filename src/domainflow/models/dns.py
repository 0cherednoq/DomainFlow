"""Values crossing the provider boundary. No client or transport state."""

import re
from enum import StrEnum
from ipaddress import IPv4Address, IPv6Address
from typing import Literal, Self

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    field_serializer,
    field_validator,
    model_validator,
)

from .hosts import hostname


class Value(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid", allow_inf_nan=False)


def within(name: str, zone: str) -> bool:
    return name == zone or name.endswith("." + zone)


def normalized_ns(names: tuple[str, ...]) -> tuple[str, ...]:
    return tuple(sorted({hostname(ns) for ns in names}))


class Access(StrEnum):
    ALLOWED = "allowed"
    UNKNOWN = "unknown"
    DENIED = "denied"


class Capabilities(Value):
    record_types: frozenset[str] = frozenset({"A", "AAAA", "CNAME"})
    min_ttl: int = 1
    max_ttl: int = 2147483647
    default_ttl: int | None = None
    proxy: bool = False
    apex_cname: bool = False
    comments: bool = False
    batch: bool = False
    conditional: bool = False
    early_records: bool = True
    min_ns: int = 2
    max_ns: int = 13

    @field_serializer("record_types", when_used="json")
    def sorted_types(self, values: frozenset[str]) -> list[str]:
        # Plan IDs must survive a new process with a different hash seed.
        return sorted(values)


class Delegation(Value):
    nameservers: tuple[str, ...]
    ds: bool | None = None
    registered: bool | None = None
    source: str = "parent"

    _ns = field_validator("nameservers")(normalized_ns)


class Registration(Value):
    domain: str
    nameservers: tuple[str, ...] = ()
    access: Access = Access.UNKNOWN

    _domain = field_validator("domain")(hostname)
    _ns = field_validator("nameservers")(normalized_ns)


class Zone(Value):
    id: str = Field(min_length=1)
    name: str
    provider: str = Field(min_length=1)
    account_id: str = Field(min_length=1)
    nameservers: tuple[str, ...]
    active: bool
    access: Access = Access.UNKNOWN
    revision: str | None = None

    _name = field_validator("name")(hostname)
    _ns = field_validator("nameservers")(normalized_ns)


class Record(Value):
    name: str
    type: str
    content: str
    ttl: int | None = Field(default=None, ge=1)
    proxied: bool = False
    priority: int | None = Field(default=None, ge=0, le=65535)
    id: str | None = None
    comment: str | None = None

    @field_validator("name")
    @classmethod
    def owner(cls, value: str) -> str:
        name = value.removesuffix(".").lower()
        if (
            not value.isascii()
            or len(name) > 253
            or "." not in name
            or not all(
                re.fullmatch("[a-z0-9_-]{1,63}", label)
                for label in name.removeprefix("*.").split(".")
            )
        ):
            raise ValueError("Invalid DNS owner")
        return name

    @field_validator("type")
    @classmethod
    def kind(cls, value: str) -> str:
        return value.upper()

    @model_validator(mode="after")
    def data(self) -> Self:
        if self.type == "A":
            data = str(IPv4Address(self.content))
        elif self.type == "AAAA":
            data = str(IPv6Address(self.content))
            if "%" in data:
                raise ValueError("Scoped address")
        elif self.type in {"MX", "CNAME", "NS", "PTR"} and self.content != ".":
            data = self.content.removesuffix(".").lower()
        else:
            return self
        object.__setattr__(self, "content", data)
        return self


class Snapshot(Value):
    zone: Zone
    records: tuple[Record, ...]
    complete: bool
    risks: tuple[str, ...] = ()
    revision: str | None = None

    @model_validator(mode="after")
    def check_zone(self) -> Self:
        if any(not within(record.name, self.zone.name) for record in self.records):
            raise ValueError("Record outside zone")
        return self


class Change(Value):
    before: Record | None = None
    after: Record | None = None

    @model_validator(mode="after")
    def check_change(self) -> Self:
        if self.before is self.after is None:
            raise ValueError("Empty change")
        return self


class ChangeSet(Value):
    snapshot: Snapshot
    changes: tuple[Change, ...] = ()
    warnings: tuple[str, ...] = ()
    blockers: tuple[str, ...] = ()
    preservation: tuple[Record, ...] | None = None
    confirmations: tuple[str, ...] = ()


type Outcome = Literal["not_applied", "applied", "partial", "unknown"]


class Failure(Value):
    code: str
    role: str | None = None
    provider: str | None = None
    resource: str | None = None
    step: str | None = None
    retryable: bool = False
    retry_after: float | None = Field(default=None, ge=0)
    outcome: Outcome = "not_applied"


class DomainFlowError(Exception):
    def __init__(
        self,
        code: str,
        *,
        provider: str | None = None,
        resource: str | None = None,
        retryable: bool = False,
        retry_after: float | None = None,
        outcome: Outcome = "not_applied",
        role: str | None = None,
    ) -> None:
        super().__init__(code)
        self.code = code
        self.provider = provider
        self.resource = resource
        self.retryable = retryable
        self.retry_after = retry_after
        self.outcome = outcome
        self.role = role

    @classmethod
    def from_failure(cls, error: Failure) -> Self:
        return cls(
            error.code,
            provider=error.provider,
            resource=error.resource,
            retryable=error.retryable,
            retry_after=error.retry_after,
            outcome=error.outcome,
            role=error.role,
        )

    def failure(self, step: str) -> Failure:
        return Failure(
            code=self.code,
            role=self.role,
            provider=self.provider,
            resource=self.resource,
            retryable=self.retryable,
            retry_after=self.retry_after,
            outcome=self.outcome,
            step=step,
        )
