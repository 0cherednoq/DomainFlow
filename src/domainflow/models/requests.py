"""Declarative, serializable intents shared by the facade and planner."""

from ipaddress import IPv4Address, IPv6Address, ip_address
from typing import Annotated, Literal, Self

from pydantic import Field, field_validator, model_validator

from .dns import Record, Value, within
from .hosts import HostMapping, hostname


class Target(Value):
    content: str
    type: Literal["A", "AAAA", "CNAME"] | None = None

    @model_validator(mode="after")
    def normalize(self) -> Self:
        if self.type == "CNAME":
            content = hostname(self.content)
        else:
            if "%" in self.content:
                raise ValueError("Scoped addresses are not DNS targets")
            ip = ip_address(self.content)
            kind = "A" if ip.version == 4 else "AAAA"
            if self.type and self.type != kind:
                raise ValueError("Address type mismatch")
            object.__setattr__(self, "type", kind)
            content = str(ip)
        object.__setattr__(self, "content", content)
        return self


type Destination = str | IPv4Address | IPv6Address | Target | tuple[Record, ...]


def expand(domain: str, hosts: tuple[str, ...]) -> tuple[str, ...]:
    if not hosts:
        raise ValueError("Select at least one host")
    return tuple(hostname(domain if h == "@" else f"{h}.{domain}") for h in hosts)


class Policy(Value):
    verify_dns: bool = True
    verify_http: bool = False
    verify_https: bool = False
    verify_custom: bool = False
    create_records_before_ns: bool = True


class Sites(Policy):
    new: str
    hosts: tuple[str, ...] | None = None
    target: Destination | None = None
    proxied: bool | None = None
    ttl: int | None = Field(default=None, ge=1)
    _new = field_validator("new")(hostname)

    @property
    def destinations(self) -> tuple[str, ...]:
        return expand(self.new, self.hosts if self.hosts is not None else ("@",))

    @model_validator(mode="after")
    def validate_sites(self) -> Self:
        names = self.destinations
        if not names or len(names) != len(set(names)):
            raise ValueError("Duplicate or missing destination")
        if isinstance(self.target, tuple):
            if not self.target or any(
                r.name not in names or r.type not in {"A", "AAAA", "CNAME"} or r.id is not None
                for r in self.target
            ):
                raise ValueError("Invalid site records")
            for r in self.target:
                if r.type == "CNAME":
                    hostname(r.content)
        elif self.target is not None and not isinstance(self.target, Target):
            value = Target(content=str(self.target))
            object.__setattr__(self, "target", value.content)
        return self


class ReplaceRequest(Sites):
    kind: Literal["replace"] = "replace"
    old: str
    mappings: tuple[HostMapping, ...] | None = None
    keep_old_records: bool = True
    _old = field_validator("old")(hostname)

    @property
    def pairs(self) -> tuple[HostMapping, ...]:
        if self.mappings is not None:
            return self.mappings
        return tuple(
            HostMapping(old=a, new=b)
            for a, b in zip(
                expand(self.old, self.hosts if self.hosts is not None else ("@",)),
                super().destinations,
                strict=True,
            )
        )

    @property
    def destinations(self) -> tuple[str, ...]:
        return tuple(p.new for p in self.pairs)

    @model_validator(mode="after")
    def validate_pairs(self) -> Self:
        if self.old == self.new or (self.hosts is not None and self.mappings is not None):
            raise ValueError("Expected distinct domains and one method of selecting sites")
        if any(not within(p.old, self.old) or not within(p.new, self.new) for p in self.pairs):
            raise ValueError("Mapping outside selected domain")
        if {p.old for p in self.pairs}.intersection(self.destinations):
            raise ValueError("Overlapping routes")
        if not (
            self.verify_dns
            or self.verify_http
            or self.verify_https
            or self.verify_custom
            or self.keep_old_records
        ):
            raise ValueError("Cleanup requires verification")
        return self


class ConnectRequest(Sites):
    kind: Literal["connect"] = "connect"
    target: Destination


class MigrateRequest(Value):
    kind: Literal["migrate_dns"] = "migrate_dns"
    domain: str
    _domain = field_validator("domain")(hostname)


class DisconnectRequest(Value):
    kind: Literal["disconnect"] = "disconnect"
    domain: str
    hosts: tuple[str, ...] = ("@",)
    _domain = field_validator("domain")(hostname)

    @model_validator(mode="after")
    def validate_hosts(self) -> Self:
        if len(set(expand(self.domain, self.hosts))) != len(self.hosts):
            raise ValueError("Duplicate host")
        return self


Request = Annotated[
    ReplaceRequest | ConnectRequest | MigrateRequest | DisconnectRequest,
    Field(discriminator="kind"),
]
