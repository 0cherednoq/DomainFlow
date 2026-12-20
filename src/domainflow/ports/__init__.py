"""Small structural roles. Applications own the lifetime of each implementation."""

from datetime import datetime
from typing import Protocol, runtime_checkable

from domainflow.models import (
    Access,
    Capabilities,
    Change,
    Delegation,
    Record,
    Registration,
    Snapshot,
    Zone,
)


class Account(Protocol):
    @property
    def account_id(self) -> str: ...
    @property
    def provider(self) -> str: ...


class DNS(Account, Protocol):
    @property
    def capabilities(self) -> Capabilities: ...
    @property
    def create_access(self) -> Access: ...
    async def list_zones(self) -> tuple[Zone, ...]: ...
    async def read_zone(self, zone: Zone) -> Snapshot: ...


@runtime_checkable
class ZoneFinder(Protocol):
    async def find_zone(self, name: str) -> Zone | None: ...


@runtime_checkable
class ZoneCreator(Protocol):
    async def create_zone(self, name: str) -> Zone: ...


@runtime_checkable
class ZoneDeleter(Protocol):
    async def delete_zone(self, zone: Zone) -> None: ...


@runtime_checkable
class Activator(Protocol):
    async def request_activation(self, zone: Zone) -> None: ...


@runtime_checkable
class RecordWriter(Protocol):
    async def apply_change(self, snapshot: Snapshot, change: Change) -> None: ...


class Registrar(Account, Protocol):
    async def list_domains(self) -> tuple[Registration, ...]: ...
    async def get_nameservers(self, domain: str) -> tuple[str, ...]: ...


@runtime_checkable
class Delegator(Protocol):
    async def set_nameservers(self, domain: str, nameservers: tuple[str, ...]) -> None: ...


class Clock(Protocol):
    def now(self) -> datetime: ...
    def monotonic(self) -> float: ...
    async def sleep(self, seconds: float) -> None: ...


@runtime_checkable
class Verification(Protocol):
    async def delegation(self, domain: str) -> Delegation: ...
    async def dns(
        self, name: str, expected: tuple[Record, ...], nameservers: tuple[str, ...]
    ) -> bool: ...


@runtime_checkable
class HTTPCheck(Protocol):
    async def http(self, name: str) -> bool: ...


@runtime_checkable
class HTTPSCheck(Protocol):
    async def https(self, name: str) -> bool: ...


@runtime_checkable
class CertificateCheck(Protocol):
    async def certificate(self, name: str) -> bool: ...


@runtime_checkable
class CustomCheck(Protocol):
    async def custom(self, name: str) -> bool: ...


@runtime_checkable
class WebChecks(HTTPCheck, HTTPSCheck, CertificateCheck, Protocol):
    """Combined web capabilities for clients supporting all three probes."""
