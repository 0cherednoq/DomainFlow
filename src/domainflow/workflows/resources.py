"""Bounded reads and low-level operations on caller-owned ports."""

import asyncio
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from hashlib import sha256

from domainflow.models import (
    Access,
    Delegation,
    DomainFlowError,
    Record,
    Registration,
    Snapshot,
    Zone,
    normalized_ns,
)
from domainflow.models.hosts import hostname
from domainflow.ports import (
    DNS,
    CertificateCheck,
    Clock,
    CustomCheck,
    Delegator,
    HTTPCheck,
    HTTPSCheck,
    Registrar,
    Verification,
    ZoneCreator,
    ZoneDeleter,
    ZoneFinder,
)
from domainflow.services.records_plan import require_snapshot


class SystemClock:
    def now(self) -> datetime:
        return datetime.now(UTC)

    def monotonic(self) -> float:
        return asyncio.get_running_loop().time()

    async def sleep(self, seconds: float) -> None:
        await asyncio.sleep(seconds)


@dataclass(frozen=True)
class Context:
    dns: DNS | None
    old: DNS | None
    source: DNS | None
    registrar: Registrar | None
    checks: Verification | None
    clock: Clock
    timeout: float
    concurrency: int


def require[T](value: T | None, code: str = "unsupported") -> T:
    if value is None:
        raise DomainFlowError(code)
    return value


def allowed(access: Access) -> None:
    if access == Access.DENIED:
        raise DomainFlowError("forbidden")


async def call[T](ctx: Context, task: Awaitable[T]) -> T:
    try:
        async with asyncio.timeout(ctx.timeout):
            return await task
    except (TimeoutError, OSError):
        raise DomainFlowError("network_error", retryable=True, outcome="unknown") from None


async def _readback[T](task: Awaitable[T]) -> T:
    """A failed verification cannot establish that the preceding write was rejected."""
    try:
        return await task
    except DomainFlowError as error:
        failure = DomainFlowError(
            error.code,
            provider=error.provider,
            role=error.role,
            resource=error.resource,
            retryable=error.retryable,
            retry_after=error.retry_after,
            outcome="unknown",
        )
    raise failure


async def poll(ctx: Context, probe: Callable[[], Awaitable[bool]], limit: float) -> None:
    end = ctx.clock.monotonic() + limit
    while not await probe():
        remaining = end - ctx.clock.monotonic()
        if remaining <= 0:
            raise DomainFlowError("timeout")
        await ctx.clock.sleep(min(remaining, 5))


class Zones:
    def __init__(self, ctx: Context, dns: DNS | None) -> None:
        self.ctx, self.dns = ctx, dns

    async def list(self) -> tuple[Zone, ...]:
        return await call(self.ctx, require(self.dns).list_zones())

    async def find(self, name: str) -> Zone | None:
        name = hostname(name)
        provider = require(self.dns)
        if isinstance(provider, ZoneFinder):
            zone = await call(self.ctx, provider.find_zone(name))
        else:
            exact = [z for z in await self.list() if z.name == name]
            if len(exact) > 1:
                raise DomainFlowError("ambiguous_zone")
            zone = exact[0] if exact else None
        if zone and (zone.name, zone.provider, zone.account_id) != (
            name,
            provider.provider,
            provider.account_id,
        ):
            raise DomainFlowError("stale_plan")
        return zone

    async def get(self, name: str) -> Zone:
        return require(await self.find(name), "not_found")

    async def covering(self, name: str) -> Zone | None:
        labels = hostname(name).split(".")
        for i in range(len(labels) - 1):
            zone = await self.find(".".join(labels[i:]))
            if zone:
                return zone
        return None

    async def snapshot(self, zone: Zone) -> Snapshot:
        snap = await call(self.ctx, require(self.dns).read_zone(zone))
        require_snapshot(snap)
        if snap.zone != zone:
            raise DomainFlowError("stale_plan")
        return snap

    async def read(self, name: str) -> Snapshot:
        return await self.snapshot(require(await self.covering(name), "not_found"))

    async def create(self, name: str) -> Zone:
        provider = require(self.dns)
        allowed(provider.create_access)
        if not isinstance(provider, ZoneCreator):
            raise DomainFlowError("unsupported")
        if await self.find(name):
            raise DomainFlowError("already_exists")
        try:
            zone = await call(self.ctx, provider.create_zone(hostname(name)))
        except DomainFlowError as error:
            if error.outcome != "not_applied" and (found := await _readback(self.find(name))):
                return found
            raise
        saved = await _readback(self.get(name))
        if saved.id != zone.id:
            raise DomainFlowError("stale_plan", outcome="unknown")
        return saved

    async def ensure(self, name: str) -> Zone:
        return await self.find(name) or await self.create(name)

    async def status(self, name: str) -> bool:
        return (await self.get(name)).active

    async def wait_active(self, name: str, *, limit: float = 300) -> Zone:
        await poll(self.ctx, lambda: self.status(name), limit)
        return await self.get(name)

    @staticmethod
    def deletion_token(snapshot: Snapshot) -> str:
        return "delete_zone:" + sha256(snapshot.model_dump_json().encode()).hexdigest()

    async def delete(self, snapshot: Snapshot, *, confirmation: str) -> None:
        provider = require(self.dns)
        if not isinstance(provider, ZoneDeleter):
            raise DomainFlowError("unsupported")
        allowed(snapshot.zone.access)
        if confirmation != self.deletion_token(snapshot):
            raise DomainFlowError("confirmation_required")
        if await self.read(snapshot.zone.name) != snapshot:
            raise DomainFlowError("stale_plan")
        try:
            await call(self.ctx, provider.delete_zone(snapshot.zone))
        except DomainFlowError as error:
            if (
                error.outcome == "not_applied"
                or await _readback(self.find(snapshot.zone.name)) is not None
            ):
                raise
            return
        if await _readback(self.find(snapshot.zone.name)) is not None:
            raise DomainFlowError("unverified", outcome="unknown")


class RegistrationService:
    def __init__(self, ctx: Context) -> None:
        self.ctx = ctx

    async def list(self) -> tuple[Registration, ...]:
        return await call(self.ctx, require(self.ctx.registrar).list_domains())

    async def get(self, domain: str) -> Registration:
        name = hostname(domain)
        return require(
            next((r for r in await self.list() if r.domain == name), None), "not_in_account"
        )


class DelegationService(RegistrationService):
    async def inspect(self, domain: str) -> Delegation:
        return await call(
            self.ctx, require(self.ctx.checks, "checks_required").delegation(hostname(domain))
        )

    async def get_nameservers(self, domain: str) -> tuple[str, ...]:
        return normalized_ns(
            await call(self.ctx, require(self.ctx.registrar).get_nameservers(hostname(domain)))
        )

    async def check_dnssec(self, domain: str) -> bool | None:
        parent = await self.inspect(domain)
        return parent.ds if parent.source == "parent" else None

    async def verify(self, domain: str, nameservers: tuple[str, ...]) -> bool:
        parent = await self.inspect(domain)
        return (
            parent.source == "parent"
            and parent.registered is not False
            and bool(nameservers)
            and parent.nameservers == normalized_ns(nameservers)
        )

    async def wait(self, domain: str, nameservers: tuple[str, ...], *, limit: float = 600) -> None:
        await poll(self.ctx, lambda: self.verify(domain, nameservers), limit)

    def token(self, domain: str, before: tuple[str, ...], after: tuple[str, ...]) -> str:
        reg = require(self.ctx.registrar)
        payload = (
            reg.provider,
            reg.account_id,
            hostname(domain),
            normalized_ns(before),
            normalized_ns(after),
        )
        return "delegate:" + sha256(repr(payload).encode()).hexdigest()

    async def set_nameservers(
        self, domain: str, nameservers: tuple[str, ...], *, confirmation: str
    ) -> None:
        registrar = require(self.ctx.registrar)
        if not isinstance(registrar, Delegator):
            raise DomainFlowError("unsupported")
        ns = normalized_ns(nameservers)
        domain = hostname(domain)
        allowed((await self.get(domain)).access)
        before = await self.get_nameservers(domain)
        if before == ns:
            return
        if len(ns) < 2 or self.token(domain, before, ns) != confirmation:
            raise DomainFlowError("confirmation_required")
        if await self.check_dnssec(domain) is not False:
            raise DomainFlowError("dnssec")
        try:
            await call(self.ctx, registrar.set_nameservers(domain, ns))
        except DomainFlowError as error:
            if (
                error.outcome == "not_applied"
                or await _readback(self.get_nameservers(domain)) != ns
            ):
                raise
            return
        if await _readback(self.get_nameservers(domain)) != ns:
            raise DomainFlowError("unverified", outcome="unknown")


async def _probe(ctx: Context, task: Awaitable[bool]) -> bool:
    result = await call(ctx, task)
    if type(result) is not bool:
        raise DomainFlowError("invalid_response", role="checks")
    return result


class VerificationService:
    def __init__(self, ctx: Context) -> None:
        self.ctx = ctx

    async def dns(
        self, name: str, expected: tuple[Record, ...], nameservers: tuple[str, ...]
    ) -> bool:
        return await _probe(
            self.ctx,
            require(self.ctx.checks, "checks_required").dns(
                hostname(name), expected, normalized_ns(nameservers)
            ),
        )

    async def http(self, name: str) -> bool:
        checks = require(self.ctx.checks)
        if not isinstance(checks, HTTPCheck):
            raise DomainFlowError("unsupported", role="checks", resource=name)
        return await _probe(self.ctx, checks.http(hostname(name)))

    async def https(self, name: str) -> bool:
        checks = require(self.ctx.checks)
        if not isinstance(checks, HTTPSCheck):
            raise DomainFlowError("unsupported", role="checks", resource=name)
        return await _probe(self.ctx, checks.https(hostname(name)))

    async def certificate(self, name: str) -> bool:
        checks = require(self.ctx.checks)
        if not isinstance(checks, CertificateCheck):
            raise DomainFlowError("unsupported", role="checks", resource=name)
        return await _probe(self.ctx, checks.certificate(hostname(name)))

    async def custom(self, name: str) -> bool:
        checks = require(self.ctx.checks)
        if not isinstance(checks, CustomCheck):
            raise DomainFlowError("unsupported", role="checks", resource=name)
        return await _probe(self.ctx, checks.custom(hostname(name)))

    async def readiness(
        self,
        name: str,
        expected: tuple[Record, ...],
        nameservers: tuple[str, ...],
        *,
        http: bool = False,
        https: bool = False,
        custom: bool = False,
    ) -> bool:
        return (
            await self.dns(name, expected, nameservers)
            and (not http or await self.http(name))
            and (not https or await self.https(name))
            and (not custom or await self.custom(name))
        )
