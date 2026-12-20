"""Async facade over explicitly supplied accounts, probes and clocks."""

from collections.abc import AsyncGenerator
from typing import TypedDict, Unpack

from .models import DomainFlowError, HostMapping
from .models.hosts import hostname
from .models.operation import Observation, Operation, Plan, Report, Result, Timing
from .models.requests import (
    ConnectRequest,
    Destination,
    DisconnectRequest,
    MigrateRequest,
    ReplaceRequest,
    Request,
)
from .ports import DNS, Clock, Registrar, Verification
from .services.records import Records
from .workflows import engine, planning
from .workflows.resources import (
    Context,
    DelegationService,
    RegistrationService,
    SystemClock,
    VerificationService,
    Zones,
    require,
)


class MigrationOptions(TypedDict, total=False):
    verify_dns: bool
    verify_http: bool
    verify_https: bool
    create_records_before_ns: bool


class SiteOptions(MigrationOptions, total=False):
    hosts: tuple[str, ...]
    target: Destination
    ttl: int
    proxied: bool


class ReplacementOptions(SiteOptions, total=False):
    old: str
    new: str
    mappings: tuple[HostMapping, ...]
    keep_old_records: bool


class DomainFlow:
    def __init__(
        self,
        *,
        dns: DNS | None = None,
        old_dns: DNS | None = None,
        source_dns: DNS | None = None,
        registrar: Registrar | None = None,
        checks: Verification | None = None,
        clock: Clock | None = None,
        timing: Timing | None = None,
        request_timeout: float = 10,
        concurrency: int = 4,
    ) -> None:
        if request_timeout <= 0 or concurrency < 1:
            raise ValueError("Expected positive timeout and concurrency")
        self._ctx = Context(
            dns,
            dns if old_dns is None else old_dns,
            source_dns,
            registrar,
            checks,
            clock or SystemClock(),
            request_timeout,
            concurrency,
        )
        self.timing = timing or Timing()
        self.registration = RegistrationService(self._ctx)
        self.delegation = DelegationService(self._ctx)
        self.verification = VerificationService(self._ctx)
        self.zones = Zones(self._ctx, dns)
        self.records = Records(dns, checks=checks)

    async def inspect(
        self,
        domain: str,
        *,
        checks: tuple[str, ...] = ("registration", "delegation", "zone", "records"),
    ) -> Report:
        name = hostname(domain)
        probes = {
            "registration": self.registration.get,
            "delegation": self.delegation.inspect,
            "zone": self.zones.covering,
            "records": self.zones.read,
            "http": self.verification.http,
            "https": self.verification.https,
            "certificate": self.verification.certificate,
        }
        observations = []
        for key in checks:
            if key not in probes:
                raise ValueError("Unknown check")
            reason = None
            try:
                value = await probes[key](name)
            except DomainFlowError as error:
                value = None
                reason = error.code
            observations.append(
                Observation(
                    check=key,
                    source=key,
                    observed_at=self._ctx.clock.now(),
                    value=value,
                    reason=reason,
                )
            )
        return Report(domain=name, observations=tuple(observations))

    async def plan(self, request: Request) -> Plan:
        return await planning.plan(self._ctx, request)

    async def start(self, plan: Plan) -> Operation:
        return engine.start(self._ctx, plan, self.timing)

    def execute(self, operation: Operation, *, force: bool = False) -> AsyncGenerator[Operation]:
        return engine.execute(self._ctx, operation, force=force)

    async def advance(self, operation: Operation, *, force: bool = False) -> Operation:
        async for state in self.execute(operation, force=force):
            operation = state
        return operation

    def cancel(self, operation: Operation) -> Operation:
        return engine.cancel(self._ctx, operation)

    async def run(self, operation: Operation) -> Result:
        while True:
            operation = await self.advance(operation)
            if operation.status != "waiting":
                return engine.result(operation)
            seconds = (require(operation.next_run_at) - self._ctx.clock.now()).total_seconds()
            if seconds > 0:
                await self._ctx.clock.sleep(seconds)

    async def apply(self, plan: Plan) -> Result:
        return await self.run(await self.start(plan))

    async def replace(
        self, request: ReplaceRequest | None = None, **values: Unpack[ReplacementOptions]
    ) -> Result:
        if request and values:
            raise ValueError("Supply a request or keyword arguments")
        return await self.apply(await self.plan(request or ReplaceRequest.model_validate(values)))

    async def connect(self, new: str, **values: Unpack[SiteOptions]) -> Result:
        return await self.apply(
            await self.plan(ConnectRequest.model_validate({"new": new, **values}))
        )

    async def migrate_dns(self, domain: str, **values: Unpack[MigrationOptions]) -> Result:
        return await self.apply(await self.plan(MigrateRequest(domain=domain, **values)))

    async def disconnect(self, domain: str, *, hosts: tuple[str, ...] = ("@",)) -> Result:
        return await self.apply(await self.plan(DisconnectRequest(domain=domain, hosts=hosts)))
