"""Direct low-level workflow coverage (A04/A05/A06/A07/A08/A13/A17)."""

from datetime import UTC, datetime

import pytest
from pytest_socket import SocketBlockedError

from domainflow.models import (
    Access,
    Capabilities,
    Delegation,
    DomainFlowError,
    Record,
    Registration,
    Snapshot,
    Zone,
)
from domainflow.workflows.resources import (
    Context,
    DelegationService,
    SystemClock,
    VerificationService,
    Zones,
)

Z = Zone(
    id="z",
    name="example.test",
    provider="fake",
    account_id="a",
    nameservers=("ns1.test",),
    active=True,
    access=Access.ALLOWED,
)


class Clock:
    def __init__(self) -> None:
        self.t = 0.0
        self.sleeps: list[float] = []

    def now(self) -> datetime:
        return datetime.now(UTC)

    def monotonic(self) -> float:
        return self.t

    async def sleep(self, seconds: float) -> None:
        self.sleeps.append(seconds)
        self.t += seconds


class DNS:
    provider = "fake"
    account_id = "a"
    capabilities = Capabilities()
    create_access = Access.ALLOWED

    def __init__(self) -> None:
        self.zones: dict[str, Zone] = {Z.name: Z}
        self.snap = Snapshot(zone=Z, complete=True, records=())
        self.create_calls = 0

    async def list_zones(self) -> tuple[Zone, ...]:
        return tuple(self.zones.values())

    async def find_zone(self, name: str) -> Zone | None:
        return self.zones.get(name)

    async def read_zone(self, zone: Zone) -> Snapshot:
        assert zone == self.snap.zone
        return self.snap

    async def create_zone(self, name: str) -> Zone:
        self.create_calls += 1
        zone = Z.model_copy(update={"id": "new", "name": name})
        self.zones[name] = zone
        return zone

    async def delete_zone(self, zone: Zone) -> None:
        self.zones.pop(zone.name, None)


class Registrar:
    provider = "reg"
    account_id = "acct"

    async def list_domains(self) -> tuple[Registration, ...]:
        return (Registration(domain="example.test", access=Access.ALLOWED),)

    async def get_nameservers(self, domain: str) -> tuple[str, ...]:
        assert domain
        return ("NS1.TEST.", "ns2.test")


class Checks:
    async def delegation(self, domain: str) -> Delegation:
        assert domain
        return Delegation(nameservers=("ns1.test", "ns2.test"), ds=False)

    async def dns(
        self, name: str, expected: tuple[Record, ...], nameservers: tuple[str, ...]
    ) -> bool:
        return bool(name and nameservers and not expected)


def context(
    dns: DNS | None = None,
    registrar: Registrar | None = None,
    checks: Checks | None = None,
    clock: Clock | None = None,
    timeout: float = 1.0,
) -> Context:
    return Context(dns, None, None, registrar, checks, clock or Clock(), timeout, 4)


@pytest.mark.asyncio
async def test_zones_lookup_snapshot_and_create_delete() -> None:
    dns = DNS()
    zones = Zones(context(dns), dns)
    assert await zones.find("EXAMPLE.TEST.") == Z
    assert await zones.covering("www.example.test") == Z
    assert await zones.read("www.example.test") == dns.snap
    assert await zones.status("example.test") is True
    created = await zones.create("new.test")
    assert created.name == "new.test" and dns.create_calls == 1
    with pytest.raises(DomainFlowError, match="already_exists"):
        await zones.create("new.test")
    token = zones.deletion_token(dns.snap)
    await zones.delete(dns.snap, confirmation=token)
    assert "example.test" not in dns.zones


@pytest.mark.asyncio
async def test_zone_errors_and_create_unknown_reconciliation() -> None:
    dns = DNS()
    zones = Zones(context(dns), dns)
    with pytest.raises(DomainFlowError, match="not_found"):
        await zones.get("missing.test")
    with pytest.raises(DomainFlowError, match="incomplete_snapshot"):
        dns.snap = dns.snap.model_copy(update={"complete": False})
        await zones.snapshot(Z)
    dns.snap = Snapshot(zone=Z, complete=True, records=())
    with pytest.raises(DomainFlowError, match="unsupported"):
        await Zones(context(), None).create("x.test")
    with pytest.raises(DomainFlowError, match="confirmation_required"):
        await zones.delete(dns.snap, confirmation="bad")

    class Lost(DNS):
        async def create_zone(self, name: str) -> Zone:
            await super().create_zone(name)
            raise DomainFlowError("network_error", outcome="unknown", retryable=True)

    lost = Lost()
    assert (await Zones(context(lost), lost).create("new.test")).name == "new.test"


@pytest.mark.asyncio
async def test_registration_delegation_and_verification_services() -> None:
    reg = Registrar()
    checks = Checks()
    ctx = context(registrar=reg, checks=checks)
    service = DelegationService(ctx)
    assert (await service.get("EXAMPLE.TEST.")).domain == "example.test"
    assert await service.get_nameservers("example.test") == ("ns1.test", "ns2.test")
    assert await service.verify("example.test", ("NS2.TEST", "ns1.test"))
    assert await service.check_dnssec("example.test") is False
    token = service.token("example.test", ("old.test",), ("ns1.test", "ns2.test"))
    assert token.startswith("delegate:")
    assert await VerificationService(ctx).dns("WWW.EXAMPLE.TEST", (), ("NS1.TEST",))


@pytest.mark.asyncio
async def test_poll_and_socket_isolation() -> None:
    clock = Clock()
    ctx = context(clock=clock)
    attempts = 0

    async def probe() -> bool:
        nonlocal attempts
        attempts += 1
        return attempts == 3

    from domainflow.workflows.resources import poll

    await poll(ctx, probe, 11)
    assert clock.sleeps == [5, 5]
    with pytest.warns(UserWarning, match="tried to use socket"), pytest.raises(SocketBlockedError):
        import socket

        socket.socket()
    assert SystemClock().now().tzinfo == UTC
    assert SystemClock().monotonic() >= 0


@pytest.mark.asyncio
async def test_direct_delegation_token_binds_account_and_before_and_after() -> None:
    from domainflow import DomainFlow
    from tests.test_flow import NEW, NS, OTHER, Memory, Probe, Registry

    dns, checks = Memory(), Probe()
    checks.parent = Delegation(nameservers=OTHER, ds=None)
    reg = Registry(checks, dns)
    service = DomainFlow(registrar=reg, checks=checks, clock=Clock()).delegation
    token = service.token(NEW, OTHER, NS)
    with pytest.raises(DomainFlowError, match="confirmation_required"):
        await service.set_nameservers(NEW, NS, confirmation=service.token(NEW, NS, OTHER))
    with pytest.raises(DomainFlowError, match="dnssec"):
        await service.set_nameservers(NEW, NS, confirmation=token)
    checks.parent = Delegation(nameservers=OTHER, ds=False)
    await service.set_nameservers(NEW, NS, confirmation=token)
    await service.set_nameservers(NEW, NS, confirmation=token)
    assert dns.log == ["delegate"]
    await service.wait(NEW, NS)
    with pytest.raises(DomainFlowError, match="timeout"):
        await service.wait(NEW, OTHER, limit=1)


@pytest.mark.asyncio
async def test_inspect_keeps_independent_sources_and_dns_probe() -> None:
    from domainflow import DomainFlow
    from tests.test_flow import NEW, NS, A, Memory, Probe

    record = A.model_copy(update={"name": NEW})
    dns = Memory(NEW, record)
    checks = Probe()
    flow = DomainFlow(dns=dns, checks=checks)
    report = await flow.inspect(NEW, checks=("registration", "zone", "delegation", "dns", "dnssec"))
    assert [x.source for x in report.observations] == [
        "registrar",
        "memory",
        "parent",
        "checks",
        "parent",
    ]
    assert report.observations[0].reason == "unsupported"
    assert report.observations[-2].value is True and report.observations[-1].value is False
    assert await flow.verification.readiness(NEW, (record,), NS, http=True, https=True)
    assert (await flow.zones.ensure(NEW)) == (await flow.zones.wait_active(NEW))
    assert not dns.log
    await SystemClock().sleep(0)


@pytest.mark.asyncio
async def test_custom_dns_may_provide_its_own_verification() -> None:
    from domainflow import DomainFlow
    from tests.test_flow import IP, NEW, Memory, Probe

    class Combined(Memory, Probe):
        def __init__(self) -> None:
            Memory.__init__(self)
            Probe.__init__(self)

    client = Combined()
    assert (await DomainFlow(dns=client).connect(NEW, target=IP)).status == "succeeded"
