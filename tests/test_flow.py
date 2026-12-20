"""Offline end-to-end acceptance tests. All mutations pass through injected ports."""

import asyncio
from datetime import UTC, datetime, timedelta

import pytest

from domainflow import (
    Access,
    Capabilities,
    Change,
    Delegation,
    DomainFlow,
    DomainFlowError,
    Operation,
    Record,
    Registration,
    ReplaceRequest,
    Snapshot,
    Zone,
)
from domainflow.services.records import apply_local

NS = ("a.ns.test", "b.ns.test")
OTHER = ("c.ns.test", "d.ns.test")
IP = "203.0.113.4"
NEW = "new.test"
OLD = "old.test"
A = Record(name=OLD, type="A", content=IP)


class Time:
    elapsed = 0.0

    def now(self) -> datetime:
        return datetime(2026, 1, 1, tzinfo=UTC) + timedelta(seconds=self.elapsed)

    def monotonic(self) -> float:
        return self.elapsed

    async def sleep(self, seconds: float) -> None:
        self.elapsed += seconds


class Memory:
    provider = "memory"
    create_access = Access.ALLOWED
    capabilities = Capabilities(record_types=frozenset({"A", "AAAA", "CNAME", "MX", "TXT"}))

    def __init__(
        self,
        domain: str = NEW,
        *records: Record,
        ns: tuple[str, ...] = NS,
        active: bool = True,
        account: str = "one",
    ) -> None:
        self.account_id = account
        self.snapshot = Snapshot(
            zone=Zone(
                id=domain,
                name=domain,
                provider=self.provider,
                account_id=account,
                nameservers=ns,
                active=active,
                access=Access.ALLOWED,
            ),
            records=records,
            complete=True,
        )
        self.exists = True
        self.log: list[str] = []
        self.lose = False
        self.deny = False

    async def list_zones(self) -> tuple[Zone, ...]:
        return (self.snapshot.zone,) if self.exists else ()

    async def read_zone(self, zone: Zone) -> Snapshot:
        assert zone == self.snapshot.zone
        return self.snapshot

    async def create_zone(self, name: str) -> Zone:
        assert name == self.snapshot.zone.name
        self.log.append("create")
        self.exists = True
        if self.lose:
            raise TimeoutError("secret")
        return self.snapshot.zone

    async def delete_zone(self, zone: Zone) -> None:
        assert zone == self.snapshot.zone
        self.exists = False

    async def apply_change(self, snapshot: Snapshot, change: Change) -> None:
        assert snapshot == self.snapshot
        if self.deny:
            raise DomainFlowError("forbidden")
        self.log.append("write" if change.after else "delete")
        self.snapshot = apply_local(self.snapshot, change)
        if self.lose:
            raise DomainFlowError("network_error", outcome="unknown")


class Probe:
    def __init__(self) -> None:
        self.parent = Delegation(nameservers=NS, ds=False, registered=True)
        self.fail: set[str] = set()
        self.log: list[str] = []
        self.active = 0
        self.peak = 0

    async def delegation(self, domain: str) -> Delegation:
        assert domain
        return self.parent

    async def dns(
        self, name: str, expected: tuple[Record, ...], nameservers: tuple[str, ...]
    ) -> bool:
        assert nameservers and all(r.name == name for r in expected)
        self.active += 1
        self.peak = max(self.active, self.peak)
        await asyncio.sleep(0)
        self.active -= 1
        self.log.append(name)
        return name not in self.fail

    async def http(self, name: str) -> bool:
        self.log.append("http:" + name)
        return True

    async def https(self, name: str) -> bool:
        self.log.append("https:" + name)
        return True

    async def certificate(self, name: str) -> bool:
        return bool(name)


class Registry:
    provider = "registry"
    account_id = "owner"

    def __init__(self, probe: Probe, dns: Memory) -> None:
        self.probe = probe
        self.dns = dns
        self.ns = probe.parent.nameservers
        self.domains = (Registration(domain=NEW, access=Access.ALLOWED),)

    async def list_domains(self) -> tuple[Registration, ...]:
        return self.domains

    async def get_nameservers(self, domain: str) -> tuple[str, ...]:
        assert domain == NEW
        return self.ns

    async def set_nameservers(self, domain: str, nameservers: tuple[str, ...]) -> None:
        assert domain == NEW
        self.dns.log.append("delegate")
        self.ns = nameservers
        self.probe.parent = Delegation(nameservers=nameservers, ds=False)


@pytest.mark.asyncio
async def test_a01_a10_a12_round_trip() -> None:
    dns, checks = Memory(), Probe()
    flow = DomainFlow(dns=dns, checks=checks, clock=Time())
    plan = await flow.plan(ReplaceRequest(old=OLD, new=NEW, target=IP))
    assert not dns.log
    op = await flow.start(plan)
    states = []
    async for state in flow.execute(op):
        states.append(Operation.model_validate_json(state.model_dump_json()))
        if state.intent and state.outcome is None:
            assert not dns.log
    assert states[-1].status == "succeeded"
    assert dns.log == ["write"] and checks.log == [NEW]
    assert any(s.intent for s in states)
    for state in states:
        assert (await flow.advance(state)).status == "succeeded"
    assert (await flow.replace(old=OLD, new=NEW, target=IP)).status == "succeeded"
    assert dns.log == ["write"]


@pytest.mark.asyncio
async def test_a02_create_lost_response() -> None:
    dns = Memory()
    dns.exists = False
    dns.lose = True
    flow = DomainFlow(dns=dns, checks=Probe())
    result = await flow.connect(new=NEW, target=IP)
    assert result.status == "succeeded" and dns.log == ["create", "write"]
    assert "secret" not in result.model_dump_json()
