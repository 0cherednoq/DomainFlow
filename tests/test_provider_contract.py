"""Reusable A18 checks. Supply a fresh offline implementation for every test."""

import pytest

from domainflow import (
    Access,
    ConnectRequest,
    DomainFlow,
    Snapshot,
    Zone,
)
from domainflow.ports import DNS, RecordWriter
from tests.test_flow import IP, NEW, Memory, Probe


class DNSContract:
    """Subclass and override provider() to test a read/write sandbox for new.test."""

    def provider(self) -> DNS:
        raise NotImplementedError

    @pytest.mark.asyncio
    async def test_full_read_and_identity(self) -> None:
        dns = self.provider()
        zones = await dns.list_zones()
        zone = next(z for z in zones if z.name == NEW)
        assert zone.account_id == dns.account_id and zone.provider == dns.provider
        snapshot = await dns.read_zone(zone)
        assert snapshot.zone == zone and snapshot.complete
        assert Snapshot.model_validate_json(snapshot.model_dump_json()) == snapshot

    @pytest.mark.asyncio
    async def test_create_reread_and_replay(self) -> None:
        dns = self.provider()
        assert isinstance(dns, RecordWriter)
        assert "A" in dns.capabilities.record_types
        flow = DomainFlow(dns=dns, checks=Probe())
        req = ConnectRequest(new=NEW, target=IP)
        plan = await flow.plan(req)
        assert plan.publish and len(plan.publish.changes) == 1
        assert (await flow.apply(plan)).status == "succeeded"
        replay = await flow.plan(req)
        assert replay.publish and not replay.publish.changes
        assert (await flow.apply(replay)).status == "succeeded"


class TestThirdParty(DNSContract):
    def provider(self) -> DNS:
        return Memory()


class ReadOnly:
    provider = "readonly"
    account_id = "sandbox"
    capabilities = Memory.capabilities
    create_access = Access.DENIED

    def __init__(self, access: Access) -> None:
        self.zone = Zone(
            name=NEW,
            id=NEW,
            provider=self.provider,
            account_id=self.account_id,
            active=True,
            nameservers=("a.ns.test", "b.ns.test"),
            access=access,
        )

    async def list_zones(self) -> tuple[Zone, ...]:
        return (self.zone,)

    async def read_zone(self, zone: Zone) -> Snapshot:
        return Snapshot(zone=zone, records=(), complete=True)


@pytest.mark.asyncio
@pytest.mark.parametrize("access", [Access.UNKNOWN, Access.DENIED])
async def test_permission_warning_or_block(access: Access) -> None:
    dns = ReadOnly(access)
    flow = DomainFlow(dns=dns, checks=Probe())
    plan = await flow.plan(ConnectRequest(new=NEW, target=IP))
    if access == Access.UNKNOWN:
        assert "access_unknown" in plan.warnings
    else:
        assert "access_denied" in plan.blockers
    result = await flow.apply(plan)
    assert result.status == "action_required"
    assert result.reason in {"access_denied", "unsupported"}
    assert not (await dns.read_zone(dns.zone)).records
