"""A09/A10/A12/A18. Direct DNS service against a structural provider."""

import pytest

from domainflow.models import (
    Access,
    Capabilities,
    Change,
    Delegation,
    DomainFlowError,
    Record,
    Snapshot,
    Zone,
)
from domainflow.services.records import Records, apply_local

ZONE = Zone(
    id="zone",
    name="app.test",
    provider="host",
    account_id="owner",
    nameservers=("ns1.test", "ns2.test"),
    active=True,
    access=Access.ALLOWED,
)
A = Record(name="app.test", type="A", content="203.0.113.1")
B = Record(name="app.test", type="A", content="203.0.113.2")
TXT = Record(name="other.app.test", type="TXT", content="unrelated")


class Reader:
    provider = "host"
    account_id = "owner"
    capabilities = Capabilities()
    create_access = Access.UNKNOWN

    def __init__(self, *records: Record) -> None:
        self.data = Snapshot(zone=ZONE, complete=True, records=records)

    async def list_zones(self) -> tuple[Zone, ...]:
        return (self.data.zone,)

    async def read_zone(self, zone: Zone) -> Snapshot:
        assert zone.name == self.data.zone.name
        return self.data


class Writer(Reader):
    outcome = "success"
    writes = 0

    async def apply_change(self, snapshot: Snapshot, change: Change) -> None:
        assert snapshot == self.data
        self.writes += 1
        if self.outcome == "fail":
            raise DomainFlowError("rate_limit", retryable=True)
        if self.outcome not in {"lost", "noop"}:
            self.data = apply_local(snapshot, change)
        if self.outcome in {"lost", "saved"}:
            raise DomainFlowError("timeout", outcome="unknown")


class Checks:
    def __init__(self, provider: Reader, response: bool | None = True) -> None:
        self.provider = provider
        self.response = response
        self.calls: list[str] = []

    async def delegation(self, domain: str) -> Delegation:
        assert domain == ZONE.name
        return Delegation(nameservers=ZONE.nameservers, source="parent")

    async def dns(
        self, name: str, expected: tuple[Record, ...], nameservers: tuple[str, ...]
    ) -> bool:
        assert not expected and nameservers == ZONE.nameservers
        assert all(r.name != name for r in self.provider.data.records)
        self.calls.append(name)
        if self.response is None:
            raise DomainFlowError("network_error")
        return self.response


@pytest.mark.asyncio
async def test_crud() -> None:
    dns = Writer(TXT)
    records = Records(dns)
    assert not await records.find(ZONE, A.name)
    assert (await records.create(ZONE, A)).records == (TXT, A)
    assert await records.list(ZONE) == (TXT, A)
    assert await records.find(ZONE, "APP.Test.", "a") == (A,)
    assert await records.discover(ZONE) == (A,)
    with pytest.raises(DomainFlowError, match="already_exists"):
        await records.create(ZONE, A)
    await records.ensure(ZONE, A)
    assert dns.writes == 1
    with pytest.raises(DomainFlowError, match="confirmation_required"):
        await records.update(ZONE, A, B)
    plan = records.diff(dns.data, (B,))
    assert (await records.update(ZONE, A, B, confirmations=plan.confirmations)).records == (TXT, B)
    assert (await records.apply(plan)).records == (TXT, B)
    with pytest.raises(DomainFlowError, match="stale_plan"):
        await records.update(ZONE, A, B)
    assert (await records.delete(ZONE, B, owned=dns.data)).records == (TXT,)
    assert dns.writes == 3


@pytest.mark.asyncio
async def test_cleanup_is_explicit_and_targeted() -> None:
    dns = Writer(A, B, TXT)
    checks = Checks(dns)
    service = Records(dns, checks=checks)
    with pytest.raises(DomainFlowError, match="protected_record"):
        await service.delete(ZONE, TXT, owned=dns.data)
    with pytest.raises(DomainFlowError, match="confirmation_required"):
        await service.delete(ZONE, B)
    plan = service.cleanup_diff(dns.data, (B.name,), selected=(B,))
    removed = await service.delete(ZONE, B, confirmations=plan.confirmations)
    assert removed.records == (A, TXT)
    with pytest.raises(DomainFlowError, match="stale_plan"):
        await service.delete(ZONE, B)
    plan = service.cleanup_diff(dns.data, (A.name,))
    await service.cleanup(ZONE, (A.name,), confirmations=plan.confirmations)
    assert dns.data.records == (TXT,)
    assert checks.calls == [A.name]


@pytest.mark.asyncio
async def test_cleanup_requires_checks_before_mutation() -> None:
    dns = Writer(A)
    service = Records(dns)
    with pytest.raises(DomainFlowError, match="checks_required"):
        await service.cleanup(ZONE, (A.name,), owned=dns.data)
    assert dns.writes == 0
    assert await service.cleanup(ZONE, ("absent.app.test",)) == dns.data


@pytest.mark.asyncio
@pytest.mark.parametrize("response", [False, None])
async def test_wildcard_or_unavailable_checks_after_delete(response: bool | None) -> None:
    wildcard = A.model_copy(update={"name": "*.app.test"})
    name = "site.app.test"
    dns = Writer(wildcard, A.model_copy(update={"name": name}), B.model_copy(update={"name": name}))
    checks = Checks(dns, response)
    service = Records(dns, checks=checks)
    plan = service.cleanup_diff(dns.data, (name,))
    with pytest.raises(DomainFlowError, match="cleanup_pending") as err:
        await service.cleanup(ZONE, (name,), confirmations=plan.confirmations)
    assert err.value.outcome == "applied" and err.value.resource == name
    assert checks.calls == [name] and dns.data.records == (wildcard,)
    with pytest.raises(DomainFlowError, match="cleanup_pending"):
        await service.cleanup(ZONE, (name,))
    assert checks.calls == [name, name] and dns.writes == 2


@pytest.mark.asyncio
async def test_unverifiable_zone_blocks_removal() -> None:
    dns = Writer(A)
    dns.data = dns.data.model_copy(update={"zone": ZONE.model_copy(update={"nameservers": ()})})
    with pytest.raises(DomainFlowError, match="invalid_nameservers"):
        await Records(dns, checks=Checks(dns)).cleanup(ZONE, (A.name,), owned=dns.data)
    assert dns.writes == 0


@pytest.mark.asyncio
async def test_approval_cannot_be_reused_or_omitted() -> None:
    dns = Writer(A)
    service = Records(dns)
    plan = service.diff(dns.data, (B,))
    with pytest.raises(DomainFlowError, match="confirmation_required"):
        await service.apply(plan.model_copy(update={"confirmations": ()}))
    dns.data = dns.data.model_copy(update={"revision": "changed"})
    with pytest.raises(DomainFlowError, match="stale_plan"):
        await service.apply(plan, confirmations=plan.confirmations)
    dns.data = Reader(A, TXT).data
    with pytest.raises(DomainFlowError, match="stale_plan"):
        await service.apply(plan, confirmations=plan.confirmations)
    assert dns.writes == 0


@pytest.mark.asyncio
async def test_capability_and_access() -> None:
    with pytest.raises(DomainFlowError, match="dns_required"):
        await Records(None).list(ZONE)
    with pytest.raises(DomainFlowError, match="unsupported"):
        await Records(Reader()).create(ZONE, A)
    dns = Writer()
    service = Records(dns)
    with pytest.raises(DomainFlowError, match="stale_plan"):
        await service.list(ZONE.model_copy(update={"account_id": "other"}))
    dns.data = dns.data.model_copy(update={"complete": False})
    with pytest.raises(DomainFlowError, match="incomplete_snapshot"):
        await service.list(ZONE)
    dns.data = Reader().data
    plan = service.diff(dns.data, (A,))
    dns.data = dns.data.model_copy(
        update={"zone": ZONE.model_copy(update={"access": Access.DENIED})}
    )
    with pytest.raises(DomainFlowError, match="access_denied"):
        await service.apply(plan)
    with pytest.raises(DomainFlowError, match="access_denied"):
        await service.sync(ZONE, (A,))
    assert dns.writes == 0


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("outcome", "error"),
    [("saved", None), ("lost", "timeout"), ("fail", "rate_limit"), ("noop", "unverified_change")],
)
async def test_readback_without_retry(outcome: str, error: str | None) -> None:
    dns = Writer()
    dns.outcome = outcome
    if error:
        with pytest.raises(DomainFlowError, match=error):
            await Records(dns).ensure(ZONE, A)
    else:
        assert (await Records(dns).ensure(ZONE, A)).records == (A,)
    assert dns.writes == 1


@pytest.mark.asyncio
async def test_settings_change_needs_review_even_when_fallback_already_present() -> None:
    records = Records(Writer(A))
    with pytest.raises(DomainFlowError, match="confirmation_required"):
        await records.ensure(ZONE, A.model_copy(update={"proxied": True}))


@pytest.mark.asyncio
async def test_reject_modified_plan_and_zone() -> None:
    dns = Writer(A, TXT)
    records = Records(dns)
    invalid = Change(before=TXT)
    plan = records.diff(dns.data, (B,))
    with pytest.raises(DomainFlowError, match="stale_plan"):
        await records.apply(plan.model_copy(update={"changes": (invalid,)}))
    dns.data = dns.data.model_copy(update={"zone": ZONE.model_copy(update={"id": "other"})})
    with pytest.raises(DomainFlowError, match="stale_plan"):
        await records.list(ZONE)
    assert dns.writes == 0


@pytest.mark.asyncio
async def test_incomplete_readback_keeps_outcome_unknown() -> None:
    class Incomplete(Writer):
        async def apply_change(self, snapshot: Snapshot, change: Change) -> None:
            await super().apply_change(snapshot, change)
            self.data = self.data.model_copy(update={"complete": False})

    dns = Incomplete()
    with pytest.raises(DomainFlowError, match="unverified_change") as caught:
        await Records(dns).create(ZONE, A)
    assert caught.value.outcome == "unknown" and dns.writes == 1


@pytest.mark.asyncio
async def test_cleanup_rechecks_delegation_on_each_removal() -> None:
    class ChangedParent(Checks):
        async def delegation(self, domain: str) -> Delegation:
            if len(self.provider.data.records) == 1:
                return Delegation(nameservers=("ns.foreign.test",))
            return await super().delegation(domain)

    dns = Writer(A, B)
    service = Records(dns, checks=ChangedParent(dns))
    with pytest.raises(DomainFlowError, match="stale_plan") as err:
        await service.cleanup(ZONE, (A.name,), owned=dns.data)
    assert dns.writes == 1 and err.value.outcome == "partial"


@pytest.mark.asyncio
async def test_targeted_deletion_keeps_neighbor_owned_by_someone_else() -> None:
    dns = Writer(A, B)
    result = await Records(dns).delete(ZONE, A, owned=Reader(A).data)
    assert dns.writes == 1 and result.records == (B,)


@pytest.mark.asyncio
async def test_discover_excludes_glue_in_child_zone() -> None:
    sub = Record(name="shop.app.test", type="NS", content="ns.shop.app.test")
    glue = A.model_copy(update={"name": sub.content})
    assert await Records(Reader(A, sub, glue)).discover(ZONE) == (A,)


@pytest.mark.asyncio
async def test_stop_on_access_drift_during_write() -> None:
    class Downgraded(Writer):
        async def apply_change(self, snapshot: Snapshot, change: Change) -> None:
            await super().apply_change(snapshot, change)
            zone = ZONE.model_copy(update={"access": Access.UNKNOWN})
            self.data = self.data.model_copy(update={"zone": zone})

    dns = Downgraded()
    with pytest.raises(DomainFlowError, match="stale_plan"):
        await Records(dns).sync(ZONE, (A, B))
    assert dns.writes == 1


@pytest.mark.asyncio
async def test_provider_read_errors_are_typed_and_redacted() -> None:
    class Unavailable(Reader):
        async def read_zone(self, zone: Zone) -> Snapshot:
            assert zone == ZONE
            raise OSError("secret")

    with pytest.raises(DomainFlowError, match="network_error") as err:
        await Records(Unavailable()).list(ZONE)
    assert err.value.retryable and "secret" not in str(err.value)


@pytest.mark.asyncio
async def test_duplicate_id_in_readback_cannot_report_success() -> None:
    class Colliding(Writer):
        async def apply_change(self, snapshot: Snapshot, change: Change) -> None:
            await super().apply_change(snapshot, change)
            records = tuple(r.model_copy(update={"id": "same"}) for r in self.data.records)
            self.data = self.data.model_copy(update={"records": records})

    dns = Colliding(TXT.model_copy(update={"id": "same"}))
    with pytest.raises(DomainFlowError, match="unverified_change"):
        await Records(dns).create(ZONE, A)
    assert dns.writes == 1


@pytest.mark.asyncio
async def test_snapshot_cannot_gain_an_identifier_after_approval() -> None:
    dns = Writer(A, TXT)
    service = Records(dns)
    plan = service.diff(dns.data, (B,))
    dns.data = Reader(A, TXT.model_copy(update={"id": "new"})).data
    with pytest.raises(DomainFlowError, match="stale_plan"):
        await service.apply(plan, confirmations=plan.confirmations)
    assert dns.writes == 0
