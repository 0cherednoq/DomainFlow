"""Offline acceptance tests for delegation and preserving the authoritative zone."""

import pytest

from domainflow import (
    Access,
    Change,
    Delegation,
    DomainFlow,
    MigrateRequest,
    Operation,
    Record,
    Registration,
    ReplaceRequest,
    Snapshot,
    Timing,
    Zone,
)
from tests.test_flow import IP, NEW, NS, OLD, OTHER, A, Memory, Probe, Registry, Time

MAIL_NAME = f"mail.{NEW}"
MX = Record(name=NEW, type="MX", content=MAIL_NAME, priority=10, ttl=1800)
MAIL = Record(name=MAIL_NAME, type="A", content="203.0.113.24", ttl=1800)
TXT = Record(name=NEW, type="TXT", content="v=spf1 -all", ttl=3600)
EXISTING = Record(name=f"_verify.{NEW}", type="TXT", content="target-zone-proof")
PRESERVED = (MX, MAIL, TXT)


class SeparateAuthorities(Probe):
    async def delegation(self, domain: str) -> Delegation:
        if domain == OLD:
            return Delegation(nameservers=NS, ds=False, registered=True)
        return await super().delegation(domain)


def initial_zones() -> tuple[Memory, Memory, Probe]:
    target = Memory(NEW, EXISTING)
    source = Memory(NEW, *PRESERVED, ns=OTHER, account="authoritative")
    checks = SeparateAuthorities()
    checks.parent = Delegation(nameservers=OTHER, ds=False, registered=True)
    return target, source, checks


@pytest.mark.asyncio
async def test_a03_manual_delegation_resumes_with_exact_nameservers() -> None:
    target, source, checks = initial_zones()
    clock = Time()
    flow = DomainFlow(dns=target, source_dns=source, checks=checks, clock=clock)
    plan = await flow.plan(MigrateRequest(domain=NEW))
    paused = await flow.apply(plan)

    assert paused.status == "action_required"
    assert paused.reason == "manual_delegation"
    delegation = next(s for s in paused.operation.steps if s.group == "registrar.delegate")
    assert delegation.expected_ns == NS
    assert checks.parent.nameservers == OTHER
    assert set(target.snapshot.records) == {*PRESERVED, EXISTING}

    checks.parent = Delegation(nameservers=tuple(reversed(NS)), ds=False, registered=True)
    saved = Operation.model_validate_json(paused.operation.model_dump_json())
    resumed = DomainFlow(dns=target, source_dns=source, checks=checks, clock=clock)
    assert (await resumed.run(saved)).status == "succeeded"
    assert target.log == ["write"] * len(PRESERVED)
    assert not source.log


class EmptyRegistrar(Registry):
    async def list_domains(self) -> tuple[Registration, ...]:
        return ()


@pytest.mark.parametrize(
    ("registered", "error"), [(True, "not_in_account"), (False, "unregistered")]
)
@pytest.mark.asyncio
async def test_a04_missing_registration_does_not_mutate_resources(
    registered: bool, error: str
) -> None:
    target, source, checks = initial_zones()
    checks.parent = checks.parent.model_copy(update={"registered": registered})
    registrar = EmptyRegistrar(checks, target)
    flow = DomainFlow(dns=target, source_dns=source, registrar=registrar, checks=checks)
    plan = await flow.plan(MigrateRequest(domain=NEW))

    assert error in plan.blockers
    result = await flow.apply(plan)
    assert result.status == "action_required"
    assert result.reason == error
    assert target.log == source.log == []
    assert registrar.ns == OTHER


@pytest.mark.parametrize("ds", [True, None])
@pytest.mark.asyncio
async def test_a05_rereads_parent_ds_before_changing_nameservers(ds: bool | None) -> None:
    target, source, checks = initial_zones()
    registrar = Registry(checks, target)
    flow = DomainFlow(dns=target, source_dns=source, registrar=registrar, checks=checks)
    plan = await flow.plan(MigrateRequest(domain=NEW))
    approved = plan.confirm(*plan.confirmations)
    checks.parent = checks.parent.model_copy(update={"ds": ds})

    paused = await flow.apply(approved)

    assert paused.status == "action_required"
    assert paused.reason == "dnssec"
    assert registrar.ns == OTHER
    assert "delegate" not in target.log

    checks.parent = checks.parent.model_copy(update={"ds": False})
    assert (await flow.run(paused.operation)).status == "succeeded"
    assert target.log == [*["write"] * len(PRESERVED), "delegate"]
    assert registrar.ns == NS


@pytest.mark.parametrize("failure", ["incomplete_source", "incomplete_target", "unsupported_type"])
@pytest.mark.asyncio
async def test_a06_unreproducible_zone_blocks_cutover(failure: str) -> None:
    target, source, checks = initial_zones()
    if failure == "incomplete_source":
        source.snapshot = source.snapshot.model_copy(update={"complete": False})
    elif failure == "incomplete_target":
        target.snapshot = target.snapshot.model_copy(update={"complete": False})
    else:
        caa = Record(name=NEW, type="CAA", content='0 issue "ca.test"')
        source.snapshot = source.snapshot.model_copy(update={"records": (*PRESERVED, caa)})
    registrar = Registry(checks, target)
    flow = DomainFlow(dns=target, source_dns=source, registrar=registrar, checks=checks)
    plan = await flow.plan(MigrateRequest(domain=NEW))

    assert plan.blockers
    result = await flow.apply(plan.confirm(*plan.confirmations))
    assert result.status != "succeeded"
    assert registrar.ns == OTHER
    assert target.log == source.log == []
    assert target.snapshot.records == (EXISTING,)


class DelayedRegistrar(Registry):
    """A registrar accepting an update without immediately publishing it."""

    async def set_nameservers(self, domain: str, nameservers: tuple[str, ...]) -> None:
        assert domain == NEW
        self.dns.log.append("delegate")
        self.ns = nameservers


class ActivatingDNS(Memory):
    async def request_activation(self, zone: Zone) -> None:
        assert zone == self.snapshot.zone
        self.log.append("activate")

    def activate(self) -> None:
        active = self.snapshot.zone.model_copy(update={"active": True})
        self.snapshot = self.snapshot.model_copy(update={"zone": active})


@pytest.mark.parametrize(
    ("early_requested", "early_supported"), [(True, True), (False, True), (True, False)]
)
@pytest.mark.asyncio
async def test_a07_preservation_precedes_delegation_and_site_uses_requested_phase(
    early_requested: bool, early_supported: bool
) -> None:
    _, source, checks = initial_zones()
    target = ActivatingDNS(NEW, EXISTING, active=False)
    target.capabilities = target.capabilities.model_copy(update={"early_records": early_supported})
    old_mail = Record(name=OLD, type="MX", content=f"mail.{OLD}", priority=10)
    old = Memory(OLD, A, old_mail, account="old-sites")
    registrar = DelayedRegistrar(checks, target)
    clock = Time()
    flow = DomainFlow(
        dns=target,
        old_dns=old,
        source_dns=source,
        registrar=registrar,
        checks=checks,
        clock=clock,
        timing=Timing(interval=1),
    )
    request = ReplaceRequest(old=OLD, new=NEW, create_records_before_ns=early_requested)
    plan = await flow.plan(request)
    assert plan.source == source.snapshot
    assert plan.old == old.snapshot
    assert plan.confirmations
    assert target.log == []

    op = await flow.start(plan.confirm(*plan.confirmations))
    op = await flow.advance(op)
    assert op.status == "waiting"
    assert registrar.ns == NS
    assert checks.parent.nameservers == OTHER
    assert set(PRESERVED) <= set(target.snapshot.records)
    early = early_requested and early_supported
    initial = ["write"] * (len(PRESERVED) + int(early)) + ["delegate"]
    assert target.log == initial
    assert checks.log == []
    assert clock.elapsed == 0

    checks.parent = Delegation(nameservers=NS, ds=False, registered=True)
    clock.elapsed += 1
    op = await flow.advance(op)
    assert op.status == "waiting"
    assert target.log == [*initial, "activate"]
    clock.elapsed += 1
    op = await flow.advance(op)
    assert op.status == "waiting"
    assert target.log == [*initial, "activate"]

    target.activate()
    clock.elapsed += 1
    result = await flow.run(op)
    assert result.status == "succeeded"
    assert [(site.name, site.ready) for site in result.sites] == [(NEW, True)]
    assert target.log == [*initial, "activate", *(["write"] if not early else [])]
    assert set(target.snapshot.records) == {
        *PRESERVED,
        EXISTING,
        Record(name=NEW, type="A", content=IP),
    }
    assert old.snapshot.records == (A, old_mail)
    assert not old.log and not source.log


@pytest.mark.parametrize(
    "changed", ["target_account", "target_rights", "registrar_rights", "source_records"]
)
@pytest.mark.asyncio
async def test_a09_stale_approval_stops_before_the_next_write(changed: str) -> None:
    target, source, checks = initial_zones()
    registrar = Registry(checks, target)
    flow = DomainFlow(dns=target, source_dns=source, registrar=registrar, checks=checks)
    plan = await flow.plan(MigrateRequest(domain=NEW))
    paused = await flow.apply(plan)
    assert paused.status == "action_required" and paused.reason == "confirmation_required"
    assert registrar.ns == OTHER
    writes = list(target.log)

    if changed == "target_account":
        target.account_id = "changed"
    elif changed == "target_rights":
        zone = target.snapshot.zone.model_copy(update={"access": Access.DENIED})
        target.snapshot = target.snapshot.model_copy(update={"zone": zone})
    elif changed == "registrar_rights":
        registrar.domains = (Registration(domain=NEW, access=Access.DENIED),)
    else:
        changed_mail = MAIL.model_copy(update={"content": "203.0.113.64"})
        source.snapshot = source.snapshot.model_copy(update={"records": (MX, changed_mail, TXT)})

    approved = paused.operation.confirm(*paused.operation.plan.confirmations)
    result = await flow.run(approved)
    assert result.status != "succeeded"
    assert result.reason in {"stale_plan", "forbidden"}
    assert target.log == writes
    assert registrar.ns == OTHER


class NamecheapRegistrar(Registry):
    provider = "namecheap"


@pytest.mark.asyncio
async def test_a18_structural_registrar_shows_service_risks_before_one_confirmed_write() -> None:
    target, source, checks = initial_zones()
    registrar = NamecheapRegistrar(checks, target)
    registrar.domains = (Registration(domain=NEW, access=Access.UNKNOWN),)
    flow = DomainFlow(dns=target, source_dns=source, registrar=registrar, checks=checks)
    plan = await flow.plan(MigrateRequest(domain=NEW))
    assert {"email_forwarding", "url_forwarding", "dynamic_dns", "registrar_access_unknown"} <= set(
        plan.warnings
    )
    assert plan.confirmations
    assert not target.log

    stopped = await flow.apply(plan)
    assert stopped.status == "action_required"
    assert stopped.reason == "confirmation_required"
    assert "delegate" not in target.log

    approved = stopped.operation.confirm(*plan.confirmations)
    result = await flow.run(approved)
    assert result.status == "succeeded"
    assert target.snapshot.records != (EXISTING,)
    assert registrar.ns == NS
    assert (await flow.run(result.operation)).status == "succeeded"
    repeated = await flow.plan(MigrateRequest(domain=NEW))
    assert (await flow.apply(repeated)).status == "succeeded"
    assert target.log == [*["write"] * len(PRESERVED), "delegate"]


@pytest.mark.asyncio
async def test_creation_expands_the_graph_and_preserves_old_records_until_verification() -> None:
    target = Memory(NEW)
    target.exists = False
    old = Memory(OLD, A)
    checks = Probe()
    checks.fail.add(NEW)
    clock = Time()
    flow = DomainFlow(dns=target, old_dns=old, checks=checks, clock=clock)
    request = ReplaceRequest(old=OLD, new=NEW, target=IP, keep_old_records=False)
    plan = await flow.plan(request)
    assert not target.exists

    op = await flow.advance(await flow.start(plan))
    assert op.status == "waiting"
    assert target.log == ["create", "write"]
    assert checks.log == [NEW]
    before_cleanup = old.snapshot.records
    assert before_cleanup == (A,)
    assert not old.log
    ids = tuple(s.id for s in op.steps)
    assert len(ids) == len(set(ids)) == op.summary.total
    assert sum(step.group == "old.cleanup" for step in op.steps) == 1
    assert tuple(s.id for s in op.plan.steps) == ids

    checks.fail.clear()
    pending = await flow.run(op)
    assert pending.status == "action_required"
    assert pending.reason == "confirmation_required"
    assert pending.sites[0].ready
    assert not old.log

    confirmed = pending.operation.confirm(*pending.operation.plan.confirmations)
    result = await flow.run(confirmed)
    assert result.status == "succeeded"
    assert tuple(s.id for s in result.operation.steps) == ids
    assert old.log == ["delete"]
    assert old.snapshot.records == ()


class AssigningDNS(Memory):
    def __init__(self) -> None:
        super().__init__(NEW)
        self.changes: list[Change] = []

    async def apply_change(self, snapshot: Snapshot, change: Change) -> None:
        after = change.after
        assert after is not None
        if change.before is None:
            assert after.id is None
            assigned = after.model_copy(update={"id": "created-at-target"})
            change = Change(after=assigned)
        else:
            assert change.before.id == after.id == "created-at-target"
        await super().apply_change(snapshot, change)
        self.changes.append(change)


@pytest.mark.asyncio
async def test_publish_updates_the_provider_id_assigned_during_preservation() -> None:
    target = AssigningDNS()
    previous = Record(name=NEW, type="A", content="203.0.113.23", id="from-source")
    source = Memory(NEW, previous, ns=OTHER, account="authoritative")
    checks = Probe()
    checks.parent = Delegation(nameservers=OTHER, ds=False, registered=True)
    registrar = Registry(checks, target)
    flow = DomainFlow(dns=target, source_dns=source, registrar=registrar, checks=checks)
    plan = await flow.plan(ReplaceRequest(old=OLD, new=NEW, target=IP))
    assert any(token.startswith("replace:") for token in plan.confirmations)

    result = await flow.apply(plan.confirm(*plan.confirmations))

    first = previous.model_copy(update={"id": "created-at-target"})
    final = first.model_copy(update={"content": IP})
    assert result.status == "succeeded"
    assert target.changes == [Change(after=first), Change(before=first, after=final)]
    assert target.log == ["write", "write", "delegate"]
    assert target.snapshot.records == (final,)
    assert source.snapshot.records == (previous,)


@pytest.mark.asyncio
async def test_missing_account_prevents_zone_creation() -> None:
    target, source, checks = initial_zones()
    target.exists = False
    flow = DomainFlow(
        dns=target, checks=checks, registrar=EmptyRegistrar(checks, target), source_dns=source
    )
    assert (await flow.migrate_dns(NEW)).reason == "not_in_account"
    assert not target.log


def test_domain_migration_rejects_site_only_options() -> None:
    with pytest.raises(ValueError):
        MigrateRequest.model_validate({"domain": NEW, "verify_http": True})
