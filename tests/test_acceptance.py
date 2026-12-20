"""Cross-scenario regressions for SPEC sections 4 through 9."""

from ipaddress import IPv6Address

import pytest

from domainflow import (
    ConnectRequest,
    Delegation,
    DomainFlow,
    DomainFlowError,
    HostMapping,
    Operation,
    Record,
    ReplaceRequest,
    Snapshot,
    Timing,
    Zone,
)
from tests.test_flow import IP, NEW, NS, OLD, OTHER, A, Memory, Probe, Registry, Time

CURRENT = A.model_copy(update={"name": NEW})
OTHER_IP = "203.0.113.17"


@pytest.mark.asyncio
async def test_a02_a09_creation_receipt_must_match_zone_readback() -> None:
    class WrongID(Memory):
        async def create_zone(self, name: str) -> Zone:
            zone = await super().create_zone(name)
            return zone.model_copy(update={"id": "created-id"})

    dns = WrongID()
    dns.exists = False
    flow = DomainFlow(dns=dns, checks=Probe())
    result = await flow.connect(NEW, target=IP)
    assert result.reason == "stale_plan" and dns.log == ["create"]


@pytest.mark.asyncio
async def test_a02_a03_exact_ns_confirmation_only_after_zone_exists() -> None:
    dns = Memory()
    dns.exists = False
    checks = Probe()
    checks.parent = Delegation(nameservers=(), ds=False, registered=True)
    registrar = Registry(checks, dns)
    flow = DomainFlow(dns=dns, registrar=registrar, checks=checks, clock=Time())
    p = await flow.plan(ConnectRequest(new=NEW, target=IP))
    assert not p.confirmations
    paused = await flow.advance(await flow.start(p))
    assert paused.reason == "confirmation_required" and dns.log == ["create", "write"]
    saved = Operation.model_validate_json(paused.model_dump_json())
    assert saved.plan.zone and saved.plan.zone.nameservers == NS
    assert (await flow.run(saved.confirm(*saved.plan.confirmations))).status == "succeeded"
    assert dns.log == ["create", "write", "delegate"]


@pytest.mark.asyncio
async def test_a09_creation_does_not_authorize_changed_source() -> None:
    dns, old = Memory(), Memory(OLD, A)
    dns.exists = False
    flow = DomainFlow(dns=dns, old_dns=old, checks=Probe())
    plan = await flow.plan(ReplaceRequest(old=OLD, new=NEW))
    old.snapshot = old.snapshot.model_copy(
        update={"records": (A.model_copy(update={"content": OTHER_IP}),)}
    )
    result = await flow.apply(plan)
    assert result.reason == "stale_plan" and not dns.log


@pytest.mark.asyncio
@pytest.mark.parametrize(("proxied", "ttl"), [(False, 120), (True, None)])
async def test_a08_scalar_target_preserves_settings(proxied: bool, ttl: int | None) -> None:
    old = CURRENT.model_copy(update={"ttl": ttl, "proxied": proxied, "comment": "managed"})
    dns = Memory(NEW, old)
    dns.capabilities = dns.capabilities.model_copy(update={"proxy": True, "comments": True})
    flow = DomainFlow(dns=dns, checks=Probe())
    plan = await flow.plan(ConnectRequest(new=NEW, target=OTHER_IP))
    assert plan.desired == (old.model_copy(update={"content": OTHER_IP}),)
    assert plan.confirmations
    result = await flow.apply(plan.confirm(*plan.confirmations))
    assert result.status == "succeeded"
    assert dns.snapshot.records == plan.desired


@pytest.mark.asyncio
async def test_a09_capabilities_can_change_after_consent() -> None:
    dns = Memory()
    dns.capabilities = dns.capabilities.model_copy(update={"proxy": True})
    flow = DomainFlow(dns=dns, checks=Probe())
    plan = await flow.plan(ConnectRequest(new=NEW, target=IP, proxied=True))
    dns.capabilities = Memory.capabilities
    result = await flow.apply(plan)
    assert result.reason == "stale_plan" and not dns.log


@pytest.mark.asyncio
async def test_a09_recheck_origin_active_status_before_copy() -> None:
    dns, old = Memory(), Memory(OLD, A)
    flow = DomainFlow(dns=dns, old_dns=old, checks=Probe())
    plan = await flow.plan(ReplaceRequest(old=OLD, new=NEW))
    old.snapshot = old.snapshot.model_copy(
        update={"zone": old.snapshot.zone.model_copy(update={"active": False})}
    )
    result = await flow.apply(plan)
    assert result.reason == "stale_plan" and not dns.log


@pytest.mark.asyncio
async def test_a09_a12_reapply_completed_multisite_plan() -> None:
    dns = Memory()
    flow = DomainFlow(dns=dns, checks=Probe())
    plan = await flow.plan(ConnectRequest(new=NEW, target=IP, hosts=("@", "www")))
    assert (await flow.apply(plan)).status == "succeeded"
    assert (await flow.apply(plan)).status == "succeeded"
    assert dns.log == ["write", "write"]


@pytest.mark.asyncio
async def test_a11_cleanup_protects_optional_site_without_blocking_others() -> None:
    dns = Memory()
    old = Memory(
        OLD,
        A.model_copy(update={"name": "a.old.test"}),
        A.model_copy(update={"name": "z.old.test"}),
    )
    checks = Probe()
    checks.fail.add("a.new.test")
    flow = DomainFlow(dns=dns, old_dns=old, checks=checks, clock=Time())
    plan = await flow.plan(
        ReplaceRequest(
            old=OLD,
            new=NEW,
            keep_old_records=False,
            mappings=(
                HostMapping(old="a.old.test", new="a.new.test", required=False),
                HostMapping(old="z.old.test", new="z.new.test"),
            ),
        )
    )
    result = await flow.apply(plan.confirm(*plan.confirmations))
    assert result.status == "partial" and result.sites[1].ready
    assert [r.name for r in result.remaining] == ["a.old.test"]
    assert old.snapshot.records == result.remaining
    assert checks.log == ["a.new.test", "z.new.test", "z.old.test"]


@pytest.mark.asyncio
async def test_a13_resuming_with_old_account_needs_fresh_cleanup_consent() -> None:
    dns, checks = Memory(), Probe()
    first = await DomainFlow(dns=dns, checks=checks).replace(
        old=OLD, new=NEW, target=IP, keep_old_records=False
    )
    assert first.primary == "succeeded" and first.cleanup == "partial"
    old = Memory(OLD, A)
    flow = DomainFlow(dns=dns, checks=checks, old_dns=old)
    restored = Operation.model_validate_json(first.operation.model_dump_json())
    paused = await flow.advance(restored)
    assert paused.reason == "confirmation_required" and not old.log
    result = await flow.run(paused.confirm(*paused.plan.confirmations))
    assert result.status == "succeeded"
    assert old.log == ["delete"] and dns.log == ["write"] and checks.log == [NEW, OLD]


@pytest.mark.asyncio
async def test_a14_cleanup_blocked_by_mail_still_lists_remaining() -> None:
    mx = Record(name=OLD, type="MX", content=OLD, priority=10)
    old = Memory(OLD, A, mx)
    flow = DomainFlow(dns=Memory(), old_dns=old, checks=Probe())
    result = await flow.replace(old=OLD, new=NEW, target=IP, keep_old_records=False)
    assert result.status == "partial" and result.primary == "succeeded"
    assert result.remaining == (A,) and not old.log


@pytest.mark.asyncio
async def test_a16_typed_target_roundtrips() -> None:
    req = ConnectRequest(new=NEW, target=IPv6Address("2001:db8::a"))
    assert ConnectRequest.model_validate_json(req.model_dump_json()) == req


@pytest.mark.asyncio
async def test_a15_a16_parallel_progress_and_step_timing() -> None:
    dns, checks, clock = Memory(), Probe(), Time()
    checks.fail.update({NEW, "www.new.test"})
    flow = DomainFlow(dns=dns, checks=checks, clock=clock, concurrency=2)
    p = await flow.plan(ConnectRequest(new=NEW, hosts=("@", "www"), target=IP))
    states = [state async for state in flow.execute(await flow.start(p))]
    ids = tuple(s.id for s in p.steps if s.group == "site.verify")
    assert any(state.summary.active == ids for state in states)
    waiting = states[-1]
    assert waiting.status == "waiting"
    assert all(s.next_run_at == waiting.next_run_at for s in waiting.steps if s.id in ids)
    checks.fail.clear()
    result = await flow.run(waiting)
    assert result.status == "succeeded" and result.operation.duration_ms == 5000
    assert all(s.wait_ms == 5000 and s.attempts == 2 for s in result.operation.steps if s.id in ids)


@pytest.mark.asyncio
async def test_a15_multiple_failures_keep_independent_retry_deadlines() -> None:
    class Limited(Probe):
        async def dns(
            self, name: str, expected: tuple[Record, ...], nameservers: tuple[str, ...]
        ) -> bool:
            assert expected and nameservers
            self.log.append(name)
            if name.startswith("www."):
                raise DomainFlowError("network_error", retryable=True)
            return False

    checks, clock = Limited(), Time()
    flow = DomainFlow(dns=Memory(), checks=checks, clock=clock, timing=Timing(retry=3, step=30))
    result = await flow.connect(NEW, target=IP, hosts=("@", "www"))
    assert result.reason == "timeout" and clock.elapsed == 3
    assert checks.log == [NEW, "www.new.test"]


@pytest.mark.asyncio
async def test_a06_public_preserve_retains_original_mx_evidence() -> None:
    from domainflow import ChangeSet

    mx = Record(name=NEW, type="MX", content="mail.new.test", priority=10)
    address = CURRENT.model_copy(update={"name": mx.content})
    dns = Memory(NEW, mx)
    records = DomainFlow(dns=dns).records
    plan = records.diff(dns.snapshot, (mx, address), preserve=True)
    assert not plan.blockers
    saved = ChangeSet.model_validate_json(plan.model_dump_json())
    result = await records.apply(saved)
    assert set(result.records) == {mx, address} and dns.log == ["write"]


@pytest.mark.asyncio
async def test_a09_a10_invalid_old_account_in_checkpoint_cannot_redirect_cleanup() -> None:
    import json

    dns, old, checks = Memory(), Memory(OLD, A), Probe()
    flow = DomainFlow(dns=dns, old_dns=old, checks=checks)
    result = await flow.replace(old=OLD, new=NEW, target=IP, keep_old_records=False)
    assert result.reason == "confirmation_required"
    state = result.operation.confirm(*result.operation.plan.confirmations)
    data = json.loads(state.model_dump_json())
    data["old"]["zone"]["account_id"] = "another"
    with pytest.raises(ValueError):
        Operation.model_validate(data)
    assert not old.log


@pytest.mark.asyncio
async def test_a09_missing_live_authority_after_cleanup() -> None:
    dns, checks = Memory(OLD, A), Probe()
    flow = DomainFlow(dns=dns, checks=checks)
    result = await flow.disconnect(OLD)
    stream = flow.execute(result.operation.confirm(*result.operation.plan.confirmations))
    async for state in stream:
        if dns.log and state.intent:
            checks.parent = Delegation(nameservers=OTHER)
    assert state.reason == "stale_plan" and checks.log == []


@pytest.mark.asyncio
async def test_a15_initial_rate_limit_is_resumable_without_advance_sleep() -> None:
    class Limited(Probe):
        async def delegation(self, domain: str) -> Delegation:
            if not self.log:
                self.log.append("limited")
                raise DomainFlowError("rate_limit", role="checks", retryable=True, retry_after=7)
            return await super().delegation(domain)

    dns, clock, checks = Memory(), Time(), Limited()
    flow = DomainFlow(dns=dns, checks=checks, clock=clock)
    op = await flow.start(await flow.plan(ConnectRequest(new=NEW, target=IP)))
    waiting = await flow.advance(op)
    assert waiting.status == "waiting" and not dns.log and clock.elapsed == 0
    assert await flow.advance(waiting, force=True) == waiting
    result = await flow.run(Operation.model_validate_json(waiting.model_dump_json()))
    assert result.status == "succeeded" and clock.elapsed == 7 and dns.log == ["write"]


@pytest.mark.asyncio
async def test_a16_cancelled_and_interrupted_steps_are_not_active() -> None:
    flow = DomainFlow(dns=Memory(), checks=Probe())
    op = await flow.start(await flow.plan(ConnectRequest(new=NEW, target=IP)))
    stream = flow.execute(op)
    async for state in stream:
        if state.intent:
            break
    await stream.aclose()
    cancelled = flow.cancel(state)
    assert cancelled.status == "cancelled" and not cancelled.summary.active
    assert await flow.advance(cancelled) == cancelled


@pytest.mark.asyncio
async def test_a18_probe_contract_requires_real_boolean_success() -> None:
    from unittest.mock import AsyncMock

    checks = Probe()
    bad = AsyncMock(wraps=checks, spec=Probe)
    bad.dns.return_value = "unavailable"
    old = Memory(OLD, A)
    flow = DomainFlow(dns=Memory(), checks=bad, old_dns=old, clock=Time())
    req = ReplaceRequest(old=OLD, new=NEW, target=IP, keep_old_records=False)
    plan = await flow.plan(req)
    result = await flow.apply(plan.confirm(*plan.confirmations))
    assert result.reason == "invalid_response" and old.log == []


async def _direct_write(action: str, flow: DomainFlow, snap: Snapshot) -> None:
    if action == "create":
        await flow.zones.create(NEW)
    elif action == "delete":
        await flow.zones.delete(snap, confirmation=flow.zones.deletion_token(snap))
    else:
        await flow.delegation.set_nameservers(
            NEW, NS, confirmation=flow.delegation.token(NEW, OTHER, NS)
        )


@pytest.mark.asyncio
@pytest.mark.parametrize("lost", ["access", "activation"])
async def test_a09_zone_cannot_downgrade_between_writes(lost: str) -> None:
    from domainflow import Access, Change, Snapshot

    class Changed(Memory):
        async def apply_change(self, snapshot: Snapshot, change: Change) -> None:
            await super().apply_change(snapshot, change)
            fields = {"access": Access.UNKNOWN} if lost == "access" else {"active": False}
            self.snapshot = self.snapshot.model_copy(
                update={"zone": snapshot.zone.model_copy(update=fields)}
            )

    dns = Changed()
    flow = DomainFlow(dns=dns, checks=Probe())
    res = await flow.connect(NEW, target=IP, hosts=("@", "www"))
    assert dns.log == ["write"] and res.reason == "stale_plan"


@pytest.mark.asyncio
async def test_a08_old_origin_must_still_be_authoritative() -> None:
    dns = Memory()
    flow = DomainFlow(dns=dns, old_dns=Memory(OLD, A, ns=OTHER), checks=Probe())
    res = await flow.replace(old=OLD, new=NEW)
    assert not dns.log and res.reason == "source_mismatch"


@pytest.mark.asyncio
@pytest.mark.parametrize("exists", [True, False])
async def test_a13_keep_old_retry_after_until_cleanup_inspection(exists: bool) -> None:
    clock = Time()
    reads: list[float] = []

    class Busy(Memory):
        async def list_zones(self) -> tuple[Zone, ...]:
            reads.append(clock.elapsed)
            if len(reads) == 1:
                raise DomainFlowError("rate_limit", retryable=True, retry_after=30)
            return await super().list_zones()

    dns = Memory()
    dns.exists = exists
    old = Busy(OLD, A)
    flow = DomainFlow(dns=dns, checks=Probe(), clock=clock, old_dns=old)
    op = await flow.start(
        await flow.plan(ReplaceRequest(old=OLD, new=NEW, target=IP, keep_old_records=False))
    )
    waiting = await flow.advance(op)
    assert (
        waiting.status == "waiting"
        and reads == [0]
        and dns.log == (["write"] if exists else ["create", "write"])
    )
    assert await flow.advance(waiting, force=True) == waiting
    result = await flow.run(waiting)
    assert result.reason == "confirmation_required" and reads[1] == 30


@pytest.mark.asyncio
@pytest.mark.parametrize("forged", ["skipped", "succeeded"])
async def test_a06_a10_preservation_steps_cannot_be_bypassed(forged: str) -> None:
    import json

    from domainflow import MigrateRequest
    from tests.test_migration import initial_zones

    target, source, checks = initial_zones()
    flow = DomainFlow(
        dns=target, source_dns=source, checks=checks, registrar=Registry(checks, target)
    )
    plan = await flow.plan(MigrateRequest(domain=NEW))
    op = await flow.start(plan.confirm(*plan.confirmations))
    raw = json.loads(op.model_dump_json())
    for step in raw["steps"]:
        if step["group"] == "dns.preserve":
            step["status"] = forged
    with pytest.raises(ValueError):
        Operation.model_validate(raw)
    assert not target.log


@pytest.mark.asyncio
async def test_a06_compare_preserved_evidence_before_registrar_even_if_journal_disagrees() -> None:
    from domainflow import MigrateRequest
    from tests.test_migration import initial_zones

    target, source, checks = initial_zones()
    original = target.snapshot
    flow = DomainFlow(
        dns=target, source_dns=source, checks=checks, registrar=Registry(checks, target)
    )
    plan = await flow.plan(MigrateRequest(domain=NEW))
    paused = await flow.advance(await flow.start(plan))
    assert paused.reason == "confirmation_required"
    target.snapshot = original
    damaged = paused.model_copy(update={"current": original}).confirm(*plan.confirmations)
    result = await flow.run(damaged)
    assert result.reason == "stale_plan" and "delegate" not in target.log


@pytest.mark.asyncio
async def test_a03_no_ns_but_registrar_proves_registration() -> None:
    dns, checks = Memory(), Probe()
    checks.parent = Delegation(nameservers=(), ds=False)
    flow = DomainFlow(dns=dns, checks=checks, registrar=Registry(checks, dns))
    plan = await flow.plan(ConnectRequest(new=NEW, target=IP))
    assert not plan.blockers and plan.confirmations
    assert (await flow.apply(plan.confirm(*plan.confirmations))).status == "succeeded"


@pytest.mark.asyncio
async def test_a10_reconcile_lost_direct_responses() -> None:
    class LostRegistry(Registry):
        async def set_nameservers(self, domain: str, nameservers: tuple[str, ...]) -> None:
            await super().set_nameservers(domain, nameservers)
            raise TimeoutError("hidden")

    class LostDNS(Memory):
        async def delete_zone(self, zone: Zone) -> None:
            await super().delete_zone(zone)
            raise TimeoutError("hidden")

    dns, checks = LostDNS(), Probe()
    checks.parent = Delegation(nameservers=OTHER, ds=False)
    flow = DomainFlow(dns=dns, registrar=LostRegistry(checks, dns), checks=checks)
    token = flow.delegation.token(NEW, OTHER, NS)
    await flow.delegation.set_nameservers(NEW, NS, confirmation=token)
    snap = dns.snapshot
    await flow.zones.delete(snap, confirmation=flow.zones.deletion_token(snap))
    assert not dns.exists and dns.log == ["delegate"]


@pytest.mark.asyncio
async def test_a17_a18_only_requested_verification_capabilities_needed() -> None:
    class Partial:
        async def delegation(self, domain: str) -> Delegation:
            assert domain == NEW
            return Delegation(nameservers=NS)

        async def dns(
            self, name: str, expected: tuple[Record, ...], nameservers: tuple[str, ...]
        ) -> bool:
            return name == NEW and bool(expected) and nameservers == NS

        async def http(self, name: str) -> bool:
            return name == NEW

        async def custom(self, name: str) -> bool:
            return name == NEW

    flow = DomainFlow(dns=Memory(), checks=Partial(), clock=Time())
    result = await flow.connect(NEW, target=IP, verify_http=True, verify_custom=True)
    assert result.status == "succeeded"
    assert result.sites[0].passed == ("dns", "http", "custom")
    assert (
        "custom"
        in Operation.model_validate_json(result.operation.model_dump_json()).steps[-1].passed
    )
    assert (await flow.inspect(NEW, checks=("custom",))).observations[0].value is True


@pytest.mark.asyncio
@pytest.mark.parametrize("lost", [True, False])
@pytest.mark.parametrize("action", ["create", "delete", "delegate"])
async def test_a10_failed_readback_never_denies_possible_write(action: str, lost: bool) -> None:
    committed = False

    def after_write() -> None:
        nonlocal committed
        committed = True
        if lost:
            raise TimeoutError

    def check_limit() -> None:
        if committed:
            raise DomainFlowError("rate_limit", retryable=True, retry_after=30)

    class Registrar(Registry):
        async def get_nameservers(self, domain: str) -> tuple[str, ...]:
            check_limit()
            return await super().get_nameservers(domain)

        async def set_nameservers(self, domain: str, nameservers: tuple[str, ...]) -> None:
            await super().set_nameservers(domain, nameservers)
            after_write()

    class DNS(Memory):
        async def list_zones(self) -> tuple[Zone, ...]:
            check_limit()
            return await super().list_zones()

        async def create_zone(self, name: str) -> Zone:
            value = await super().create_zone(name)
            after_write()
            return value

        async def delete_zone(self, zone: Zone) -> None:
            await super().delete_zone(zone)
            after_write()

    dns, checks = DNS(), Probe()
    dns.exists = action != "create"
    checks.parent = Delegation(nameservers=OTHER, ds=False)
    flow = DomainFlow(dns=dns, checks=checks, registrar=Registrar(checks, dns))
    with pytest.raises(DomainFlowError, match="rate_limit") as error:
        await _direct_write(action, flow, dns.snapshot)
    assert committed and error.value.outcome == "unknown" and error.value.retry_after == 30


@pytest.mark.asyncio
async def test_a15_run_budget_can_expire_during_checkpoint_persistence() -> None:
    clock, dns = Time(), Memory()
    flow = DomainFlow(dns=dns, checks=Probe(), clock=clock, timing=Timing(budget=2))
    op = await flow.start(await flow.plan(ConnectRequest(new=NEW, target=IP)))
    async for state in flow.execute(op):
        if state.intent:
            clock.elapsed = 3
    assert state.reason == "budget" and not dns.log and not state.intent
    assert (await flow.run(state)).status == "succeeded" and dns.log == ["write"]


@pytest.mark.asyncio
async def test_a10_a16_resume_at_each_boundary_through_cutover_and_cleanup() -> None:
    from tests.test_migration import initial_zones

    target, source, checks = initial_zones()
    old = Memory(OLD, A)
    reg = Registry(checks, target)
    clock = Time()

    def client() -> DomainFlow:
        return DomainFlow(
            dns=target, source_dns=source, old_dns=old, registrar=reg, checks=checks, clock=clock
        )

    flow = client()
    plan = await flow.plan(ReplaceRequest(old=OLD, new=NEW, keep_old_records=False))
    state = await flow.start(plan.confirm(*plan.confirmations))
    intents = []
    receipts = []
    for _ in range(60):
        stream = client().execute(state)
        current = await anext(stream)
        if current.intent and current.outcome is None:
            intents.append(current.intent)
            assert Operation.model_validate_json(current.model_dump_json()) == current
            current = await anext(stream)
            assert current.outcome == "applied"
            receipts.append(current.intent)
        await stream.aclose()
        state = Operation.model_validate_json(current.model_dump_json())
        if state.status != "running":
            break
    assert state.status == "succeeded"
    assert receipts == intents and len(set(intents)) == len(intents) == 6
    assert target.log.count("delegate") == 1 and old.log == ["delete"]
