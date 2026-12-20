"""Acceptance of interrupted and partial operations without live DNS."""

import json
from datetime import timedelta

import pytest

from domainflow import (
    Change,
    ConnectRequest,
    DomainFlow,
    DomainFlowError,
    HostMapping,
    Operation,
    Record,
    ReplaceRequest,
    Snapshot,
    Target,
    Timing,
)
from tests.test_flow import IP, NEW, OLD, A, Memory, Probe, Time


@pytest.mark.asyncio
async def test_tampered_checkpoint_cannot_delete_mail() -> None:
    mx = Record(name=NEW, type="MX", content="mail.new.test", priority=10)
    dns = Memory(NEW, mx)
    flow = DomainFlow(dns=dns, checks=Probe())
    op = await flow.start(await flow.plan(ConnectRequest(new=NEW, target=IP)))
    for path in ("step", "both", "version", "intent"):
        raw = json.loads(op.model_dump_json())
        if path == "version":
            raw["version"] = 2
        elif path == "intent":
            raw["intent"] = "unexpected"
        else:
            raw["steps"][1]["change"] = {"before": mx.model_dump()}
            if path == "both":
                raw["plan"]["steps"] = raw["steps"]
        with pytest.raises(ValueError):
            Operation.model_validate(raw)
    with pytest.raises(DomainFlowError, match="unsupported_version"):
        await flow.advance(op.model_copy(update={"version": 2}))
    assert not dns.log


@pytest.mark.asyncio
async def test_a10_stop_before_call_and_reconcile_unknown() -> None:
    dns = Memory()
    flow = DomainFlow(dns=dns, checks=Probe())
    start = await flow.start(await flow.plan(ConnectRequest(new=NEW, target=IP)))
    stream = flow.execute(start)
    async for op in stream:
        if op.intent:
            break
    await stream.aclose()
    assert not dns.log
    assert (await flow.advance(op)).reason == "unknown_outcome"
    dns.snapshot = dns.snapshot.model_copy(
        update={"records": (Record(name=NEW, type="A", content=IP),)}
    )
    done = await flow.advance(op)
    assert done.status == "succeeded"
    assert not dns.log


@pytest.mark.asyncio
async def test_a11_a16_ten_sites_bounded_concurrency() -> None:
    hosts = tuple(f"site{i}" for i in range(10))
    dns = Memory()
    old = Memory(OLD, *(A.model_copy(update={"name": f"{h}.{OLD}"}) for h in hosts))
    checks, clock = Probe(), Time()
    checks.fail = {"site3.new.test"}
    flow = DomainFlow(dns=dns, old_dns=old, checks=checks, clock=clock, concurrency=3)
    plan = await flow.plan(ReplaceRequest(old=OLD, new=NEW, hosts=hosts, keep_old_records=False))
    op = await flow.advance(await flow.start(plan.confirm(*plan.confirmations)))
    assert op.status == "waiting" and not old.log
    assert len(checks.log) == 10 and checks.peak == 3 and clock.elapsed == 0
    summary = op.summary
    assert summary.waiting == 1 and summary.completed == 20
    assert op.next_run_at == clock.now() + timedelta(seconds=5)
    assert await flow.advance(op) == op
    checks.fail.clear()
    clock.elapsed = 5
    result = await flow.run(Operation.model_validate_json(op.model_dump_json()))
    assert result.status == result.primary == result.cleanup == "succeeded"
    assert len(result.sites) == 10 and all(s.ready for s in result.sites)
    assert result.operation.duration_ms == 5000
    assert result.operation.summary.completed == summary.total
    assert len(old.log) == 10
    assert checks.log.count("site3.new.test") == 2


@pytest.mark.asyncio
async def test_a13_old_unavailable() -> None:
    flow = DomainFlow(dns=Memory(), checks=Probe())
    result = await flow.replace(old=OLD, new=NEW, target=IP, keep_old_records=False)
    assert result.status == result.cleanup == "partial" and result.primary == "succeeded"
    assert result.reason == "not_found"
    assert (await flow.replace(old=OLD, new=NEW)).reason == "not_found"


class Interrupt(Memory):
    async def apply_change(self, snapshot: Snapshot, change: Change) -> None:
        if self.log and not self.deny:
            self.deny = True
            raise DomainFlowError("forbidden")
        self.deny = False
        await super().apply_change(snapshot, change)


@pytest.mark.asyncio
async def test_a14_retry_only_remaining_and_preserve_mx() -> None:
    other = A.model_copy(update={"name": "www.old.test"})
    mx = Record(name=OLD, type="MX", content="mail.old.test", priority=10)
    old = Interrupt(OLD, A, other, mx)
    flow = DomainFlow(dns=Memory(), old_dns=old, checks=Probe())
    plan = await flow.plan(
        ReplaceRequest(old=OLD, new=NEW, hosts=("@", "www"), keep_old_records=False)
    )
    result = await flow.apply(plan.confirm(*plan.confirmations))
    assert (
        result.status == "partial" and result.primary == "succeeded" and len(result.remaining) == 1
    )
    assert len(old.log) == 1
    final = await flow.run(result.operation)
    assert final.status == "succeeded" and old.log == ["delete", "delete"]
    assert old.snapshot.records == (mx,) and old.exists


@pytest.mark.asyncio
async def test_protect_new_dependency_and_inactive_source() -> None:
    dns, old = Memory(), Memory(OLD, A)
    dns.capabilities = dns.capabilities.model_copy(update={"apex_cname": True})
    flow = DomainFlow(dns=dns, old_dns=old, checks=Probe())
    req = ReplaceRequest(
        old=OLD, new=NEW, target=Target(content=OLD, type="CNAME"), keep_old_records=False
    )
    plan = await flow.plan(req)
    assert plan.cleanup and "shared_record" in plan.cleanup.blockers
    result = await flow.apply(plan.confirm(*plan.confirmations))
    assert result.status == "partial" and not old.log
    old.snapshot = old.snapshot.model_copy(update={"risks": ("inactive_record",)})
    assert (await flow.plan(ReplaceRequest(old=OLD, new=NEW))).blockers


@pytest.mark.asyncio
async def test_disconnect_needs_exact_consent() -> None:
    dns = Memory(OLD, A)
    flow = DomainFlow(dns=dns, checks=Probe())
    res = await flow.disconnect(OLD)
    assert res.status == "action_required" and not dns.log
    with pytest.raises(DomainFlowError, match="stale_plan"):
        res.operation.confirm("wrong")
    op = res.operation.confirm(*res.operation.plan.confirmations)
    assert (await flow.run(op)).status == "succeeded"
    assert dns.log == ["delete"] and dns.exists


class Limited(Probe):
    async def dns(
        self, name: str, expected: tuple[Record, ...], nameservers: tuple[str, ...]
    ) -> bool:
        if not self.log:
            self.log.append("limited")
            raise DomainFlowError("rate_limit", retryable=True, retry_after=11)
        return await super().dns(name, expected, nameservers)


@pytest.mark.asyncio
async def test_a15_retry_after_timeout_and_cancel() -> None:
    dns, checks, clock = Memory(), Limited(), Time()
    flow = DomainFlow(dns=dns, checks=checks, clock=clock)
    op = await flow.start(await flow.plan(ConnectRequest(new=NEW, target=IP)))
    cancelled = flow.cancel(op)
    assert flow.cancel(cancelled) == cancelled
    assert (await flow.advance(cancelled)).status == "cancelled" and not dns.log
    waiting = await flow.advance(op)
    assert waiting.next_run_at == clock.now() + timedelta(seconds=11)
    assert await flow.advance(waiting, force=True) == waiting
    assert (await flow.run(waiting)).status == "succeeded" and clock.elapsed == 11
    checks.fail.add(NEW)
    flow = DomainFlow(dns=dns, checks=checks, clock=clock, timing=Timing(step=9))
    result = await flow.connect(NEW, target=IP)
    assert clock.elapsed == 20 and result.reason == "timeout" and result.status == "action_required"
    assert result.operation.steps[-1].attempts == 2


@pytest.mark.asyncio
async def test_a17_explicit_web_and_inspect() -> None:
    checks = Probe()
    flow = DomainFlow(dns=Memory(), checks=checks)
    report = await flow.inspect(NEW)
    assert [x.reason for x in report.observations] == ["unsupported", None, None, None]
    assert not checks.log
    req = ReplaceRequest(old=OLD, new=NEW, target=IP, verify_http=True, verify_https=True)
    assert (await flow.replace(req)).status == "succeeded"
    assert checks.log == [NEW, "http:" + NEW, "https:" + NEW]
    assert await flow.verification.certificate(NEW)
    with pytest.raises(ValueError):
        await flow.replace(req, new=NEW)
    with pytest.raises(ValueError):
        await flow.inspect(NEW, checks=("unknown",))
    with pytest.raises(ValueError):
        DomainFlow(concurrency=0)


@pytest.mark.asyncio
async def test_optional_failure_does_not_claim_success() -> None:
    checks = Probe()
    checks.fail.add("www.new.test")
    flow = DomainFlow(dns=Memory(), checks=checks)
    result = await flow.replace(
        old=OLD,
        new=NEW,
        target=IP,
        mappings=(
            HostMapping(old=OLD, new=NEW),
            HostMapping(old="www.old.test", new="www.new.test", required=False),
        ),
    )
    assert result.status == "partial" and len(result.sites) == 2
    assert result.sites[0].ready and not result.sites[1].ready


@pytest.mark.asyncio
async def test_disconnect_detects_wildcard_even_after_prior_removal() -> None:
    dns = Memory(OLD, A.model_copy(update={"name": "*.old.test"}))
    checks = Probe()
    checks.fail.add("www.old.test")
    flow = DomainFlow(dns=dns, checks=checks, clock=Time(), timing=Timing(step=5))
    res = await flow.disconnect(OLD, hosts=("www",))
    assert res.status == "action_required" and res.reason == "timeout"
    assert checks.log == ["www.old.test"] and not dns.log
    checks.fail.clear()
    assert (await flow.run(flow.resume(res.operation))).status == "succeeded"


@pytest.mark.asyncio
async def test_no_writes_to_formerly_active_zone_and_no_false_success() -> None:
    dns, checks = Memory(), Probe()
    flow = DomainFlow(dns=dns, checks=checks)
    plan = await flow.plan(ConnectRequest(new=NEW, target=IP))
    dns.snapshot = dns.snapshot.model_copy(
        update={"zone": dns.snapshot.zone.model_copy(update={"active": False})}
    )
    result = await flow.apply(plan)
    assert not dns.log and result.reason == "stale_plan"
    dns = Memory()
    flow = DomainFlow(dns=dns, checks=checks)
    from domainflow import MigrateRequest

    plan = await flow.plan(MigrateRequest(domain=NEW))
    checks.parent = checks.parent.model_copy(update={"nameservers": ("unexpected.ns.test",)})
    assert (await flow.apply(plan)).reason == "stale_plan"


@pytest.mark.asyncio
async def test_registrar_can_disable_old_dns_immediately_after_acceptance() -> None:
    from tests.test_migration import DelayedRegistrar, initial_zones

    target, source, checks = initial_zones()

    class Disabling(DelayedRegistrar):
        async def set_nameservers(self, domain: str, nameservers: tuple[str, ...]) -> None:
            await super().set_nameservers(domain, nameservers)
            source.exists = False

    flow = DomainFlow(
        dns=target,
        checks=checks,
        source_dns=source,
        registrar=Disabling(checks, target),
        clock=Time(),
    )
    from domainflow import MigrateRequest

    plan = await flow.plan(MigrateRequest(domain=NEW))
    op = await flow.advance(await flow.start(plan.confirm(*plan.confirmations)))
    assert op.status == "waiting" and op.reason == "delegation_pending"
    assert target.log.count("delegate") == 1


@pytest.mark.asyncio
async def test_noop_policy_change_requires_review() -> None:
    dns = Memory(NEW, A.model_copy(update={"name": NEW}))
    flow = DomainFlow(dns=dns, checks=Probe())
    result = await flow.connect(NEW, target=IP, proxied=True)
    assert result.reason == "confirmation_required"
    op = result.operation
    assert (await flow.run(op.confirm(*op.plan.confirmations))).status == "succeeded"
    assert not dns.log


@pytest.mark.asyncio
async def test_retry_deadline_precedes_rate_limit_without_losing_success() -> None:
    class Web(Probe):
        async def http(self, name: str) -> bool:
            if len(self.log) == 1:
                self.log.append("limited")
                raise DomainFlowError("rate_limit", retryable=True, retry_after=120)
            return await super().http(name)

    clock = Time()
    checks = Web()
    flow = DomainFlow(
        dns=Memory(), checks=checks, clock=clock, timing=Timing(retry=5, step=10, operation=15)
    )
    result = await flow.connect(NEW, target=IP, verify_http=True)
    assert result.reason == "timeout" and clock.elapsed == 5
    assert checks.log == [NEW, "limited"]
    assert result.sites[0].passed == ("dns",)
    op = flow.resume(result.operation)
    assert (await flow.advance(op, force=True)).status == "waiting"
    assert checks.log == [NEW, "limited"]
    clock.elapsed = 120
    assert (await flow.run(op)).status == "succeeded"
    assert checks.log == [NEW, "limited", "http:" + NEW]


@pytest.mark.asyncio
async def test_post_creation_imported_fallback_still_requires_approval() -> None:
    dns = Memory(NEW, A.model_copy(update={"name": NEW}))
    dns.exists = False
    flow = DomainFlow(dns=dns, checks=Probe())
    res = await flow.connect(NEW, target=IP, proxied=True)
    assert res.reason == "confirmation_required"
    saved = Operation.model_validate_json(res.operation.model_dump_json())
    assert (await flow.run(saved.confirm(*saved.plan.confirmations))).status == "succeeded"
    assert dns.log == ["create"]


@pytest.mark.asyncio
@pytest.mark.parametrize("alias", [False, True])
async def test_same_zone_copy_and_cleanup_rebase_only_own_writes(alias: bool) -> None:
    original = A.model_copy(update={"name": "v1.old.test"})
    sibling = A.model_copy(update={"name": "www.v1.old.test"})
    if alias:
        sibling = Record(name="www.v1.old.test", type="CNAME", content=original.name)
    dns = Memory(OLD, original, sibling)
    flow = DomainFlow(dns=dns, checks=Probe(), clock=Time())
    plan = await flow.plan(
        ReplaceRequest(
            old="v1.old.test", new="v2.old.test", hosts=("@", "www"), keep_old_records=False
        )
    )
    result = await flow.apply(plan.confirm(*plan.confirmations))
    assert result.status == "succeeded" and result.cleanup == "succeeded"
    assert dns.log == ["write", "write", "delete", "delete"]
    assert {r.name for r in dns.snapshot.records} == {"v2.old.test", "www.v2.old.test"}


@pytest.mark.asyncio
async def test_stale_plan_includes_current_records() -> None:
    dns = Memory()
    flow = DomainFlow(dns=dns, checks=Probe())
    plan = await flow.plan(ConnectRequest(new=NEW, target=IP))
    dns.snapshot = dns.snapshot.model_copy(
        update={"records": (Record(name=NEW, type="A", content="192.0.2.54"),)}
    )
    result = await flow.apply(plan)
    assert result.reason == "stale_plan"
    assert result.operation.observed == dns.snapshot and not dns.log


@pytest.mark.asyncio
async def test_explicit_record_overrides_in_group_keep_alias_mapping() -> None:
    alias = Record(name="www.old.test", type="CNAME", content=OLD)
    dns = Memory()
    flow = DomainFlow(dns=dns, old_dns=Memory(OLD, A, alias), checks=Probe())
    explicit = Record(name=NEW, type="AAAA", content="2001:db8::11")
    res = await flow.replace(old=OLD, new=NEW, hosts=("@", "www"), target=(explicit,))
    assert res.status == "succeeded"
    assert set(dns.snapshot.records) == {
        explicit,
        Record(name="www.new.test", type="CNAME", content=NEW),
    }
