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
