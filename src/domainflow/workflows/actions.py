"""Reconcile each side effect against fresh observations, including on recovery."""

from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field

from domainflow.models import ChangeSet, DomainFlowError, Snapshot
from domainflow.models.operation import Operation, Plan, Step
from domainflow.models.requests import DisconnectRequest, ReplaceRequest, Sites
from domainflow.ports import Activator, Delegator, RecordWriter, ZoneCreator
from domainflow.services.records import apply_local, cleanup_diff, matches
from domainflow.services.records_plan import references, same_zone

from .planning import plan
from .resources import Context, DelegationService, VerificationService, Zones, allowed, require


@dataclass
class Decision:
    write: Callable[[], Awaitable[object]] | None = None
    updates: dict[str, object] = field(default_factory=dict)
    wait: str | None = None
    ns: tuple[str, ...] = ()


def _confirmed(p: Plan, tokens: tuple[str, ...]) -> None:
    if set(tokens) - set(p.approved):
        raise DomainFlowError("confirmation_required")


class DriftError(DomainFlowError):
    def __init__(self, actual: Snapshot) -> None:
        super().__init__("stale_plan", resource=actual.zone.name, provider=actual.zone.provider)
        self.observed = actual


def _same(actual: Snapshot, expected: Snapshot) -> None:
    if not matches(actual, expected) or (
        actual.revision,
        actual.zone.revision,
        actual.zone.access,
    ) != (expected.revision, expected.zone.revision, expected.zone.access):
        raise DriftError(actual)


async def _live(ctx: Context, op: Operation, *, active: bool = True) -> Snapshot:
    current = require(op.current)
    live = await Zones(ctx, ctx.dns).read(op.plan.domain)
    _same(live, current)
    if active and (
        not live.zone.active
        or not await DelegationService(ctx).verify(live.zone.name, live.zone.nameservers)
    ):
        raise DomainFlowError("stale_plan")
    return live


async def _create(ctx: Context, op: Operation) -> Decision:
    p = op.plan
    dns = require(ctx.dns)
    zone = await Zones(ctx, dns).find(p.domain)
    if zone:
        fresh = await plan(ctx, p.request)
        if fresh.zone is None:
            raise DomainFlowError(fresh.blockers[0] if fresh.blockers else "stale_plan")
        # Retain the history of the original creation across the new planning boundary.
        inspect = fresh.steps[0]
        refreshed = inspect.model_copy(
            update={"id": inspect.id + ":created", "dependencies": (op.steps[-1].id,)}
        )
        tail = (
            refreshed,
            *(
                s.model_copy(update={"dependencies": (refreshed.id,)})
                if s.dependencies == (inspect.id,)
                else s
                for s in fresh.steps[1:]
            ),
        )
        steps = (*op.steps, *tail)
        extended = fresh.model_copy(update={"steps": (*p.steps, *tail)}).sealed()
        return Decision(
            updates={"plan": extended, "steps": steps, "current": fresh.target, "old": fresh.old}
        )
    if not isinstance(dns, ZoneCreator) or dns.create_access != p.create_access:
        raise DomainFlowError("stale_plan")
    allowed(dns.create_access)
    if p.registration:
        reg = require(ctx.registrar, "stale_plan")
        if (reg.provider, reg.account_id) != (
            p.registrar_provider,
            p.registrar_account,
        ) or await DelegationService(ctx).get(p.domain) != p.registration:
            raise DomainFlowError("stale_plan")
    if await DelegationService(ctx).inspect(p.domain) != p.parent:
        raise DomainFlowError("stale_plan")
    return Decision(write=lambda: dns.create_zone(p.domain))


async def _delegate(ctx: Context, op: Operation) -> Decision:
    p = op.plan
    live = await _live(ctx, op, active=False)
    ns = live.zone.nameservers
    service = DelegationService(ctx)
    parent = await service.inspect(p.domain)
    if parent.source != "parent":
        raise DomainFlowError("delegation_unknown")
    if parent.nameservers == ns:
        return Decision(ns=ns)
    if parent.nameservers != require(p.parent).nameservers or parent.registered is False:
        raise DomainFlowError("stale_plan")
    decision = await _registrar(ctx, p, ns, service) if p.registration else None
    if decision and not decision.write:
        return decision
    if parent.ds is not False:
        raise DomainFlowError("dnssec")
    if p.source:
        source = await Zones(ctx, ctx.source).read(p.domain)
        _same(source, p.source)
        if not source.zone.active:
            raise DomainFlowError("source_mismatch")
    return require(decision, "manual_delegation")


async def _registrar(
    ctx: Context, p: Plan, ns: tuple[str, ...], service: DelegationService
) -> Decision:
    reg = require(ctx.registrar, "manual_delegation")
    if not isinstance(reg, Delegator) or not p.registration:
        raise DomainFlowError("manual_delegation")
    if (reg.provider, reg.account_id) != (p.registrar_provider, p.registrar_account):
        raise DomainFlowError("stale_plan")
    current = await service.get_nameservers(p.domain)
    if current == ns:
        return Decision(ns=ns)
    if current != p.registrar_ns or await service.get(p.domain) != p.registration:
        raise DomainFlowError("stale_plan")
    allowed(p.registration.access)
    _confirmed(p, tuple(t for t in p.confirmations if t.startswith("delegate:")))
    return Decision(write=lambda: reg.set_nameservers(p.domain, ns), ns=current)


def _cleanup(op: Operation, step: Step) -> ChangeSet:
    p = op.plan
    changes = require(p.cleanup, p.cleanup_error or "cleanup_unavailable")
    if changes.blockers:
        raise DomainFlowError(changes.blockers[0])
    if any(s.required and s.group == "site.verify" and s.status != "succeeded" for s in op.steps):
        raise DomainFlowError("not_ready")
    if isinstance(p.request, ReplaceRequest):
        names = {s.name for s in op.steps if s.group == "site.verify" and s.status != "succeeded"}
        if any(pair.old == step.name and pair.new in names for pair in p.request.pairs):
            raise DomainFlowError("optional_not_ready")
    return changes


def _readback(op: Operation, actual: Snapshot, cleanup: bool) -> Decision:
    # Both roles can refer to the same zone. Only advance the other baseline
    # after the whole predicted snapshot, including unrelated rows, matched.
    if op.current and op.old and same_zone(op.current.zone, op.old.zone):
        _same(op.old, op.current)
        return Decision(updates={"old": actual, "current": actual})
    return Decision(updates={"old" if cleanup else "current": actual})


async def _record(ctx: Context, op: Operation, step: Step) -> Decision:
    p = op.plan
    cleanup = step.group == "old.cleanup"
    changes = (
        _cleanup(op, step)
        if cleanup
        else require(p.preserve if step.group == "dns.preserve" else p.publish)
    )
    dns = require(
        (ctx.old if not isinstance(p.request, DisconnectRequest) else ctx.dns)
        if cleanup
        else ctx.dns
    )
    current = require(op.old if cleanup else op.current)
    actual = await Zones(ctx, dns).read(current.zone.name)
    change = require(step.change)
    if change not in changes.changes or (
        change.before and change.before.type not in {"A", "AAAA", "CNAME"}
    ):
        raise DomainFlowError("invalid_change")
    if change.before and not change.before.id and change.before not in current.records:
        candidates = [
            r for r in current.records if r.model_copy(update={"id": None}) == change.before
        ]
        if len(candidates) != 1:
            raise DomainFlowError("stale_plan")
        after = change.after.model_copy(update={"id": candidates[0].id}) if change.after else None
        change = change.model_copy(update={"before": candidates[0], "after": after})
    if matches(actual, apply_local(current, change)):
        return _readback(op, actual, cleanup)
    _same(actual, current)
    _confirmed(p, changes.confirmations)
    allowed(actual.zone.access)
    if cleanup:
        await _safe_cleanup(ctx, op, step, actual)
    else:
        await _safe_publish(ctx, op, step, actual)
    if not isinstance(dns, RecordWriter):
        raise DomainFlowError("unsupported")
    return Decision(write=lambda: dns.apply_change(actual, change))


async def _safe_cleanup(ctx: Context, op: Operation, step: Step, actual: Snapshot) -> None:
    require(ctx.checks, "checks_required")
    if not isinstance(op.plan.request, DisconnectRequest):
        live = await _live(ctx, op)
        if any(references(r, step.name) for r in live.records):
            raise DomainFlowError("shared_record")
    if not actual.zone.active or not await DelegationService(ctx).verify(
        actual.zone.name, actual.zone.nameservers
    ):
        raise DomainFlowError("stale_plan")
    before = require(require(step.change).before)
    review = cleanup_diff(actual, (step.name,), selected=(before,))
    if review.blockers or step.change not in review.changes:
        raise DomainFlowError("shared_record")


async def _safe_publish(ctx: Context, op: Operation, step: Step, actual: Snapshot) -> None:
    p = op.plan
    parent = await DelegationService(ctx).inspect(p.domain)
    if parent.source != "parent" or parent.registered is False:
        raise DomainFlowError("stale_plan")
    if parent.nameservers != actual.zone.nameservers and (
        parent.nameservers != require(p.parent).nameservers
        or any(s.group == "delegation.wait" and s.status == "succeeded" for s in op.steps)
    ):
        raise DomainFlowError("stale_plan")
    if not actual.zone.active and require(op.current).zone.active:
        raise DomainFlowError("stale_plan")
    if p.source and step.group == "dns.preserve":
        _same(await Zones(ctx, ctx.source).read(p.domain), p.source)
    if (
        p.old
        and isinstance(p.request, ReplaceRequest)
        and (p.request.target is None or isinstance(p.request.target, tuple))
    ):
        _same(await Zones(ctx, ctx.old).read(p.old.zone.name), require(op.old))


async def _activation(ctx: Context, op: Operation, step: Step) -> Decision:
    live = await _live(ctx, op, active=False)
    if not await DelegationService(ctx).verify(live.zone.name, live.zone.nameservers):
        raise DomainFlowError("stale_plan")
    if live.zone.active:
        return Decision(updates={"current": live})
    if step.group == "dns.wait_active":
        return Decision(wait="activation_pending")
    dns = require(ctx.dns)
    if not isinstance(dns, Activator) or op.outcome is not None:
        return Decision()
    allowed(live.zone.access)
    return Decision(write=lambda: dns.request_activation(live.zone))


async def check_site(ctx: Context, op: Operation, step: Step, passed: list[str]) -> None:
    req = op.plan.request
    if not isinstance(req, Sites):
        raise DomainFlowError("invalid_request")
    checks = VerificationService(ctx)
    expected = tuple(r for r in op.plan.desired if r.name == step.name)
    if not expected:
        raise DomainFlowError("missing_target")
    if (
        req.verify_dns
        and "dns" not in passed
        and await checks.dns(step.name, expected, require(op.current).zone.nameservers)
    ):
        passed.append("dns")
    if req.verify_http and "http" not in passed and await checks.http(step.name):
        passed.append("http")
    if req.verify_https and "https" not in passed and await checks.https(step.name):
        passed.append("https")


async def reconcile(ctx: Context, op: Operation, step: Step) -> Decision:
    p = op.plan
    if p.blockers:
        raise DomainFlowError(p.blockers[0])
    dns = require(ctx.dns)
    if (p.provider, p.account_id) != (dns.provider, dns.account_id):
        raise DomainFlowError("stale_plan")
    if step.group == "domain.inspect":
        if p.publish and not p.publish.changes:
            _confirmed(p, p.publish.confirmations)
        if p.target and not any(s.change for s in p.steps):
            await _live(ctx, op, active=len(p.steps) == 1)
        return Decision()
    return await _dispatch(ctx, op, step)


async def _dispatch(ctx: Context, op: Operation, step: Step) -> Decision:
    p = op.plan
    match step.group:
        case "dns.ensure_zone":
            return await _create(ctx, op)
        case "registrar.delegate":
            return await _delegate(ctx, op)
        case "delegation.wait":
            parent = await DelegationService(ctx).inspect(p.domain)
            if parent.source != "parent" or parent.nameservers != step.expected_ns:
                return Decision(wait="delegation_pending", ns=parent.nameservers)
            return Decision(ns=parent.nameservers)
        case "dns.activate" | "dns.wait_active":
            return await _activation(ctx, op, step)
        case "old.verify":
            if not await VerificationService(ctx).dns(
                step.name, (), require(op.old).zone.nameservers
            ):
                return Decision(wait="cleanup_pending")
        case "dns.preserve" | "dns.publish" | "old.cleanup":
            return await _record(ctx, op, step)
    return Decision()
