"""Read-only planning. Keep the old sites and current delegation source separate."""

from dataclasses import dataclass, field
from datetime import datetime, timedelta
from hashlib import sha256

from domainflow.models import (
    Access,
    Change,
    ChangeSet,
    Delegation,
    DomainFlowError,
    Record,
    Snapshot,
    Zone,
    within,
)
from domainflow.models.operation import Phase, Plan, Step
from domainflow.models.requests import (
    DisconnectRequest,
    MigrateRequest,
    ReplaceRequest,
    Request,
    Sites,
    Target,
    expand,
)
from domainflow.ports import Activator, Delegator, ZoneCreator
from domainflow.services.records import apply_local, cleanup_diff, copy_sites, diff
from domainflow.services.records_plan import SITES, references, same_zone

from .resources import Context, DelegationService, Zones, allowed, require


def _desired(req: Sites, old: Snapshot | None) -> tuple[Record, ...]:
    target = req.target
    records: list[Record] = []
    if isinstance(target, tuple):
        records.extend(target)
    elif target is not None:
        value = target if isinstance(target, Target) else Target(content=str(target))
        records.extend(
            Record(name=name, type=require(value.type), content=value.content)
            for name in req.destinations
        )
    provided = {r.name for r in records}
    if isinstance(req, ReplaceRequest) and len(provided) < len(req.pairs):
        records.extend(copy_sites(require(old, "missing_target"), req.pairs, provided=provided))
    elif len(provided) < len(req.destinations):
        raise DomainFlowError("missing_target")
    return tuple(
        r.model_copy(
            update={
                "ttl": req.ttl if req.ttl is not None else r.ttl,
                "proxied": req.proxied if req.proxied is not None else r.proxied,
            }
        )
        for r in records
    )


def copies_sites(req: Sites) -> bool:
    return isinstance(req, ReplaceRequest) and (
        req.target is None
        or (
            isinstance(req.target, tuple)
            and not set(req.destinations) <= {r.name for r in req.target}
        )
    )


async def _sites(ctx: Context, p: Plan, req: Sites) -> Plan:
    old = None
    cleanup = None
    error = None
    not_before = None
    if isinstance(req, ReplaceRequest):
        if copies_sites(req) or not req.keep_old_records:
            try:
                old = await Zones(ctx, ctx.old).read(req.old)
            except DomainFlowError as exc:
                if copies_sites(req):
                    raise
                error = exc.code
                if exc.retry_after:
                    not_before = ctx.clock.now() + timedelta(seconds=exc.retry_after)
        if (
            old
            and copies_sites(req)
            and not await DelegationService(ctx).verify(old.zone.name, old.zone.nameservers)
        ):
            raise DomainFlowError("source_mismatch")
        if old and not req.keep_old_records:
            cleanup = cleanup_diff(old, tuple(pair.old for pair in req.pairs))
    wanted = _desired(req, old)
    warnings = tuple(
        f"old_dependency:{r.content}"
        for r in wanted
        if isinstance(req, ReplaceRequest) and r.type == "CNAME" and within(r.content, req.old)
    )
    return p.model_copy(
        update={
            "desired": wanted,
            "old": old,
            "cleanup": cleanup,
            "cleanup_error": error,
            "cleanup_not_before": not_before,
            "warnings": warnings,
        }
    )


async def _transfer(ctx: Context, p: Plan) -> Plan:
    parent = require(p.parent)
    zone = require(p.zone)
    target = require(p.target)
    dns = require(ctx.dns)
    source = None
    preserve = None
    if parent.nameservers:
        source = await Zones(ctx, require(ctx.source, "source_required")).read(p.domain)
        if (
            source.zone.name != p.domain
            or not source.zone.active
            or source.zone.nameservers != parent.nameservers
        ):
            raise DomainFlowError("source_mismatch")
        if source.risks:
            raise DomainFlowError(source.risks[0])
        preserve = diff(target, source.records, dns.capabilities, preserve=True)
    reg = ctx.registrar
    if not dns.capabilities.min_ns <= len(zone.nameservers) <= dns.capabilities.max_ns:
        raise DomainFlowError("invalid_nameservers")
    warnings = list(p.warnings)
    if reg and reg.provider.lower() == "namecheap":
        warnings.extend(("email_forwarding", "url_forwarding", "dynamic_dns"))
    registration = None
    before: tuple[str, ...] = ()
    if reg and isinstance(reg, Delegator):
        service = DelegationService(ctx)
        registration = await service.get(p.domain)
        before = await service.get_nameservers(p.domain)
        if before != zone.nameservers:
            allowed(registration.access)
            if registration.access == Access.UNKNOWN:
                warnings.append("registrar_access_unknown")
    return p.model_copy(
        update={
            "source": source,
            "preserve": preserve,
            "registration": registration,
            "registrar_ns": before,
            "registrar_provider": reg.provider if reg else None,
            "registrar_account": reg.account_id if reg else None,
            "warnings": tuple(warnings),
        }
    )


def predicted(changes: ChangeSet) -> Snapshot:
    current = changes.snapshot
    for change in changes.changes:
        current = apply_local(current, change)
    return current


async def _creation(ctx: Context, p: Plan) -> Plan:
    dns = require(ctx.dns)
    if not isinstance(dns, ZoneCreator) or not dns.account_id:
        raise DomainFlowError("zone_creation_unavailable")
    allowed(dns.create_access)
    reg = ctx.registrar
    if reg:
        registration = await DelegationService(ctx).get(p.domain)
        p = p.model_copy(
            update={
                "registration": registration,
                "registrar_provider": reg.provider,
                "registrar_account": reg.account_id,
            }
        )
    warnings = (*p.warnings, "refresh_after_creation")
    if dns.create_access == Access.UNKNOWN:
        warnings += ("access_unknown",)
    return p.model_copy(update={"warnings": warnings})


async def _parent(ctx: Context, domain: str) -> Delegation:
    service = DelegationService(ctx)
    parent = await service.inspect(domain)
    if parent.registered is False:
        raise DomainFlowError("unregistered")
    if parent.source != "parent":
        raise DomainFlowError("delegation_unknown")
    if not parent.nameservers and parent.registered is None:
        if ctx.registrar is None:
            raise DomainFlowError("delegation_unknown")
        await service.get(domain)
    return parent


async def _prepare(ctx: Context, p: Plan, previous: Plan | None) -> Plan:
    dns = require(ctx.dns)
    zones = Zones(ctx, dns)
    req = p.request
    if isinstance(req, DisconnectRequest):
        old = await zones.read(req.domain)
        cleanup = cleanup_diff(old, expand(req.domain, req.hosts))
        return p.model_copy(update={"old": old, "cleanup": cleanup, "zone": old.zone})
    if isinstance(req, Sites):
        p = (
            await _sites(ctx, p, req)
            if previous is None
            else p.model_copy(
                update={
                    "desired": previous.desired,
                    "old": previous.old,
                    "cleanup": previous.cleanup,
                    "cleanup_error": previous.cleanup_error,
                    "cleanup_not_before": previous.cleanup_not_before,
                    "warnings": tuple(
                        w for w in previous.warnings if w.startswith("old_dependency:")
                    ),
                }
            )
        )
    zone = await zones.covering(p.domain)
    if isinstance(req, MigrateRequest) and zone and zone.name != p.domain:
        raise DomainFlowError("wrong_zone")
    domain = zone.name if zone else p.domain
    parent = await _parent(ctx, domain)
    p = p.model_copy(update={"domain": domain, "zone": zone, "parent": parent})
    if not zone:
        return await _creation(ctx, p)
    target = await zones.snapshot(zone)
    p = p.model_copy(update={"target": target})
    if not zone.nameservers:
        raise DomainFlowError("invalid_nameservers")
    if parent.nameservers != zone.nameservers:
        p = await _transfer(ctx, p)
    if isinstance(req, Sites):
        p = _publish(ctx, p, req, target)
    return p


def _retained_dependency(cleanup: ChangeSet, final: Snapshot) -> bool:
    selected = {c.before for c in cleanup.changes if c.before}
    retiring = selected if same_zone(cleanup.snapshot.zone, final.zone) else set()
    return any(
        references(r, old.name) for r in final.records if r not in retiring for old in selected
    )


def _settings(req: Sites, row: Record, base: Snapshot) -> Record:
    """A scalar target only changes the endpoint. Preserve the live RRset policy."""
    if req.target is None or isinstance(req.target, tuple):
        return row
    existing = [r for r in base.records if (r.name, r.type) == (row.name, row.type)]
    if not existing and row.type in {"A", "AAAA"}:
        existing = [r for r in base.records if r.name == row.name and r.type in {"A", "AAAA"}]
    if not existing:
        return row
    if (req.ttl is None and len({r.ttl for r in existing}) > 1) or (
        req.proxied is None and len({r.proxied for r in existing}) > 1
    ):
        raise DomainFlowError("ambiguous_settings", resource=row.name)
    previous = next((r for r in existing if r.content == row.content), existing[0])
    return row.model_copy(
        update={
            "ttl": previous.ttl if req.ttl is None else req.ttl,
            "proxied": previous.proxied if req.proxied is None else req.proxied,
            "comment": previous.comment
            if len(existing) == 1 or row.content == previous.content
            else None,
        }
    )


def _publish(ctx: Context, p: Plan, req: Sites, target: Snapshot) -> Plan:
    dns = require(ctx.dns)
    base = predicted(p.preserve) if p.preserve else target
    desired = tuple(_settings(req, r, base) for r in p.desired)
    publish = diff(base, desired, dns.capabilities)
    final = predicted(publish)
    expected = tuple(
        r
        for r in final.records
        if r.name in req.destinations
        and r.type in SITES
        and any(d.name == r.name for d in p.desired)
    )
    p = p.model_copy(update={"publish": publish, "desired": expected})
    if p.cleanup and _retained_dependency(p.cleanup, final):
        cleanup = p.cleanup.model_copy(update={"blockers": (*p.cleanup.blockers, "shared_record")})
        p = p.model_copy(update={"cleanup": cleanup})
    return p


@dataclass
class Graph:
    created: datetime
    steps: list[Step] = field(default_factory=list)
    dependencies: tuple[str, ...] = ()

    def add(
        self,
        group: Phase,
        name: str,
        *,
        role: str = "dns",
        change: Change | None = None,
        ns: tuple[str, ...] = (),
        required: bool = True,
    ) -> None:
        key = f"{group}:{name}"
        if change:
            key += ":" + sha256(change.model_dump_json().encode()).hexdigest()[:16]
        self.steps.append(
            Step(
                id=key,
                group=group,
                name=name,
                role=role,
                dependencies=self.dependencies,
                created_at=self.created,
                change=change,
                expected_ns=ns,
                required=required,
            )
        )
        self.dependencies = (key,)

    def writes(self, group: Phase, changes: ChangeSet | None) -> None:
        if changes:
            for change in changes.changes:
                self.add(
                    group,
                    require(change.before or change.after).name,
                    change=change,
                    role="old_dns" if group == "old.cleanup" else "dns",
                )

    def sites(self, req: Sites) -> None:
        required = {p.new: p.required for p in req.pairs} if isinstance(req, ReplaceRequest) else {}
        previous = self.dependencies
        start = len(self.steps)
        for name in req.destinations:
            self.dependencies = previous
            self.add("site.verify", name, role="checks", required=required.get(name, True))
        self.dependencies = tuple(s.id for s in self.steps[start:])


def _routing(ctx: Context, g: Graph, p: Plan, zone: Zone) -> Plan:
    req = p.request
    if isinstance(req, DisconnectRequest):
        return p
    changing = require(p.parent).nameservers != zone.nameservers
    early = (
        changing
        and isinstance(req, Sites)
        and req.create_records_before_ns
        and require(ctx.dns).capabilities.early_records
    )
    g.writes("dns.preserve", p.preserve)
    if early:
        g.writes("dns.publish", p.publish)
    if changing:
        if p.registrar_ns != zone.nameservers:
            g.add("registrar.delegate", p.domain, role="registrar", ns=zone.nameservers)
            if p.registration:
                digest = sha256(p.model_dump_json().encode()).hexdigest()
                p = p.model_copy(update={"confirmations": (f"delegate:{p.domain}:{digest}",)})
        g.add("delegation.wait", p.domain, role="checks", ns=zone.nameservers)
    if changing or not zone.active:
        if isinstance(require(ctx.dns), Activator):
            g.add("dns.activate", p.domain)
        g.add("dns.wait_active", p.domain)
    if not early:
        g.writes("dns.publish", p.publish)
    if isinstance(req, Sites):
        g.sites(req)
    return p


def cleanup_names(request: Request) -> tuple[str, ...]:
    if isinstance(request, DisconnectRequest):
        return expand(request.domain, request.hosts)
    if isinstance(request, ReplaceRequest):
        return tuple(dict.fromkeys(pair.old for pair in request.pairs))
    return ()


def graph(ctx: Context, p: Plan) -> Plan:
    g = Graph(p.created_at)
    if p.inspection_error:
        g.add("domain.retry", p.domain)
        return p.model_copy(update={"steps": tuple(g.steps)})
    g.add("domain.inspect", p.domain)
    if p.zone:
        p = _routing(ctx, g, p, p.zone)
    elif not p.blockers:
        g.add("dns.ensure_zone", p.domain)
    if not p.zone:
        return p.model_copy(update={"steps": tuple(g.steps)})
    if p.cleanup_error and isinstance(p.request, ReplaceRequest):
        g.add("old.inspect", p.request.old, role="old_dns")
    _cleanup_steps(g, p)
    return _review(p, g)


def _cleanup_steps(g: Graph, p: Plan) -> None:
    g.writes("old.cleanup", p.cleanup)
    if p.cleanup and not p.cleanup.blockers:
        for name in cleanup_names(p.request):
            g.add("old.verify", name, role="checks")
    if p.cleanup and p.cleanup.blockers:
        g.add("old.cleanup", p.cleanup.snapshot.zone.name, role="old_dns")


def extend_cleanup(ctx: Context, p: Plan, old: Snapshot, target: Snapshot) -> Plan:
    """Add a newly accessible old account only after a fresh review of its records."""
    cleanup = cleanup_diff(old, cleanup_names(p.request))
    if _retained_dependency(cleanup, target):
        cleanup = cleanup.model_copy(update={"blockers": (*cleanup.blockers, "shared_record")})
    extended = p.model_copy(
        update={
            "old": old,
            "cleanup_error": None,
            "cleanup_not_before": None,
            "cleanup": cleanup,
            "warnings": p.warnings + cleanup.warnings,
            "confirmations": p.confirmations + cleanup.confirmations,
        }
    )
    tail = Graph(ctx.clock.now(), dependencies=(p.steps[-1].id,))
    _cleanup_steps(tail, extended)
    return extended.model_copy(update={"steps": (*p.steps, *tail.steps)}).sealed()


def _review(p: Plan, g: Graph) -> Plan:
    warnings = list(p.warnings)
    confirmations = list(p.confirmations)
    blockers = list(p.blockers)
    if (
        p.parent
        and p.zone
        and p.parent.nameservers != p.zone.nameservers
        and p.parent.ds is not False
    ):
        warnings.append("dnssec")
    for changeset in (p.preserve, p.publish, p.cleanup):
        if changeset:
            warnings.extend(changeset.warnings)
            confirmations.extend(changeset.confirmations)
            if changeset is not p.cleanup:
                blockers.extend(changeset.blockers)
    return p.model_copy(
        update={
            "steps": tuple(g.steps),
            "warnings": tuple(warnings),
            "confirmations": tuple(confirmations),
            "blockers": tuple(blockers),
        }
    )


async def plan(ctx: Context, request: Request, *, previous: Plan | None = None) -> Plan:
    domain = request.new if isinstance(request, Sites) else request.domain
    dns = ctx.dns
    initial = Plan(
        request=request,
        domain=domain,
        created_at=ctx.clock.now(),
        provider=dns.provider if dns else "",
        account_id=dns.account_id if dns else "",
        create_access=dns.create_access if dns else Access.UNKNOWN,
        capabilities=dns.capabilities if dns else None,
    )
    try:
        prepared = await _prepare(ctx, initial, previous)
    except DomainFlowError as error:
        if error.retryable:
            failure = error.failure("domain.retry:" + domain)
            prepared = initial.model_copy(
                update={"inspection_error": failure, "blockers": (error.code,)}
            )
        else:
            prepared = initial.model_copy(update={"blockers": (error.code,)})
    return graph(ctx, prepared).sealed()
