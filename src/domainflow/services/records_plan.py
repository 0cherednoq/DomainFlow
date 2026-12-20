"""Compute record plans from complete provider snapshots, without I/O."""

from collections import Counter, defaultdict
from collections.abc import Iterable
from dataclasses import dataclass, field
from hashlib import sha256

from domainflow.models import (
    Access,
    Capabilities,
    Change,
    ChangeSet,
    DomainFlowError,
    HostMapping,
    Record,
    Snapshot,
    Zone,
    within,
)

SITES = frozenset({"A", "AAAA", "CNAME"})


def same_zone(left: Zone, right: Zone) -> bool:
    return (left.provider, left.account_id, left.id, left.name) == (
        right.provider,
        right.account_id,
        right.id,
        right.name,
    )


def _payload(record: Record) -> Record:
    return record.model_copy(update={"id": None})


def _key(row: Record) -> tuple[str, str, str, int | None]:
    return row.name, row.type, row.content, row.priority


def require_snapshot(snapshot: Snapshot) -> None:
    """A repeated page or ambiguous record identifier is not safe for mutations."""
    if not isinstance(snapshot, Snapshot) or snapshot.complete is not True:
        raise DomainFlowError("incomplete_snapshot", role="dns")
    ids = [r.id for r in snapshot.records if r.id is not None]
    if (
        len(set(ids)) != len(ids)
        or any(not value.strip() for value in ids)
        or len(set(map(_key, snapshot.records))) != len(snapshot.records)
    ):
        raise DomainFlowError("ambiguous_record", resource=snapshot.zone.name)


def matches(actual: Snapshot, expected: Snapshot) -> bool:
    """Allow server-assigned IDs on new rows. Require every previously known ID."""
    identified = Counter(r for r in expected.records if r.id is not None)
    return (
        actual.complete
        and expected.complete
        and same_zone(actual.zone, expected.zone)
        and actual.zone.nameservers == expected.zone.nameservers
        and set(actual.risks) == set(expected.risks)
        and identified <= Counter(actual.records)
        and Counter(map(_payload, actual.records)) == Counter(map(_payload, expected.records))
    )


def apply_local(snapshot: Snapshot, change: Change) -> Snapshot:
    """Predict one write, without manufacturing IDs, ownership or a revision."""
    records = list(snapshot.records)
    if change.before is not None:
        try:
            records.remove(change.before)
        except ValueError as exc:
            raise DomainFlowError("stale_plan", resource=change.before.name) from exc
    if change.after is not None:
        if not within(change.after.name, snapshot.zone.name):
            raise DomainFlowError("outside_zone", resource=change.after.name)
        records.append(change.after)
    return snapshot.model_copy(update={"records": tuple(records)})


def boundary(snapshot: Snapshot, name: str) -> str | None:
    if not within(name, snapshot.zone.name):
        return "outside_zone"
    if any(
        r.type == "NS" and r.name != snapshot.zone.name and within(name, r.name)
        for r in snapshot.records
    ):
        return "delegated_subzone"
    return None


def _require_source(snapshot: Snapshot) -> None:
    require_snapshot(snapshot)
    if snapshot.risks:
        raise DomainFlowError(snapshot.risks[0], resource=snapshot.zone.name)
    if not snapshot.zone.active:
        raise DomainFlowError("inactive_zone", resource=snapshot.zone.name)


def copy_sites(
    snapshot: Snapshot, mappings: tuple[HostMapping, ...], *, provided: set[str] | None = None
) -> tuple[Record, ...]:
    """Copy only selected routing data. A CNAME target must match a complete pair."""
    _require_source(snapshot)
    targets = defaultdict[str, set[str]](set)
    for pair in mappings:
        targets[pair.old].add(pair.new)
    copied = []
    for pair in mappings:
        if provided and pair.new in provided:
            continue
        if reason := boundary(snapshot, pair.old):
            raise DomainFlowError(reason, resource=pair.old)
        source = [r for r in snapshot.records if r.name == pair.old and r.type in SITES]
        if pair.required and not source:
            raise DomainFlowError("missing_target", resource=pair.old)
        for record in source:
            value = record.content
            if record.type == "CNAME" and value in targets:
                if len(targets[value]) != 1:
                    raise DomainFlowError("ambiguous_target", resource=value)
                value = next(iter(targets[value]))
            copied.append(
                record.model_copy(
                    update={"id": None, "name": pair.new, "content": value, "comment": None}
                )
            )
    return tuple(copied)


def references(record: Record, name: str) -> bool:
    if record.type in {"MX", "CNAME", "NS", "PTR", "DNAME"}:
        return record.content.removesuffix(".").lower() == name
    if record.type in {"SRV", "SVCB", "HTTPS"}:
        return any(part.lower().removesuffix(".") == name for part in record.content.split())
    return False


def _wildcard(snapshot: Snapshot, name: str) -> bool:
    return any(
        r.name.startswith("*.") and r.name != name and name.endswith(r.name[1:])
        for r in snapshot.records
    )


def _rr_changes(current: list[Record], wanted: list[Record]) -> list[Change]:
    """Bind settings changes to their own record before replacing other values."""
    remaining = {_key(row): row for row in current}
    missing: list[Record] = []
    changes: list[Change] = []
    for row in sorted(wanted, key=Record.model_dump_json):
        matched = remaining.pop(_key(row), None)
        if matched is None:
            missing.append(row)
        elif _payload(matched) != row:
            after = row.model_copy(update={"id": matched.id})
            changes.append(Change(before=matched, after=after))
    unmatched = iter(sorted(remaining.values(), key=Record.model_dump_json))
    for row in missing:
        before = next(unmatched, None)
        after = row.model_copy(update={"id": before.id}) if before else row
        changes.append(Change(before=before, after=after))
    changes.extend(Change(before=r) for r in unmatched)
    return changes


def _incompatible(current: list[Record], wanted: list[Record]) -> bool:
    types = {r.type for r in current + wanted}
    return "CNAME" in types and (len(types) > 1 or sum(r.type == "CNAME" for r in wanted) > 1)


def _cycle(name: str, aliases: dict[str, str]) -> bool:
    seen = set()
    while name in aliases:
        if name in seen:
            return True
        seen.add(name)
        name = aliases[name]
    return False


@dataclass
class _Plan:
    snapshot: Snapshot
    owned: Snapshot | None
    preserve: bool = False
    changes: list[Change] = field(default_factory=list)
    blockers: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    confirmations: list[str] = field(default_factory=list)
    imported: set[Record] = field(default_factory=set)

    def __post_init__(self) -> None:
        try:
            require_snapshot(self.snapshot)
        except DomainFlowError as exc:
            self.blockers.append(exc.code)
        self.blockers.extend(self.snapshot.risks)

    def result(self) -> ChangeSet:
        if self.changes and self.snapshot.zone.access == Access.DENIED:
            self.blockers.append("access_denied")
        if self.changes and self.snapshot.zone.access == Access.UNKNOWN:
            self.warnings.append("access_unknown")
        return ChangeSet(
            snapshot=self.snapshot,
            changes=tuple(self.changes),
            warnings=tuple(dict.fromkeys(self.warnings)),
            blockers=tuple(dict.fromkeys(self.blockers)),
            confirmations=tuple(self.confirmations),
        )

    def owns(self, record: Record) -> bool:
        return (
            self.owned is not None
            and self.owned.complete
            and not self.owned.risks
            and same_zone(self.owned.zone, self.snapshot.zone)
            and self.owned.zone.nameservers == self.snapshot.zone.nameservers
            and self.owned.revision == self.snapshot.revision
            and self.owned.zone.revision == self.snapshot.zone.revision
            and record in self.owned.records
        )

    def check_import(self, desired: tuple[Record, ...]) -> None:
        """Do not let a receiving zone silently supply a missing internal route."""
        self.imported = set(map(_payload, desired))
        routes = {r.name for r in desired if r.type in SITES}
        targets = {r.content for r in desired if r.type in {"MX", "CNAME"}}
        for name in sorted(targets - routes):
            if not within(name, self.snapshot.zone.name):
                continue
            if boundary(self.snapshot, name) or any(
                r.type in SITES
                and (r.name == name or (r.name.startswith("*.") and name.endswith(r.name[1:])))
                and _payload(r) not in self.imported
                for r in self.snapshot.records
            ):
                self.blockers.append(f"shared_record:{name}")

    def confirm(self, action: str, name: str, changes: list[Change]) -> None:
        # Include the account, revisions and all dependencies in the approval.
        canonical = self.snapshot.model_copy(
            update={"records": tuple(sorted(self.snapshot.records, key=Record.model_dump_json))}
        )
        material = ChangeSet(snapshot=canonical, changes=tuple(changes))
        digest = sha256(material.model_dump_json().encode()).hexdigest()
        self.confirmations.append(f"{action}:{name}:{digest}")

    def settings(self, r: Record, caps: Capabilities) -> Record:
        if r.type not in caps.record_types or r.type in {"NS", "SOA"}:
            self.blockers.append(f"unsupported_type:{r.name}:{r.type}")
        if r.type == "MX" and r.priority is None:
            self.blockers.append(f"missing_priority:{r.name}")
        if r.type == "CNAME" and r.name == self.snapshot.zone.name and not caps.apex_cname:
            self.blockers.append(f"apex_cname:{r.name}")
        proxy = r.proxied and caps.proxy and r.type in SITES
        comment = r.comment if caps.comments else None
        ttl = r.ttl
        if proxy:
            ttl = None
        elif ttl is None or not caps.min_ttl <= ttl <= caps.max_ttl:
            ttl = caps.default_ttl
        differences = self.blockers if self.preserve else self.warnings
        if proxy != r.proxied:
            differences.append(f"proxy_changed:{r.name}")
        if ttl != r.ttl and (r.ttl is not None or self.preserve):
            differences.append(f"ttl_changed:{r.name}")
        if r.comment != comment:
            differences.append(f"comment_changed:{r.name}")
        return r.model_copy(update={"id": None, "proxied": proxy, "comment": comment, "ttl": ttl})

    def rrsets(
        self, name: str, kinds: set[str], current: list[Record], wanted: list[Record]
    ) -> list[Change]:
        changes = []
        for kind in sorted(kinds):
            previous = [r for r in current if r.type == kind]
            requested = [r for r in wanted if r.type == kind]
            if len(set(map(_key, requested))) != len(requested):
                self.blockers.append(f"ambiguous_record:{name}:{kind}")
            if len({r.ttl for r in requested}) > 1:
                self.blockers.append(f"mixed_ttl:{name}:{kind}")
            delta = _rr_changes(previous, requested)
            if delta and previous and self.preserve:
                self.blockers.append(f"rrset_conflict:{name}:{kind}")
            if kind not in SITES and any(c.after is None for c in delta):
                self.blockers.append(f"protected_record:{name}:{kind}")
            changes.extend(delta)
        return changes

    def reconcile(self, name: str, rows: list[Record], caps: Capabilities) -> None:
        if reason := boundary(self.snapshot, name):
            self.blockers.append(f"{reason}:{name}")
            return
        start = len(self.warnings)
        wanted = list(dict.fromkeys(self.settings(r, caps) for r in rows))
        current = [
            r for r in self.snapshot.records if r.name == name and r.type not in {"NS", "SOA"}
        ]
        if _incompatible(current, wanted):
            self.blockers.append(f"cname_conflict:{name}")
            return
        kinds = {r.type for r in wanted}
        if kinds & SITES:
            kinds |= SITES
        if len({r.proxied for r in wanted if r.type in SITES}) > 1:
            self.blockers.append(f"mixed_proxy:{name}")
        changes = self.rrsets(name, kinds, current, wanted)
        if changes and _wildcard(self.snapshot, name):
            self.warnings.append(f"wildcard:{name}")
        changed = {r.type for c in changes for r in (c.before, c.after) if r is not None}
        if changed & SITES and any(
            references(r, name) and _payload(r) not in self.imported for r in self.snapshot.records
        ):
            self.blockers.append(f"shared_record:{name}")
        if changed & SITES:
            changed |= SITES
        foreign = any(not self.owns(r) for r in current if r.type in changed)
        if (foreign and not self.preserve) or len(self.warnings) > start:
            self.confirm("replace", name, changes)
        self.changes.extend(changes)


def diff(
    snapshot: Snapshot,
    desired: tuple[Record, ...],
    capabilities: Capabilities,
    *,
    preserve: bool = False,
    owned: Snapshot | None = None,
) -> ChangeSet:
    """Reconcile full site routing sets and individual non-site RRsets by name.

    Preservation imports an existing zone. The caller must verify the source is
    complete and free of service risks before passing its records here.
    """
    plan = _Plan(snapshot, owned, preserve)
    if preserve:
        plan.check_import(desired)
    groups = defaultdict[str, list[Record]](list)
    aliases = {r.name: r.content for r in snapshot.records if r.type == "CNAME"}
    for record in desired:
        if preserve and record.name == snapshot.zone.name and record.type in {"NS", "SOA"}:
            continue
        groups[record.name].append(record)
        if record.type == "CNAME":
            aliases[record.name] = record.content
    for name, rows in sorted(groups.items()):
        if _cycle(name, aliases):
            plan.blockers.append(f"cname_cycle:{name}")
        plan.reconcile(name, rows, capabilities)
    result = plan.result()
    return result.model_copy(update={"preservation": desired}) if preserve else result


def _removable(records: Iterable[Record], candidates: set[Record]) -> list[Record]:
    """Order aliases before targets. A retained consumer protects its entire chain."""
    remaining = set(records)
    ordered: list[Record] = []
    while candidates:
        leaves = {r for r in candidates if not any(references(c, r.name) for c in remaining)}
        if not leaves:
            break
        ordered.extend(sorted(leaves, key=Record.model_dump_json))
        remaining -= leaves
        candidates -= leaves
    return ordered


def cleanup_diff(
    snapshot: Snapshot,
    names: tuple[str, ...],
    *,
    owned: Snapshot | None = None,
    selected: tuple[Record, ...] | None = None,
) -> ChangeSet:
    """Only delete exact routing records. Recheck live consumers before execution."""
    plan = _Plan(snapshot, owned)
    candidates = set[Record]()
    for name in dict.fromkeys(names):
        if reason := boundary(snapshot, name):
            plan.blockers.append(f"{reason}:{name}")
        elif name.startswith("*."):
            plan.blockers.append(f"wildcard_owner:{name}")
        else:
            candidates.update(
                r
                for r in snapshot.records
                if r.name == name and r.type in SITES and (selected is None or r in selected)
            )
    groups = defaultdict[str, list[Change]](list)
    for record in _removable(snapshot.records, candidates):
        groups[record.name].append(Change(before=record))
    for name in sorted({r.name for r in candidates}):
        plan.blockers.append(f"shared_record:{name}")
    for name, changes in groups.items():
        wildcard = _wildcard(snapshot, name)
        if wildcard:
            plan.warnings.append(f"wildcard:{name}")
        if wildcard or any(c.before and not plan.owns(c.before) for c in changes):
            plan.confirm("cleanup", name, changes)
        plan.changes.extend(changes)
    return plan.result()
