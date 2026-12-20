"""DNS record operations and plans."""

from collections import Counter

from domainflow.models import (
    Access,
    Change,
    ChangeSet,
    Delegation,
    DomainFlowError,
    Record,
    Snapshot,
    Zone,
)
from domainflow.ports import DNS, RecordWriter, Verification

from .records_plan import (
    SITES,
    apply_local,
    boundary,
    cleanup_diff,
    copy_sites,
    diff,
    matches,
    require_snapshot,
    same_zone,
)

__all__ = ["Records", "apply_local", "cleanup_diff", "copy_sites", "diff", "matches"]


def _targets(snapshot: Snapshot, changes: tuple[Change, ...]) -> tuple[Record, ...]:
    touched = {(r.name, r.type) for c in changes for r in (c.before, c.after) if r is not None}
    sites = {name for name, kind in touched if kind in SITES}
    return tuple(
        r
        for r in snapshot.records
        if (r.name, r.type) in touched or (r.name in sites and r.type in SITES)
    )


def _check_before(current: Snapshot, expected: Snapshot) -> None:
    if current.zone.access == Access.DENIED:
        raise DomainFlowError("access_denied", resource=current.zone.name)
    if (
        not matches(current, expected)
        or Counter(current.records) != Counter(expected.records)
        or current.zone.active != expected.zone.active
        or current.revision != expected.revision
        or current.zone.revision != expected.zone.revision
        or current.zone.access != expected.zone.access
    ):
        raise DomainFlowError("stale_plan", resource=current.zone.name)


class Records:
    """Read, plan and reconcile DNS data with an injected connection.

    Pass only records with independent ownership evidence in the owned snapshot.
    A read from the provider by itself cannot establish ownership.
    """

    def __init__(self, dns: DNS | None, checks: Verification | None = None) -> None:
        self._dns = dns
        self._checks = checks

    @property
    def dns(self) -> DNS:
        if self._dns is None:
            raise DomainFlowError("dns_required", role="dns")
        return self._dns

    async def snapshot(self, zone: Zone) -> Snapshot:
        if (zone.provider, zone.account_id) != (self.dns.provider, self.dns.account_id):
            raise DomainFlowError("stale_plan", resource=zone.name)
        try:
            value = await self.dns.read_zone(zone)
        except OSError:
            raise DomainFlowError(
                "network_error", role="dns", resource=zone.name, retryable=True
            ) from None
        require_snapshot(value)
        if not same_zone(value.zone, zone):
            raise DomainFlowError("stale_plan", resource=zone.name)
        return value

    async def list(self, zone: Zone) -> tuple[Record, ...]:
        return (await self.snapshot(zone)).records

    async def find(self, zone: Zone, name: str, kind: str | None = None) -> tuple[Record, ...]:
        name = name.lower().removesuffix(".")
        return tuple(
            r
            for r in await self.list(zone)
            if r.name == name and (kind is None or r.type == kind.upper())
        )

    async def discover(self, zone: Zone) -> tuple[Record, ...]:
        """Return explicit site candidates for review. No wildcard expansion."""
        snapshot = await self.snapshot(zone)
        return tuple(
            r
            for r in snapshot.records
            if r.type in SITES and not r.name.startswith("*.") and not boundary(snapshot, r.name)
        )

    def diff(
        self,
        snapshot: Snapshot,
        desired: tuple[Record, ...],
        *,
        preserve: bool = False,
        owned: Snapshot | None = None,
    ) -> ChangeSet:
        return diff(snapshot, desired, self.dns.capabilities, preserve=preserve, owned=owned)

    cleanup_diff = staticmethod(cleanup_diff)

    def _review(self, plan: ChangeSet, target: Snapshot, owned: Snapshot | None) -> ChangeSet:
        """Check serialized changes independently of caller-supplied approval fields."""
        if plan.preservation is not None:
            review = self.diff(plan.snapshot, plan.preservation, preserve=True)
            if review.changes != plan.changes:
                raise DomainFlowError("stale_plan", resource=target.zone.name)
            return review
        removed = tuple(c.before for c in plan.changes if c.before and c.after is None)
        replacing = any(token.startswith("replace:") for token in plan.confirmations)
        if len(removed) == len(plan.changes) and not replacing:
            cleanup = cleanup_diff(
                plan.snapshot, tuple(r.name for r in removed), owned=owned, selected=removed
            )
            if cleanup.changes == plan.changes:
                return cleanup
        records = _targets(target, plan.changes)
        reviewed = self.diff(plan.snapshot, records, owned=owned)
        if reviewed.changes == plan.changes:
            return reviewed
        raise DomainFlowError("stale_plan", resource=target.zone.name)

    async def _readback(self, zone: Zone) -> Snapshot:
        try:
            return await self.snapshot(zone)
        except (DomainFlowError, OSError):
            raise DomainFlowError(
                "unverified_change", resource=zone.name, outcome="unknown"
            ) from None

    async def _write(self, current: Snapshot, change: Change) -> Snapshot:
        dns = self.dns
        if not isinstance(dns, RecordWriter):
            raise DomainFlowError("unsupported", role="dns")
        expected = apply_local(current, change)
        try:
            await dns.apply_change(current, change)
        except (DomainFlowError, OSError) as exc:
            if isinstance(exc, DomainFlowError) and exc.outcome == "not_applied":
                raise
            actual = await self._readback(current.zone)
            if matches(actual, expected):
                return actual
            if isinstance(exc, OSError):
                raise DomainFlowError("network_error", outcome="unknown") from None
            raise
        actual = await self._readback(current.zone)
        if not matches(actual, expected):
            raise DomainFlowError(
                "unverified_change", resource=current.zone.name, outcome="unknown"
            )
        return actual

    async def apply(
        self, plan: ChangeSet, *, confirmations: tuple[str, ...] = (), owned: Snapshot | None = None
    ) -> Snapshot:
        """Revalidate each mutation. A lost response never triggers a blind retry."""
        return await self._apply(plan, confirmations, owned)

    async def _apply(
        self,
        plan: ChangeSet,
        confirmations: tuple[str, ...],
        owned: Snapshot | None,
        *,
        cleanup_checks: Verification | None = None,
    ) -> Snapshot:
        if plan.blockers:
            raise DomainFlowError(plan.blockers[0], resource=plan.snapshot.zone.name)
        target = plan.snapshot
        for change in plan.changes:
            target = apply_local(target, change)
        current = await self.snapshot(plan.snapshot.zone)
        if matches(current, target):
            if not plan.changes and set(plan.confirmations) - set(confirmations):
                raise DomainFlowError("confirmation_required", resource=current.zone.name)
            return current
        _check_before(current, plan.snapshot)
        review = self._review(plan, target, owned)
        if review.blockers:
            raise DomainFlowError(review.blockers[0], resource=current.zone.name)
        if (set(plan.confirmations) | set(review.confirmations)) - set(confirmations):
            raise DomainFlowError("confirmation_required", resource=current.zone.name)
        return await self._commit(current, plan, cleanup_checks)

    async def _commit(
        self, current: Snapshot, plan: ChangeSet, cleanup_checks: Verification | None
    ) -> Snapshot:
        capabilities = self.dns.capabilities
        for index, change in enumerate(plan.changes):
            try:
                if cleanup_checks is not None:
                    await _authority(cleanup_checks, current.zone)
                fresh = await self.snapshot(current.zone)
                _check_before(fresh, current)
                if (
                    fresh.zone.access != plan.snapshot.zone.access
                    or fresh.zone.active != plan.snapshot.zone.active
                    or self.dns.capabilities != capabilities
                ):
                    raise DomainFlowError("stale_plan", resource=current.zone.name)
                current = await self._write(fresh, change)
            except DomainFlowError as exc:
                if not index or exc.outcome != "not_applied":
                    raise
                raise DomainFlowError(
                    exc.code,
                    provider=exc.provider,
                    role=exc.role,
                    resource=exc.resource,
                    retryable=exc.retryable,
                    retry_after=exc.retry_after,
                    outcome="partial",
                ) from None
        return current

    async def sync(
        self,
        zone: Zone,
        desired: tuple[Record, ...],
        *,
        confirmations: tuple[str, ...] = (),
        owned: Snapshot | None = None,
    ) -> Snapshot:
        plan = self.diff(await self.snapshot(zone), desired, owned=owned)
        return await self.apply(plan, confirmations=confirmations, owned=owned)

    async def ensure(
        self,
        zone: Zone,
        record: Record,
        *,
        confirmations: tuple[str, ...] = (),
        owned: Snapshot | None = None,
    ) -> Snapshot:
        return await self.sync(zone, (record,), confirmations=confirmations, owned=owned)

    async def create(
        self, zone: Zone, record: Record, *, confirmations: tuple[str, ...] = ()
    ) -> Snapshot:
        snapshot = await self.snapshot(zone)
        if any(
            (r.name, r.type, r.content, r.priority)
            == (record.name, record.type, record.content, record.priority)
            for r in snapshot.records
        ):
            raise DomainFlowError("already_exists", resource=record.name)
        others = _targets(snapshot, (Change(after=record),))
        plan = self.diff(snapshot, (*others, record))
        return await self.apply(plan, confirmations=confirmations)

    async def update(
        self,
        zone: Zone,
        before: Record,
        after: Record,
        *,
        confirmations: tuple[str, ...] = (),
        owned: Snapshot | None = None,
    ) -> Snapshot:
        snapshot = await self.snapshot(zone)
        if before not in snapshot.records or (before.name, before.type) != (after.name, after.type):
            raise DomainFlowError("stale_plan", resource=before.name)
        change = Change(before=before, after=after)
        desired = _targets(apply_local(snapshot, change), (change,))
        plan = self.diff(snapshot, desired, owned=owned)
        return await self.apply(plan, confirmations=confirmations, owned=owned)

    async def delete(
        self,
        zone: Zone,
        record: Record,
        *,
        confirmations: tuple[str, ...] = (),
        owned: Snapshot | None = None,
    ) -> Snapshot:
        if record.type not in SITES:
            raise DomainFlowError("protected_record", resource=record.name)
        snapshot = await self.snapshot(zone)
        if record not in snapshot.records:
            raise DomainFlowError("stale_plan", resource=record.name)
        plan = cleanup_diff(snapshot, (record.name,), selected=(record,), owned=owned)
        return await self.apply(plan, confirmations=confirmations, owned=owned)

    async def cleanup(
        self,
        zone: Zone,
        names: tuple[str, ...],
        *,
        confirmations: tuple[str, ...] = (),
        owned: Snapshot | None = None,
    ) -> Snapshot:
        """Remove approved routes and verify absence, including wildcard answers."""
        plan = cleanup_diff(await self.snapshot(zone), names, owned=owned)
        if plan.blockers or not names or (not plan.changes and self._checks is None):
            return await self.apply(plan, confirmations=confirmations, owned=owned)
        if self._checks is None:
            raise DomainFlowError("checks_required", role="verification")
        authority = plan.snapshot.zone
        if not authority.active:
            raise DomainFlowError("inactive_zone", resource=authority.name)
        if not authority.nameservers:
            raise DomainFlowError("invalid_nameservers", resource=authority.name)
        result = await self._apply(plan, confirmations, owned, cleanup_checks=self._checks)
        # On a retry the provider may have no rows left while a wildcard still answers.
        for name in dict.fromkeys(names):
            try:
                await _authority(self._checks, result.zone)
                absent = await self._checks.dns(name, (), result.zone.nameservers)
            except (DomainFlowError, OSError):
                absent = False
            if absent is not True:
                raise DomainFlowError(
                    "cleanup_pending", resource=name, role="verification", outcome="applied"
                )
        return result


async def _authority(checks: Verification, zone: Zone) -> None:
    try:
        parent = await checks.delegation(zone.name)
    except OSError:
        raise DomainFlowError("network_error", role="verification", retryable=True) from None
    if (
        not isinstance(parent, Delegation)
        or not zone.active
        or parent.source != "parent"
        or parent.registered is False
        or parent.nameservers != zone.nameservers
    ):
        raise DomainFlowError("stale_plan", resource=zone.name)
