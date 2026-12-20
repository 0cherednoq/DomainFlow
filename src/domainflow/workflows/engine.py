"""Cooperative execution. The consumer controls progress past every write intent."""

import asyncio
from collections.abc import AsyncGenerator
from datetime import datetime, timedelta

from domainflow.models import DomainFlowError, Zone
from domainflow.models.operation import Operation, Plan, Result, SiteResult, Status, Step, Timing
from domainflow.models.requests import DisconnectRequest, Sites
from domainflow.services.records_plan import SITES

from .actions import Decision, DriftError, _live, check_site, reconcile
from .planning import cleanup_names
from .resources import Context, call, require

_DONE = {"succeeded", "skipped", "failed"}


def start(ctx: Context, p: Plan, timing: Timing) -> Operation:
    now = ctx.clock.now()
    return Operation(
        version=1,
        plan=p,
        steps=p.steps,
        created_at=now,
        observed_at=now,
        deadline=now + timedelta(seconds=timing.operation),
        timing=timing,
        current=p.target,
        old=p.old,
    )


def _update(ctx: Context, op: Operation, *steps: Step, **values: object) -> Operation:
    now = ctx.clock.now()
    replacements = {s.id: s for s in steps}
    return op.model_copy(
        update={
            "revision": op.revision + 1,
            "observed_at": now,
            "started_at": op.started_at or now,
            "next_run_at": None,
            "status": "running",
            "reason": None,
            "steps": tuple(replacements.get(s.id, s) for s in op.steps),
            **values,
        }
    )


def cancel(ctx: Context, op: Operation) -> Operation:
    if op.completed_at:
        return op
    now = ctx.clock.now()
    halted = [
        s.model_copy(update={"status": "cancelled", "completed_at": now, "next_run_at": None})
        for s in op.steps
        if s.status not in _DONE
    ]
    return _update(ctx, op, *halted, status="cancelled", completed_at=now)


def _begin(step: Step, now: datetime, timing: Timing) -> Step:
    wait = step.wait_ms
    if step.observed_at and step.status in {"waiting", "blocked", "retrying"}:
        wait += max(0, int((now - step.observed_at).total_seconds() * 1000))
    return step.model_copy(
        update={
            "started_at": step.started_at or now,
            "observed_at": now,
            "deadline": step.deadline or now + timedelta(seconds=timing.step),
            "attempts": step.attempts + int(step.status != "running"),
            "status": "running",
            "wait_ms": wait,
            "next_run_at": None,
            "error": None,
            "reason": None,
        }
    )


def _elapsed(ctx: Context, step: Step, began: float, **values: object) -> Step:
    return step.model_copy(
        update={
            "active_ms": step.active_ms + int((ctx.clock.monotonic() - began) * 1000),
            "observed_at": ctx.clock.now(),
            **values,
        }
    )


def _stop(ctx: Context, op: Operation, step: Step, reason: str) -> Operation:
    cleanup = step.group.startswith("old.") and not isinstance(op.plan.request, DisconnectRequest)
    partial = cleanup and reason != "confirmation_required"
    step = step.model_copy(update={"status": "blocked", "reason": reason, "next_run_at": None})
    return _update(ctx, op, step, status="partial" if partial else "action_required", reason=reason)


def _scheduled(op: Operation, step: Step, now: datetime) -> Step:
    delay = min(60.0, op.timing.interval * 2 ** min(step.attempts - 1, 6))
    retry_deadline = None
    not_before = None
    if step.error:
        retry_deadline = step.retry_deadline or now + timedelta(seconds=op.timing.retry)
        not_before = now + timedelta(seconds=step.error.retry_after or 0)
    return step.model_copy(
        update={
            "status": "retrying" if step.error else "waiting",
            "retry_deadline": retry_deadline,
            "not_before": not_before,
            "next_run_at": max(now + timedelta(seconds=delay), not_before or now),
        }
    )


def _wait_group(ctx: Context, op: Operation, steps: list[Step]) -> Operation:
    """Share the next wake-up without losing any site's deadline or Retry-After."""
    now = ctx.clock.now()
    waiting = [_scheduled(op, s, now) for s in steps]
    latest = max(waiting, key=lambda s: require(s.next_run_at))
    end = min(op.deadline, *(d for s in waiting for d in (s.deadline, s.retry_deadline) if d))
    due = min(end, require(latest.next_run_at))
    updates = [s.model_copy(update={"next_run_at": due}) for s in waiting]
    op = _update(ctx, op, *updates, status="waiting", next_run_at=due, reason=latest.reason)
    if now >= end:
        return _stop(ctx, op, updates[0], "timeout")
    return op


def _wait(ctx: Context, op: Operation, step: Step, reason: str) -> Operation:
    return _wait_group(ctx, op, [step.model_copy(update={"reason": reason})])


def _error(ctx: Context, op: Operation, step: Step, error: DomainFlowError) -> Operation:
    if isinstance(error, DriftError):
        op = op.model_copy(update={"observed": error.observed})
    failure = error.failure(step.id)
    if op.intent == step.id:
        failure = failure.model_copy(update={"outcome": op.outcome or "unknown"})
    step = step.model_copy(update={"error": failure})
    if error.retryable:
        return _wait(ctx, op, step, error.code)
    return _stop(ctx, op, step, error.code)


async def _write(
    ctx: Context, op: Operation, step: Step, action: Decision, began: float
) -> Operation:
    try:
        receipt = await call(ctx, require(action.write)())
        if step.group == "dns.ensure_zone":
            if not isinstance(receipt, Zone):
                raise DomainFlowError("invalid_response", outcome="unknown")
            step = step.model_copy(update={"created_zone": receipt})
    except DomainFlowError as error:
        step = _elapsed(ctx, step, began, outcome=error.outcome, error=error.failure(step.id))
        if error.outcome == "not_applied":
            op = op.model_copy(update={"intent": None, "outcome": None})
            return _error(ctx, op, step, error)
        return _update(ctx, op, step, outcome=error.outcome)
    return _update(ctx, op, _elapsed(ctx, step, began, outcome="applied"), outcome="applied")


async def _tick(ctx: Context, op: Operation, step: Step, authorized: bool) -> Operation:
    began = ctx.clock.monotonic()
    try:
        action = await reconcile(ctx, op, step)
    except DomainFlowError as error:
        return _error(ctx, op, _elapsed(ctx, step, began), error)
    current = _elapsed(ctx, step, began, actual_ns=action.ns)
    if action.wait:
        return _wait(ctx, op, current, action.wait)
    if action.write:
        if op.intent is None:
            return _update(ctx, op, current, intent=step.id, outcome=None)
        if not authorized or op.outcome is not None:
            return _stop(ctx, op, current, "unknown_outcome")
        if ctx.clock.now() >= min(op.deadline, require(step.deadline)):
            return _stop(ctx, op, current, "timeout")
        return await _write(ctx, op, current, action, ctx.clock.monotonic())
    op = op.model_copy(update=action.updates)
    completed = current.model_copy(
        update={
            "status": "skipped" if action.skip else "succeeded",
            "reason": action.skip,
            "completed_at": ctx.clock.now(),
        }
    )
    return _update(ctx, op, completed, intent=None, outcome=None)


async def _sites(ctx: Context, op: Operation) -> Operation:
    now = ctx.clock.now()
    pending = [
        _begin(s, now, op.timing)
        for s in op.steps
        if s.group == "site.verify" and s.status not in _DONE
    ]
    if any(
        s.group == "site.verify" and s.status not in _DONE and s.status != "running"
        for s in op.steps
    ):
        return _update(ctx, op, *pending)
    req = op.plan.request
    if not isinstance(req, Sites):
        raise DomainFlowError("invalid_request")
    count = sum((req.verify_dns, req.verify_http, req.verify_https, req.verify_custom))
    limit = asyncio.Semaphore(ctx.concurrency)

    async def verify(step: Step) -> Step:
        async with limit:
            began = ctx.clock.monotonic()
            passed = list(step.passed)
            try:
                await check_site(ctx, op, step, passed)
            except DomainFlowError as error:
                return _elapsed(
                    ctx,
                    step,
                    began,
                    passed=tuple(passed),
                    error=error.failure(step.id),
                    reason=error.code,
                    status="waiting" if step.required else "failed",
                )
            if len(passed) == count:
                return _elapsed(
                    ctx,
                    step,
                    began,
                    passed=tuple(passed),
                    status="succeeded",
                    completed_at=ctx.clock.now(),
                )
            return _elapsed(
                ctx,
                step,
                began,
                passed=tuple(passed),
                reason="not_ready",
                status="waiting" if step.required else "failed",
            )

    try:
        await _live(ctx, op)
    except DomainFlowError as error:
        return _error(ctx, op, pending[0], error)
    results = await asyncio.gather(*(verify(s) for s in pending))
    op = _update(ctx, op, *results)
    waiting = [s for s in results if s.status == "waiting"]
    for s in waiting:
        if s.error and not s.error.retryable:
            return _stop(ctx, op, s, s.error.code)
    if waiting:
        return _wait_group(ctx, op, waiting)
    return op


def _finish(ctx: Context, op: Operation) -> Operation:
    failed = any(s.status == "failed" for s in op.steps)
    return _update(
        ctx,
        op,
        status="partial" if failed else "succeeded",
        reason="optional_not_ready" if failed else None,
        completed_at=ctx.clock.now(),
    )


def _next(op: Operation) -> Step | None:
    return next((s for s in op.steps if s.status not in _DONE), None)


def _paused(op: Operation, now: datetime, force: bool) -> bool:
    if op.completed_at:
        return True
    if not op.next_run_at or op.next_run_at <= now:
        return False
    return not force or any(
        s.not_before and now < s.not_before for s in op.steps if s.status not in _DONE
    )


def _expired(op: Operation, step: Step, now: datetime) -> bool:
    return now >= op.deadline or any(
        s.deadline
        and (now >= s.deadline or (s.retry_deadline is not None and now >= s.retry_deadline))
        for s in op.steps
        if s.id == step.id or (step.group == s.group == "site.verify" and s.status not in _DONE)
    )


def resume(ctx: Context, op: Operation) -> Operation:
    """Renew expired waiting windows without overriding a provider rate limit."""
    if op.reason != "timeout" or op.completed_at:
        raise DomainFlowError("not_timed_out")
    now = ctx.clock.now()
    pending = [s for s in op.steps if s.status not in _DONE]
    ready = max((s.not_before for s in pending if s.not_before), default=now)
    start_at = max(ready, now)
    reset = [
        s.model_copy(
            update={
                "deadline": None,
                "retry_deadline": None,
                "next_run_at": start_at,
                "status": "waiting",
            }
        )
        for s in pending
        if s.started_at
    ]
    return _update(
        ctx,
        op,
        *reset,
        status="waiting",
        next_run_at=start_at,
        deadline=start_at + timedelta(seconds=op.timing.operation),
    )


def _budget(ctx: Context, op: Operation, step: Step, authorized: bool) -> Operation:
    now = ctx.clock.now()
    if authorized:
        # This generator knows the provider call has not started. A restored
        # intent does not give the same guarantee and must stay unresolved.
        step = step.model_copy(update={"status": "waiting", "next_run_at": now, "reason": "budget"})
        return _update(
            ctx, op, step, status="waiting", next_run_at=now, reason="budget", intent=None
        )
    return _update(ctx, op, status="waiting", next_run_at=now, reason="budget")


async def execute(ctx: Context, op: Operation, *, force: bool = False) -> AsyncGenerator[Operation]:
    if op.version != 1:
        raise DomainFlowError("unsupported_version")
    op.validate_state()
    if _paused(op, ctx.clock.now(), force):
        yield op
        return
    began = ctx.clock.monotonic()
    authorized = False
    while step := _next(op):
        now = ctx.clock.now()
        if _expired(op, step, now):
            yield _stop(ctx, op, step, "timeout")
            return
        if ctx.clock.monotonic() - began >= op.timing.budget:
            yield _budget(ctx, op, step, authorized)
            return
        if step.group == "site.verify":
            op = await _sites(ctx, op)
        else:
            op = await _tick(ctx, op, _begin(step, now, op.timing), authorized)
        yield op
        if op.status != "running":
            return
        authorized = op.intent is not None and op.outcome is None
    yield _finish(ctx, op)


def result(op: Operation) -> Result:
    sites = tuple(
        SiteResult(
            name=s.name,
            required=s.required,
            ready=s.status == "succeeded",
            passed=s.passed,
            reason=s.reason,
        )
        for s in op.steps
        if s.group == "site.verify"
    )
    clean = [s for s in op.steps if s.group.startswith("old.")]
    cleanup: Status | None = None
    primary = op.status
    if clean:
        cleanup = "succeeded" if all(s.status == "succeeded" for s in clean) else op.status
        if all(s.status in _DONE for s in op.steps if not s.group.startswith("old.")) and (
            not isinstance(op.plan.request, DisconnectRequest)
        ):
            primary = "succeeded" if all(s.ready for s in sites) else "partial"
    names = set(cleanup_names(op.plan.request)) if clean else set()
    remaining = (
        tuple(r for r in op.old.records if r.name in names and r.type in SITES) if op.old else ()
    )
    return Result(
        operation=op,
        status=op.status,
        primary=primary,
        cleanup=cleanup,
        sites=sites,
        remaining=remaining,
        warnings=op.plan.warnings,
        reason=op.reason,
    )
