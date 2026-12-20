"""Cooperative execution. The consumer controls progress past every write intent."""

import asyncio
from collections.abc import AsyncGenerator
from datetime import datetime, timedelta

from domainflow.models import DomainFlowError
from domainflow.models.operation import Operation, Plan, Result, SiteResult, Status, Step, Timing
from domainflow.models.requests import DisconnectRequest, Sites

from .actions import Decision, DriftError, _live, check_site, reconcile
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
    return _update(ctx, op, status="cancelled", completed_at=ctx.clock.now())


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


def _wait(ctx: Context, op: Operation, step: Step, reason: str) -> Operation:
    now = ctx.clock.now()
    error = step.error
    delay = min(60.0, op.timing.interval * 2 ** min(step.attempts - 1, 6))
    end = min(require(step.deadline), op.deadline)
    if error:
        retry_deadline = step.retry_deadline or now + timedelta(seconds=op.timing.retry)
        not_before = now + timedelta(seconds=error.retry_after or 0)
        step = step.model_copy(update={"retry_deadline": retry_deadline, "not_before": not_before})
        end = min(end, retry_deadline)
    delay = max(delay, (error.retry_after or 0) if error else 0)
    if now >= end:
        return _stop(ctx, op, step, "timeout")
    due = min(end, now + timedelta(seconds=delay))
    step = step.model_copy(
        update={"status": "retrying" if error else "waiting", "next_run_at": due, "reason": reason}
    )
    return _update(ctx, op, step, status="waiting", next_run_at=due, reason=reason)


def _error(ctx: Context, op: Operation, step: Step, error: DomainFlowError) -> Operation:
    if isinstance(error, DriftError):
        op = op.model_copy(update={"observed": error.observed})
    failure = error.failure(step.id)
    step = step.model_copy(update={"error": failure})
    if error.retryable:
        return _wait(ctx, op, step, error.code)
    return _stop(ctx, op, step, error.code)


async def _write(
    ctx: Context, op: Operation, step: Step, action: Decision, began: float
) -> Operation:
    try:
        await call(ctx, require(action.write)())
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
    completed = current.model_copy(update={"status": "succeeded", "completed_at": ctx.clock.now()})
    return _update(ctx, op, completed, intent=None, outcome=None)


async def _sites(ctx: Context, op: Operation) -> Operation:
    now = ctx.clock.now()
    pending = [
        _begin(s, now, op.timing)
        for s in op.steps
        if s.group == "site.verify" and s.status not in _DONE
    ]
    req = op.plan.request
    if not isinstance(req, Sites):
        raise DomainFlowError("invalid_request")
    count = sum((req.verify_dns, req.verify_http, req.verify_https))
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
        current = max(waiting, key=lambda s: (s.error.retry_after or 0) if s.error else 0)
        return _wait(ctx, op, current, require(current.reason))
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
    return not force or any(s.error and s.error.retry_after for s in op.steps)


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
        if ctx.clock.monotonic() - began >= op.timing.budget and not authorized:
            yield _update(ctx, op, status="waiting", next_run_at=now, reason="budget")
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
    remaining = tuple(
        s.change.before for s in clean if s.status != "succeeded" and s.change and s.change.before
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
