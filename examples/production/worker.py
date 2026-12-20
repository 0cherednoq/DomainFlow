"""Job functions take an injected facade and an application-owned checkpoint writer."""

from collections.abc import Awaitable, Callable
from contextlib import aclosing

from domainflow import DomainFlow, Operation, Plan

type Save = Callable[[str, int, str], Awaitable[None]]


async def begin(flow: DomainFlow, plan: Plan, save: Save) -> Operation:
    """Persist the starting revision. The caller reviews and approves the plan."""
    operation = await flow.start(plan)
    await save(operation.id, operation.revision, operation.model_dump_json())
    return operation


async def run_slice(flow: DomainFlow, operation: Operation, save: Save) -> Operation:
    """Run under the caller's exclusive lease. A failed save stops the generator."""
    async with aclosing(flow.execute(operation)) as states:
        async for state in states:
            if state.revision != operation.revision:
                await save(state.id, state.revision, state.model_dump_json())
            operation = state
    return operation
