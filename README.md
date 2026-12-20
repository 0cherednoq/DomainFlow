# DomainFlow

DomainFlow is an asynchronous Python 3.12+ library for planning and applying DNS changes. It can inspect a domain, connect or disconnect site names, replace selected names across domains, or move a domain's authoritative DNS to another provider. The caller supplies provider clients and can preview the plan, record approvals and resume from a JSON checkpoint.

## Install

Install from a checkout with `pip install .` or `uv sync --locked`. Add the DNS verification adapter with `pip install '.[checks]'` or `uv sync --locked --extra checks`. Once published, the corresponding package commands are `pip install domainflow` and `pip install 'domainflow[checks]'`.

## Try it without credentials

Run the application examples against simulated providers from a checkout. These tests exercise configuration, HTTP client lifetime and checkpoint recovery without network access.

```sh
uv sync --locked
uv run --locked pytest -q tests/test_production.py tests/test_worker_example.py
```

## Integrate with an application

[The production example](https://github.com/0cherednoq/DomainFlow/tree/main/examples/production) shows how to load Pydantic Settings, share HTTP clients across jobs and resume a replacement. It uses Cloudflare for the receiving zone and optionally Namecheap for registration and the current DNS of the new domain.

| Application module | Responsibility |
| --- | --- |
| [settings.py](https://github.com/0cherednoq/DomainFlow/blob/main/examples/production/settings.py) | Validate environment variables once at startup. Keep tokens and keys in secret fields. |
| [bootstrap.py](https://github.com/0cherednoq/DomainFlow/blob/main/examples/production/bootstrap.py) | Open separate HTTP pools, construct providers and DNS checks, inject them into `DomainFlow` and close the pools on exit. |
| [worker.py](https://github.com/0cherednoq/DomainFlow/blob/main/examples/production/worker.py) | Run an operation with a supplied facade and checkpoint writer. Stop if a save fails. |

The application installs `httpx` and `pydantic-settings` alongside `domainflow[checks]`. From a checkout, `uv sync --locked` includes all example dependencies. See the [environment template](https://github.com/0cherednoq/DomainFlow/blob/main/examples/production/.env.example) and [read-only preview command](https://github.com/0cherednoq/DomainFlow/blob/main/examples/production/README.md#preview-a-replacement).

### Preview changes with shared clients

Open one context per account pair for the lifetime of the worker. Supply domains, host selections and targets as validated job data. Handlers receive the facade and have no dependency on how credentials are stored.

```python
from collections.abc import Sequence

from domainflow import DomainFlow, Plan, ReplaceRequest
from examples.production.bootstrap import open_flow
from examples.production.settings import load_settings


async def preview(flow: DomainFlow, request: ReplaceRequest) -> Plan:
    return await flow.plan(request)


async def preview_batch(requests: Sequence[ReplaceRequest]) -> list[Plan]:
    settings = load_settings()
    async with open_flow(settings) as flow:
        return [await preview(flow, request) for request in requests]
```

A replacement selects one hostname by default. Use `hosts` for relative names or `mappings` for explicit pairs. If `target` is omitted, DomainFlow copies the selected routes from the old zone. Old records stay in place unless cleanup is requested. Use `old_dns` for a separate old account and `source_dns` to preserve the new domain's existing zone during delegation.

### Approve and resume a job

Review the full plan, including warnings, blockers, expected records and nameservers. Your application authenticates the operator and records their decision. The example accepts only the tokens supplied by the caller. Persist each revision atomically under an exclusive lease.

```python
from domainflow import DomainFlow, Operation, Plan
from examples.production.worker import Save, begin, run_slice


async def start_reviewed_job(
    flow: DomainFlow, plan: Plan, approved_tokens: tuple[str, ...], save: Save
) -> Operation:
    reviewed = plan.confirm(*approved_tokens)
    operation = await begin(flow, reviewed, save)
    return await run_slice(flow, operation, save)


async def resume_job(flow: DomainFlow, payload: str, save: Save) -> Operation:
    operation = Operation.model_validate_json(payload)
    return await run_slice(flow, operation, save)
```

Schedule another slice at `next_run_at` for `waiting`. A newly created zone can require another decision when its exact nameservers become known. For `action_required`, resolve the cause and persist any new approvals before continuing. After a timeout, `flow.resume(operation)` renews the waiting window while preserving provider limits. Use `flow.cancel(operation)` to stop future actions.

For `stale_plan`, compare the observed state with the approved snapshot and build a fresh plan. For `unknown_outcome`, check the actual resource before authorizing another action. A replacement can finish with a ready new domain and incomplete cleanup. Inspect `primary`, `cleanup` and `remaining` on the result. Protect stored checkpoints against unauthorized reads and modifications.

## Choose a workflow

| Goal | API |
| --- | --- |
| Read selected facts without mutations | `inspect` |
| Prepare names without an old site | `connect` |
| Move selected names and optionally clean up old routes | `replace` |
| Remove reviewed routes while retaining the zone and registration | `disconnect` |
| Preserve a domain's zone while changing authoritative DNS | `migrate_dns` |
| Persist each checkpoint or run a bounded slice | `plan`, `start`, `execute`, `advance` |
| Wait in the current process | `apply`, `run` |

The built-in adapters support A, AAAA, CNAME, MX and TXT changes. A transfer stops if it cannot reproduce live records. Use a single writer per zone. Namecheap replaces the complete host list on writes.

The built-in providers need a verification client for full workflows. DNS verification is enabled by default for sites. HTTP, HTTPS and custom checks are opt-in. A client implementing `async def custom(self, name: str) -> bool` can participate with `verify_custom=True`. Authorize destinations before enabling web probes. For third-party adapters, implement the required [protocols](https://github.com/0cherednoq/DomainFlow/blob/main/src/domainflow/ports/__init__.py) and run the [provider contract tests](https://github.com/0cherednoq/DomainFlow/blob/main/tests/test_provider_contract.py).

## Project documents

- [MVP specification and acceptance scenarios](https://github.com/0cherednoq/domainflow/blob/main/SPEC.md) in Russian
- [Architecture and development checks](https://github.com/0cherednoq/domainflow/blob/main/CONTRIBUTING.md)
- [Release guide](https://github.com/0cherednoq/domainflow/blob/main/RELEASING.md)

Licensed under Apache-2.0. See [LICENSE](https://github.com/0cherednoq/domainflow/blob/main/LICENSE).
