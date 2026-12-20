# Integrate DomainFlow into a worker

This example uses Cloudflare for the destination zone. You can add Namecheap as the registrar and, independently, select it as the existing DNS provider for the destination domain. Pass the old domain, new domain and server IP directly to each call. Keep the Cloudflare API token and Namecheap API key in your secret manager.

## Run a direct replacement

[`replace.py`](replace.py) **can write DNS records**. To see the proposed changes first, use the [read-only preview](#preview-a-replacement).

1. [Configure your providers](#configure-the-deployment) in `.env` at the repository root.
2. In [`replace.py`](replace.py), replace `old.test`, `new.test` and `203.0.113.10` with your old domain, new domain and server IP.
3. Run the module from the repository root.

```bash
uv run --locked --env-file .env python -m examples.production.replace
```

The example selects only the root domain and keeps the old records. It prints the operation status and exits with code 0 only for `succeeded`.

## Verify the integration offline

From the repository root with Python 3.12+ and uv, run the following commands.

```sh
uv sync --locked
uv run --locked pytest -q tests/test_production.py tests/test_worker_example.py
uv run --locked python -m examples.production --help
```

The tests use synthetic settings and HTTP responses. They check credential isolation, client shutdown, preview behavior and recovery after a failed checkpoint write. No credentials are required.

## Configure the deployment

Copy the `examples/production` package into your application and adjust the import path. Install DomainFlow with the `checks` extra, `httpx` and `pydantic-settings` in that application. The repository locks these dependencies for its examples. The library itself does not read environment variables.

Inject the following settings into the process at startup. Use your deployment's secret manager for tokens and API keys. [Settings](settings.py) reads nested environment names with a double underscore and rejects incomplete provider groups.

| Environment variable | Value |
| --- | --- |
| `DOMAINFLOW_CLOUDFLARE__ACCOUNT_ID` | Cloudflare account that owns the receiving zone |
| `DOMAINFLOW_CLOUDFLARE__API_TOKEN` | Secret token scoped to the operations and zones this worker needs |
| `DOMAINFLOW_NAMECHEAP__API_USER` | API user for the optional registrar account |
| `DOMAINFLOW_NAMECHEAP__API_KEY` | Secret for the selected Namecheap environment |
| `DOMAINFLOW_NAMECHEAP__CLIENT_IP` | IPv4 address of the API caller authorized by Namecheap. The website IP goes in `--target` |
| `DOMAINFLOW_NAMECHEAP__SANDBOX` | Required for Namecheap. Set explicitly to `true` or `false` |
| `DOMAINFLOW_NAMECHEAP__AS_SOURCE` | Default `false`. Set to `true` only when Namecheap currently hosts the new domain's authoritative DNS |
| `DOMAINFLOW_REQUEST_TIMEOUT` | Positive timeout in seconds. Default 10 |
| `DOMAINFLOW_CONCURRENCY` | Maximum concurrent site checks per operation. Default 4 |

Use `load_settings()` at startup. It converts configuration errors to a sanitized `ConfigurationError`. Raw Pydantic validation errors can include secret inputs in structured reports. Never log them.

Leave all Namecheap variables unset for a Cloudflare-only worker. Namecheap sandbox mode affects **only Namecheap**. Cloudflare and DNS checks still contact real services. Keep sandbox accounts separate from live changes.

For local use, copy [`.env.example`](.env.example) to `.env` at the repository root. Fill in the required values and keep this file out of version control. Loading a file is explicit. Omit `--env-file .env` when your deployment injects the variables.

## Preview a replacement

Use the same domains and IP as in [`replace.py`](replace.py). This command makes **read-only network requests** for the root domain.

```bash
uv run --locked --env-file .env python -m examples.production \
  --old old.test --new new.test --target 203.0.113.10
```

To include `www`, add `--host @ --host www` to the preview and `hosts=("@", "www")` to `flow.replace()`. Omit `--target` to copy the selected old routes.

The output is a JSON summary with site, record change, step, warning, approval and blocker counts. If `zone_creation` is true, record changes are recalculated after creation. Exit code 0 means the preview has no blockers. Code 1 means a blocked or unavailable preview. Code 2 means invalid arguments or configuration. A successful preview grants no approval.

## Preview in Python

With the provider settings in your process environment, run this example from the repository root. [`open_flow`](bootstrap.py) creates the Cloudflare and optional Namecheap clients and closes them on exit.

```python
import asyncio

from domainflow import ReplaceRequest
from examples.production.bootstrap import open_flow
from examples.production.settings import load_settings


async def main() -> None:
    async with open_flow(load_settings()) as flow:
        request = ReplaceRequest(
            old="old.test",
            new="new.test",
            target="203.0.113.10",
        )
        plan = await flow.plan(request)
        print(f"Steps: {len(plan.steps)}, blockers: {len(plan.blockers)}")


asyncio.run(main())
```

## Share clients across jobs

For a long-running worker, open one context per event loop and account pair at startup. Pass `flow` to each handler. Let active jobs finish before closing the context or rotating credentials.

For a different old account, pass its DNS client as `old_dns=` to `open_flow`. The caller closes that client. The default old account is the target account. `source_dns` preserves the current records of the **new** domain before a change of nameservers. For another source provider, change the wiring in `bootstrap.py`. Do not put clients in settings or request payloads.

The example disables redirects and environment-derived HTTP proxy settings. Configure any required proxy or custom trust store explicitly in the client factory. The default checks use the system resolver with web probes disabled. For web checks, pass an application-owned verification client via `checks=` and authorize the requested destinations first.

## Execute only reviewed changes

1. Build a `ReplaceRequest` from authorized job input. Use `await flow.plan(request)` and present the full plan in a protected interface. The CLI summary omits values required for a decision.
2. If the operator approves sensitive steps, bind only the selected tokens with `plan.confirm(*approved_tokens)`. Blocked or incomplete plans require resolution and another review. Avoid automatic approval of all tokens.
3. Use [`begin`](worker.py) to save the initial operation. Call [`run_slice`](worker.py) under an exclusive lease for that operation. The injected `save(id, revision, payload)` must persist the checkpoint atomically and reject stale writers. Keep a single writer per DNS zone, especially for Namecheap.
4. On a failed save, let the exception stop the slice. Reload the last durable checkpoint. Protect its integrity and confidentiality. Keep provider responses, authorization headers, API keys, settings, DNS records and checkpoint payloads out of logs.
5. Reschedule `waiting` at `next_run_at`. Route `action_required` to the operator. If new approvals are needed, persist the updated operation after `operation.confirm(*approved_tokens)`. Check the remaining records on `partial`. Investigate `unknown_outcome` before authorizing any new action.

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

A newly created zone can require another decision once its nameservers are known. After a timeout, `flow.resume(operation)` renews the waiting window while preserving provider limits. Use `flow.cancel(operation)` to stop future actions.

For `stale_plan`, compare the observed state with the approved snapshot and build a fresh plan. A replacement can finish with a ready new domain and incomplete cleanup. Inspect `primary`, `cleanup` and `remaining` on the result.

The application supplies the lease, the persistent store and the authenticated operator interface. The example contains no background worker or default storage backend.
