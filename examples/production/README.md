# Integrate DomainFlow into a worker

This example uses Cloudflare for the destination zone. You can add Namecheap as the registrar and, independently, select it as the existing DNS provider for the destination domain. Your application owns credentials, operator approval, scheduling and storage.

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
| `DOMAINFLOW_NAMECHEAP__CLIENT_IP` | IPv4 address authorized for that account |
| `DOMAINFLOW_NAMECHEAP__SANDBOX` | Required for Namecheap. Set explicitly to `true` or `false` |
| `DOMAINFLOW_NAMECHEAP__AS_SOURCE` | Default `false`. Set to `true` only when Namecheap currently hosts the new domain's authoritative DNS |
| `DOMAINFLOW_REQUEST_TIMEOUT` | Positive timeout in seconds. Default 10 |
| `DOMAINFLOW_CONCURRENCY` | Maximum concurrent site checks per operation. Default 4 |

Use `load_settings()` at startup. It converts configuration errors to a sanitized `ConfigurationError`. Raw Pydantic validation errors can include secret inputs in structured reports. Never log them.

Leave all Namecheap variables unset for a Cloudflare-only worker. Namecheap sandbox mode affects **only Namecheap**. Cloudflare and DNS checks still contact real services. Keep sandbox accounts separate from live changes.

For local use, copy [`.env.example`](.env.example) to `.env` at the repository root. Fill in the required values and keep this file out of version control. Loading a file is explicit. Omit `--env-file .env` when your deployment injects the variables.

## Preview a replacement

The following Bash example takes the old and new domains and the target IP from the job input. Set `OLD_DOMAIN`, `NEW_DOMAIN` and `TARGET_IP` in your shell first. The command makes **read-only network requests** and never applies a plan.

```bash
uv run --locked --env-file .env python -m examples.production \
  --old "$OLD_DOMAIN" --new "$NEW_DOMAIN" --target "$TARGET_IP" \
  --host @ --host www
```

Omit `--target` to copy the selected old routes. Omit `--host` to select only the specified name. The output is a JSON summary with site, record change, step, warning, approval and blocker counts. If `zone_creation` is true, record changes are recalculated after creation. Exit code 0 means the preview has no blockers. Code 1 means a blocked or unavailable preview. Code 2 means invalid arguments or configuration. A successful preview grants no approval.

## Share clients across jobs

Open [`open_flow`](bootstrap.py) once per event loop and account pair at application startup. Pass the yielded facade to handlers. On shutdown, drain the handlers before leaving the context. Both HTTP pools close on exit, even when the second client fails to start. Rotate credentials by replacing the context after in-flight work drains.

```python
from collections.abc import Awaitable, Callable

from domainflow import DomainFlow
from examples.production.bootstrap import open_flow
from examples.production.settings import load_settings


async def serve(consume: Callable[[DomainFlow], Awaitable[None]]) -> None:
    settings = load_settings()
    async with open_flow(settings) as flow:
        await consume(flow)
```

For a different old account, pass its DNS client as `old_dns=` to `open_flow`. The caller closes that client. The default old account is the target account. `source_dns` preserves the current records of the **new** domain before a change of nameservers. For another source provider, change the wiring in `bootstrap.py`. Do not put clients in settings or request payloads.

The example disables redirects and environment-derived HTTP proxy settings. Configure any required proxy or custom trust store explicitly in the client factory. The default checks use the system resolver with web probes disabled. For web checks, pass an application-owned verification client via `checks=` and authorize the requested destinations first.

## Execute only reviewed changes

1. Build a `ReplaceRequest` from authorized job input. Use `await flow.plan(request)` and present the full plan in a protected interface. The CLI summary omits values required for a decision.
2. If the operator approves sensitive steps, bind only the selected tokens with `plan.confirm(*approved_tokens)`. Blocked or incomplete plans require resolution and another review. Avoid automatic approval of all tokens.
3. Use [`begin`](worker.py) to save the initial operation. Call [`run_slice`](worker.py) under an exclusive lease for that operation. The injected `save(id, revision, payload)` must persist the checkpoint atomically and reject stale writers. Keep a single writer per DNS zone, especially for Namecheap.
4. On a failed save, let the exception stop the slice. Reload the last durable checkpoint. Protect its integrity and confidentiality. Keep provider responses, authorization headers, API keys, settings, DNS records and checkpoint payloads out of logs.
5. Reschedule `waiting` at `next_run_at`. Route `action_required` to the operator. If new approvals are needed, persist the updated operation after `operation.confirm(*approved_tokens)`. Check the remaining records on `partial`. Investigate `unknown_outcome` before authorizing any new action.

```python
from domainflow import DomainFlow, Operation
from examples.production.worker import Save, run_slice


async def resume_job(flow: DomainFlow, payload: str, save: Save) -> Operation:
    operation = Operation.model_validate_json(payload)
    return await run_slice(flow, operation, save)
```

The application supplies the lease, the persistent store and the authenticated operator interface. The example contains no background worker or default storage backend.
