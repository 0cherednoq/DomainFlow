# DomainFlow

DomainFlow is an asynchronous Python 3.12+ library for planning and applying DNS changes. It can inspect a domain, connect or disconnect site names, replace selected names across domains, or move a domain's authoritative DNS to another provider. The caller supplies provider clients and can preview the plan, record approvals and resume from a JSON checkpoint.

## Install

Install from a checkout with `pip install .` or `uv sync --locked`. Add the DNS verification adapter with `pip install '.[checks]'` or `uv sync --locked --extra checks`. Once published, the corresponding package commands are `pip install domainflow` and `pip install 'domainflow[checks]'`.

## Run an offline replacement

From a checkout, run `uv sync --locked`, then use `uv run python` and paste the example. `Memory` and `Probe` are test adapters supplied by the checkout. They simulate an active zone and successful DNS checks without contacting any network or account.

```python
import asyncio

from domainflow import DomainFlow, Operation, ReplaceRequest
from tests.test_flow import Memory, Probe


async def main():
    dns, checks = Memory(), Probe()
    flow = DomainFlow(dns=dns, checks=checks)
    request = ReplaceRequest(old="old.test", new="new.test", target="203.0.113.10")
    plan = await flow.plan(request)
    assert not plan.blockers
    assert not dns.log

    operation = await flow.start(plan)
    payload = operation.model_dump_json()
    resumed_flow = DomainFlow(dns=dns, checks=checks)
    result = await resumed_flow.run(Operation.model_validate_json(payload))
    assert result.status == "succeeded"
    assert dns.log == ["write"]


asyncio.run(main())
```

Use `hosts=("@", "www")` for relative names or `mappings` with `HostMapping` for explicit pairs. The default replacement leaves old records in place. When cleanup is requested, DomainFlow waits for required names and reports cleanup separately from the primary result.

For a single site, `await flow.connect(new="api.new.test", target="203.0.113.10")` prepares an address without an old name. Use `await flow.migrate_dns("new.test")` to preserve an existing domain's zone during a change of DNS provider. Migration verifies the delegation and zone activation. Web checks apply to individual sites in `connect` and `replace`.

## Supply clients and checks

Cloudflare supplies DNS and zone management. Namecheap supplies registration, delegation and DNS for domains it hosts. The application creates and closes the HTTP clients and controls credentials and account selection. This example uses `httpx`, which the application installs separately.

```python
import os

import dns.asyncresolver
import httpx
from domainflow import DomainFlow
from domainflow.providers import Cloudflare, Namecheap
from domainflow.providers.checks import Checks


async def inspect_domain(domain):
    headers = {"Authorization": f"Bearer {os.environ['CLOUDFLARE_API_TOKEN']}"}
    async with (
        httpx.AsyncClient(headers=headers) as cloudflare_http,
        httpx.AsyncClient() as namecheap_http,
    ):
        cloudflare = Cloudflare(cloudflare_http, account_id=os.environ["CLOUDFLARE_ACCOUNT_ID"])
        namecheap = Namecheap(
            namecheap_http,
            api_user=os.environ["NAMECHEAP_API_USER"],
            api_key=os.environ["NAMECHEAP_API_KEY"],
            client_ip=os.environ["NAMECHEAP_CLIENT_IP"],
        )
        flow = DomainFlow(
            dns=cloudflare.dns,
            registrar=namecheap.registrar,
            checks=Checks(dns.asyncresolver.Resolver()),
        )
        return await flow.inspect(domain)
```

Pass `source_dns` for the current authoritative zone when moving DNS, and `old_dns` if the old name in a replacement uses another provider or account. `checks=` lets the application choose how to observe parent delegation and verify DNS readiness. DNS verification is enabled by default, while HTTP and HTTPS are opt-in. For web or certificate checks, supply `Checks(..., web=pinned_web_probe)` using `pinned_web_probe` from `domainflow.providers.checks.web`, or provide a compatible probe. Choose a probe and resolver appropriate for the names your application allows users to submit.

Both built-in providers require a separate verification client for full workflows. A third-party DNS client can also implement the verification protocol itself. The built-in adapters support A, AAAA, CNAME, MX and TXT changes. A transfer stops if the active zone contains data the target cannot reproduce. Namecheap replaces the entire host list on writes. Keep one writer per zone even when different operations touch distinct names.

The verification client may also supply `async def custom(self, name: str) -> bool`. Set `verify_custom=True` on a connection or replacement to require that check for each selected site. To try it without network access, reuse the offline adapters above.

```python
class SiteChecks(Probe):
    async def custom(self, name):
        return name in {"new.test", "www.new.test"}


async def check_site():
    flow = DomainFlow(dns=Memory(), checks=SiteChecks())
    result = await flow.connect("new.test", target="203.0.113.10", verify_custom=True)
    assert result.sites[0].passed == ("dns", "custom")


asyncio.run(check_site())
```

Implement the structural protocols in `domainflow.ports` to use a third-party adapter. Pass instances directly to `DomainFlow`. Implement only the roles and optional capabilities the adapter supports. [The in-memory DNS and check adapters](https://github.com/0cherednoq/domainflow/blob/main/tests/test_flow.py) and [provider contract tests](https://github.com/0cherednoq/domainflow/blob/main/tests/test_provider_contract.py) show how to test these integrations without public DNS or live provider accounts.

## Preview, approve and resume

`plan` reads provider state and returns the proposed steps, warnings, blockers and confirmation tokens. Display the concrete changes to an authorized operator. Call `plan.confirm(*tokens)` only with tokens the operator approves for that plan. If execution discovers a decision later, inspect the returned `Operation`, obtain the decision and call `operation.confirm(*tokens)` for approvals matching its current plan. For manual delegation, show the required nameservers and resume after the operator updates them.

`start` creates an operation. Consume `execute` to persist each full state before requesting another. In particular, the generator yields an intent before a write, then yields the observed outcome. The storage functions below belong to the application.

```python
from domainflow import Operation


async def run_slice(flow, operation, save_checkpoint):
    async for state in flow.execute(operation):
        await save_checkpoint(state.id, state.revision, state.model_dump_json())
        operation = state
    return operation


async def resume_slice(flow, payload, save_checkpoint):
    operation = Operation.model_validate_json(payload)
    return await run_slice(flow, operation, save_checkpoint)
```

Use `next_run_at` to schedule another slice when the operation is `waiting`. Handle `action_required` before resuming. Recreate provider clients for a restarted process. Store checkpoints atomically and allow only one executor per operation. Checkpoints contain DNS data and account identifiers, so restrict access to them. DomainFlow rereads relevant state and can stop for an uncertain outcome or a stale plan. For callers without a checkpoint store, `advance` runs one slice and `run` waits between slices in the current process. `apply` starts and runs a plan.

After a timeout, `await flow.run(flow.resume(operation))` opens a new waiting window and respects the provider's retry deadline. Use `flow.cancel(operation)` to stop future actions. For `stale_plan`, compare `operation.observed` (when available) with the approved snapshot and rebuild the plan. For `unknown_outcome`, check provider state before making a fresh decision. The application must authenticate saved state and authorize approvals. The plan digest detects accidental edits and provides no authentication.

If a temporary read error prevents planning, `plan.inspection_error` records it. Running this plan schedules a retry and builds the concrete steps once the read succeeds. A replacement can also finish with `primary="succeeded"` and `cleanup="partial"`. When access to the old account is restored, supply that client and resume the saved operation. Review the newly discovered cleanup actions before approving them.

Disconnect removes planned records and preserves the zone, registration and delegation. A DNS-ready result covers the requested checks. The application still owns server routing, certificates, background scheduling and operation storage. Domain purchase, renewal, registration transfers and registrar DNSSEC management are outside the library's scope.

## Project documents

- [MVP specification and acceptance scenarios](https://github.com/0cherednoq/domainflow/blob/main/SPEC.md) in Russian
- [Architecture and development checks](https://github.com/0cherednoq/domainflow/blob/main/CONTRIBUTING.md)
- [Release guide](https://github.com/0cherednoq/domainflow/blob/main/RELEASING.md)

Licensed under Apache-2.0. See [LICENSE](https://github.com/0cherednoq/domainflow/blob/main/LICENSE).
