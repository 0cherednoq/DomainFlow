# DomainFlow

DomainFlow is an async Python 3.12+ library for managing DNS. In this example, **Namecheap** is the registrar and **Cloudflare** hosts DNS.

See [`replace.py`](https://github.com/0cherednoq/DomainFlow/blob/main/examples/production/replace.py) for a runnable example that applies DNS changes.

## Replace a domain

You're moving a site from `old.test` to `new.test`. The server IP is `203.0.113.10`. With [configured clients](#configure-the-clients), pass all three values directly to `replace()`.

```python
from domainflow import DomainFlow
from domainflow.providers import Cloudflare, Namecheap
from domainflow.providers.checks import Checks


async def move_site(cloudflare: Cloudflare, namecheap: Namecheap, checks: Checks):
    flow = DomainFlow(
        dns=cloudflare.dns,
        registrar=namecheap.registrar,
        checks=checks,
    )
    return await flow.replace(
        old="old.test",
        new="new.test",
        target="203.0.113.10",
    )
```

This call **can write DNS records**. It assumes you own `new.test` and its DNS is already on Cloudflare. On success, `new.test` points to the server. The records for `old.test` stay in place by default. Check the returned status for `succeeded` or `action_required`.

- To include `www.new.test`, add `hosts=("@", "www")` to `replace()`.
- To copy the old site's DNS routes, omit `target`.
- If Namecheap also hosts DNS for `new.test`, add `source_dns=namecheap.dns` to `DomainFlow()` to preserve the zone before switching nameservers.

## Configure the clients

Install from a checkout with `pip install '.[checks]'` or run `uv sync --locked` to include the example dependencies.

Your application creates the clients once. [bootstrap.py](https://github.com/0cherednoq/DomainFlow/blob/main/examples/production/bootstrap.py) shows how to build Cloudflare, Namecheap and DNS checks from [Pydantic Settings](https://github.com/0cherednoq/DomainFlow/blob/main/examples/production/settings.py). Keep the Cloudflare token and Namecheap API key in a secret manager. Pass domains and the server IP with each request.

## Preview without changing DNS

From a checkout, copy the [settings template](https://github.com/0cherednoq/DomainFlow/blob/main/examples/production/.env.example) to `.env` in the repository root and fill in the provider settings. Replace the sample domains and IP below with your own. The command reads live provider data and prints a summary.

```sh
uv run --locked --env-file .env python -m examples.production --old old.test --new new.test --target 203.0.113.10
```

To try the examples offline without credentials, run `uv run --locked pytest -q tests/test_production.py tests/test_worker_example.py`.

## Other workflows

| Goal | API |
| --- | --- |
| Check a domain's registration and DNS | `await flow.inspect("new.test")` |
| Point a new site at a server | `await flow.connect("new.test", target="203.0.113.10")` |
| Move DNS providers and keep the same domain | `await flow.migrate_dns("new.test")` |
| Remove selected routes and keep the zone | `await flow.disconnect("new.test")` |

See the [application guide](https://github.com/0cherednoq/DomainFlow/blob/main/examples/production/README.md) for a Python preview, changes that need approval and how to resume an interrupted operation.

The built-in adapters support A, AAAA, CNAME, MX and TXT changes. A transfer stops if it cannot reproduce live records. Use a single writer per zone. Namecheap replaces the complete host list on writes.

The built-in providers need a verification client for full workflows. DNS verification is enabled by default for sites. HTTP, HTTPS and custom checks are opt-in. A client implementing `async def custom(self, name: str) -> bool` can participate with `verify_custom=True`. Authorize destinations before enabling web probes. For third-party adapters, implement the required [protocols](https://github.com/0cherednoq/DomainFlow/blob/main/src/domainflow/ports/__init__.py) and run the [provider contract tests](https://github.com/0cherednoq/DomainFlow/blob/main/tests/test_provider_contract.py).

## Project documents

- [MVP specification and acceptance scenarios](https://github.com/0cherednoq/domainflow/blob/main/SPEC.md) in Russian
- [Architecture and development checks](https://github.com/0cherednoq/domainflow/blob/main/CONTRIBUTING.md)
- [Release guide](https://github.com/0cherednoq/domainflow/blob/main/RELEASING.md)

Licensed under Apache-2.0. See [LICENSE](https://github.com/0cherednoq/domainflow/blob/main/LICENSE).
