# DomainFlow

DomainFlow is a Python 3.12+ library for developers moving a group of site hostnames between DNS zones. It is designed for CLI tools, control panels and background jobs that must preserve unrelated DNS records and recover after an interrupted change.

**Pre-alpha.** The current package provides the typed `HostMapping` model. The async migration engine and the Cloudflare and Namecheap adapters are specified for the MVP and are not available yet.

## Try a hostname mapping

From a checkout with [uv](https://docs.astral.sh/uv/) installed, run the following commands.

```sh
uv sync --locked
uv run python
```

```python
from domainflow import HostMapping

site = HostMapping(old="API.Old.test.", new="api.new.test")
assert site.old == "api.old.test"
assert site.required is True
assert HostMapping.model_validate_json(site.model_dump_json()) == site
```

A mapping describes two distinct ASCII site names. It normalizes case and a trailing dot. Use an ASCII representation for internationalized names. Creating a mapping requires no credentials and makes no DNS requests.

## Project documents

- [MVP specification and acceptance scenarios](https://github.com/0cherednoq/domainflow/blob/main/SPEC.md) in Russian
- [Architecture and development checks](https://github.com/0cherednoq/domainflow/blob/main/CONTRIBUTING.md)
- [Release guide](https://github.com/0cherednoq/domainflow/blob/main/RELEASING.md)

Licensed under Apache-2.0. See [LICENSE](https://github.com/0cherednoq/domainflow/blob/main/LICENSE).
