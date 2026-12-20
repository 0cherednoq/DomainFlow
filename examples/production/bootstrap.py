"""Create one set of provider clients per application lifespan and account pair."""

from collections.abc import AsyncIterator
from contextlib import AsyncExitStack, asynccontextmanager

import httpx
from dns.asyncresolver import Resolver

from domainflow import DomainFlow
from domainflow.ports import DNS, Verification
from domainflow.providers import Cloudflare, Namecheap
from domainflow.providers.checks import Checks

from .settings import Settings


@asynccontextmanager
async def open_flow(
    settings: Settings,
    *,
    checks: Verification | None = None,
    old_dns: DNS | None = None,
) -> AsyncIterator[DomainFlow]:
    """Close only the clients allocated here, including on partial startup failure."""
    async with AsyncExitStack() as stack:

        async def http_client(*, headers: dict[str, str] | None = None) -> httpx.AsyncClient:
            return await stack.enter_async_context(
                httpx.AsyncClient(
                    headers=headers,
                    timeout=settings.request_timeout,
                    follow_redirects=False,
                    trust_env=False,
                )
            )

        cf = settings.cloudflare
        target = Cloudflare(
            await http_client(
                headers={"Authorization": f"Bearer {cf.api_token.get_secret_value()}"}
            ),
            account_id=cf.account_id,
            timeout=settings.request_timeout,
        )
        registrar = None
        source = None
        if nc := settings.namecheap:
            account = Namecheap(
                await http_client(),
                api_user=nc.api_user,
                api_key=nc.api_key.get_secret_value(),
                client_ip=str(nc.client_ip),
                sandbox=nc.sandbox,
                timeout=settings.request_timeout,
            )
            registrar = account.registrar
            if nc.as_source:
                source = account.dns

        if checks is None:
            checks = Checks(Resolver(), timeout=settings.request_timeout)
        yield DomainFlow(
            dns=target.dns,
            registrar=registrar,
            source_dns=source,
            old_dns=old_dns,
            checks=checks,
            request_timeout=settings.request_timeout,
            concurrency=settings.concurrency,
        )
