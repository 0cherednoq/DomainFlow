"""Offline workflows through the built-in providers, replacing only HTTP and DNS."""

from typing import Any

import pytest

from domainflow import Delegation, DomainFlow, MigrateRequest
from domainflow.providers import Cloudflare, Namecheap
from tests.test_adapters import (
    MAIL,
    NAME,
    NS,
    SAVED,
    WWW,
    ZONE,
    Response,
    hosts,
    page,
    success,
    xml,
)
from tests.test_flow import Probe, Time

pytestmark = pytest.mark.asyncio

TARGET = ("a.ns.test", "b.ns.test")
KEY = "offline-test-credential"


class NamecheapHTTP:
    def __init__(self, checks: Probe) -> None:
        self.checks = checks
        self.checks.parent = Delegation(nameservers=NS, ds=False, registered=True)
        self.records = MAIL
        self.writes: list[dict[str, str]] = []

    async def request(
        self, method: str, url: str, *, data: dict[str, str], follow_redirects: bool
    ) -> Response:
        assert method == "POST" and url == "https://api.namecheap.com/xml.response"
        assert not follow_redirects and data["ApiKey"] == KEY
        command = data["Command"].removeprefix("namecheap.domains.")
        if command == "getList":
            return xml(
                '<DomainGetListResult><Domain ID="127" Name="new.test" User="demo" '
                'IsExpired="false" IsLocked="false" IsOurDNS="true"/></DomainGetListResult>'
                "<Paging><TotalItems>1</TotalItems><CurrentPage>1</CurrentPage>"
                "<PageSize>100</PageSize></Paging>"
            )
        assert (data["SLD"], data["TLD"]) == ("new", "test")
        if command == "dns.getList":
            ns = self.checks.parent.nameservers
            ours = str(ns == NS).lower()
            return xml(
                f'<DomainDNSGetListResult Domain="new.test" IsUsingOurDNS="{ours}">'
                f"<Nameserver>{ns[0]}</Nameserver><Nameserver>{ns[1]}</Nameserver>"
                "</DomainDNSGetListResult>"
            )
        if command == "dns.getHosts":
            return hosts(self.records)
        self.writes.append(data)
        if command == "dns.setCustom":
            ns = tuple(data["NameServers"].split(","))
            self.checks.parent = Delegation(nameservers=ns, ds=False, registered=True)
            return xml('<DomainDNSSetCustomResult Domain="new.test" Updated="true"/>')
        assert command == "dns.setHosts"
        self.records += WWW
        return SAVED

    def provider(self) -> Namecheap:
        return Namecheap(self, api_user="demo", api_key=KEY, client_ip="192.0.2.12")


class CloudflareHTTP:
    def __init__(self) -> None:
        self.rows: list[dict[str, Any]] = []

    async def request(
        self,
        method: str,
        url: str,
        *,
        params: dict[str, str] | None,
        json: object,
        follow_redirects: bool,
    ) -> Response:
        assert not follow_redirects
        if url == "https://api.cloudflare.com/client/v4/zones":
            assert method == "GET" and params and params["account.id"] == "account"
            return page(dict(ZONE, name_servers=TARGET, type="full"))
        assert url == "https://api.cloudflare.com/client/v4/zones/z/dns_records"
        if method == "GET":
            assert params
            n = int(params["page"])
            return page(*self.rows[n - 1 : n], number=n, total=len(self.rows))
        assert method == "POST" and isinstance(json, dict)
        row = dict(json, id=str(len(self.rows) + 1))
        self.rows.append(row)
        return success(row)


async def test_a06_migrate_namecheap_to_cloudflare_through_http() -> None:
    checks = Probe()
    origin = NamecheapHTTP(checks)
    target = CloudflareHTTP()
    api = origin.provider()
    flow = DomainFlow(
        dns=Cloudflare(target, account_id="account").dns,
        registrar=api.registrar,
        source_dns=api.dns,
        checks=checks,
        clock=Time(),
    )
    plan = await flow.plan(MigrateRequest(domain=NAME))
    assert not target.rows and not origin.writes
    assert {"email_forwarding", "dynamic_dns", "url_forwarding"} <= set(plan.warnings)
    result = await flow.apply(plan.confirm(*plan.confirmations))
    assert result.status == "succeeded"
    assert KEY not in result.model_dump_json()
    assert [(r["type"], r["content"], r["ttl"]) for r in target.rows] == [
        ("TXT", '"a & b"', 60),
        ("MX", "mail.new.test", 300),
    ]
    assert target.rows[1]["priority"] == 5
    assert [w["NameServers"] for w in origin.writes] == [",".join(TARGET)]


async def test_a12_namecheap_connect_preserves_mail_and_repeated_call_skips_sethosts() -> None:
    checks = Probe()
    origin = NamecheapHTTP(checks)
    for _ in range(2):
        flow = DomainFlow(dns=origin.provider().dns, checks=checks, clock=Time())
        result = await flow.connect(NAME, hosts=("www",), target="192.0.2.3")
        assert result.status == "succeeded"
        assert KEY not in result.model_dump_json()
    (fields,) = origin.writes
    assert fields["Command"] == "namecheap.domains.dns.setHosts"
    assert fields["Address1"] == "mail.new.test." and fields["MXPref1"] == "5"
    assert fields["Address2"] == "a & b"
    assert fields["HostName3"] == "www" and fields["Address3"] == "192.0.2.3"
    assert checks.log == ["www.new.test", "www.new.test"]
