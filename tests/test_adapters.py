"""A02, A04, A06, A08, A09, A10, A15, A18. No external clients or network."""

import json
from dataclasses import dataclass, field
from typing import Any

import pytest

from domainflow.models import Access, Change, DomainFlowError, Record, Zone
from domainflow.providers import Cloudflare, Namecheap

pytestmark = pytest.mark.asyncio

NS = ("ns1.example.org", "ns2.example.org")
ZONE = {
    "id": "z",
    "name": "new.test",
    "account": {"id": "account"},
    "status": "active",
    "name_servers": NS,
}
A = {"id": "a", "name": "new.test", "type": "A", "content": "192.0.2.1", "ttl": 1, "proxied": True}
NAME = "new.test"
NC_ZONE = Zone(
    id=NAME, name=NAME, provider="namecheap", account_id="demo", nameservers=NS, active=True
)
CF_ZONE = NC_ZONE.model_copy(update={"provider": "cloudflare", "account_id": "account", "id": "z"})


@dataclass
class Response:
    content: bytes
    status_code: int = 200
    headers: dict[str, str] = field(default_factory=dict)


class Client:
    def __init__(self, *responses: Response | Exception) -> None:
        self.responses = iter(responses)
        self.calls: list[tuple[str, str, dict[str, Any]]] = []

    async def request(self, method: str, url: str, **kwargs: object) -> Response:
        self.calls.append((method, url, kwargs))
        response = next(self.responses)
        if isinstance(response, Exception):
            raise response
        return response


def cf(client: Client) -> Cloudflare:
    return Cloudflare(client, account_id="account").dns


def success(result: object, **kwargs: object) -> Response:
    return Response(json.dumps({"success": True, "result": result, **kwargs}).encode())


def page(*items: object, number: int = 1, total: int = 1) -> Response:
    return success(
        items,
        result_info={
            "page": number,
            "count": len(items),
            "total_count": total,
            "total_pages": total,
            "per_page": 1,
        },
    )


async def test_cloudflare_pages_and_changes() -> None:
    txt = {"id": "txt", "name": "_acme.new.test", "type": "TXT", "ttl": 60, "content": '"a" "b"'}
    mx = {
        "id": "mx",
        "name": NAME,
        "type": "MX",
        "content": "mail.new.test",
        "ttl": 300,
        "priority": 10,
    }
    client = Client(
        page(ZONE),
        page(A, total=3),
        page(txt, number=2, total=3),
        page(mx, number=3, total=3),
        success(A),
        success(A),
        success({"id": "a"}),
    )
    dns = cf(client)
    assert await dns.list_zones() == (CF_ZONE,)
    snapshot = await dns.read_zone(CF_ZONE)
    assert snapshot.complete
    a, text, mail = snapshot.records
    assert a.proxied and a.ttl is None
    assert text.content == "ab"
    assert mail.priority == 10
    assert client.calls[0][2]["params"]["account.id"] == "account"
    assert client.calls[3][2]["params"]["page"] == "3"
    after = Record(name=NAME, type="A", content="192.0.2.2", comment="my site")
    await dns.apply_change(snapshot, Change(after=after))
    await dns.apply_change(snapshot, Change(before=a, after=after))
    await dns.apply_change(snapshot, Change(before=a))
    assert [call[0] for call in client.calls[4:]] == ["POST", "PATCH", "DELETE"]
    assert client.calls[-1][1].endswith("/zones/z/dns_records/a")
    assert client.calls[-2][2]["json"] == {
        "name": NAME,
        "type": "A",
        "content": "192.0.2.2",
        "comment": "my site",
        "ttl": 1,
        "proxied": False,
    }


async def test_cloudflare_zone_lifecycle() -> None:
    client = Client(success(ZONE), success({"id": "z"}), success({"id": "z"}))
    dns = cf(client)
    assert await dns.create_zone(NAME) == CF_ZONE
    await dns.request_activation(CF_ZONE)
    await dns.delete_zone(CF_ZONE)
    assert client.calls[0][2]["json"] == {
        "name": NAME,
        "type": "full",
        "account": {"id": "account"},
    }
    assert client.calls[1][1].endswith("/zones/z/activation_check")
    assert [c[0] for c in client.calls] == ["POST", "PUT", "DELETE"]


@pytest.mark.parametrize(
    "last", [page(A, total=2), page(A, total=2, number=2), page(number=2, total=2), success([])]
)
async def test_cloudflare_incomplete_pages(last: Response) -> None:
    with pytest.raises(DomainFlowError):
        await cf(Client(page(A, total=2), last)).read_zone(CF_ZONE)


@pytest.mark.parametrize(
    ("response", "code"),
    [
        (Response(b"", 401), "unauthorized"),
        (Response(b"", 403), "forbidden"),
        (Response(b"", 404), "not_found"),
        (Response(b"", 429, {"Retry-After": "7"}), "rate_limit"),
        (Response(b"", 500), "network_error"),
        (Response(b'{"success":false,"errors":[{"message":"secret"}]}'), "provider_error"),
        (Response(b"secret"), "invalid_response"),
        (TimeoutError("secret"), "network_error"),
        (page(dict(ZONE, account={"id": "wrong"})), "stale_plan"),
    ],
)
async def test_cloudflare_errors(response: Response | Exception, code: str) -> None:
    with pytest.raises(DomainFlowError) as error:
        await cf(Client(response)).list_zones()
    assert error.value.code == code
    assert "secret" not in str(error.value)
    if code == "rate_limit":
        assert error.value.retry_after == 7


async def test_unknown_mutation_has_no_retries() -> None:
    client = Client(OSError("secret"))
    with pytest.raises(DomainFlowError) as error:
        await cf(client).delete_zone(CF_ZONE)
    assert error.value.outcome == "unknown"
    assert len(client.calls) == 1


def nc(client: Client) -> Namecheap:
    return Namecheap(client, api_user="demo", api_key="example", client_ip="192.0.2.12")


def xml(result: str) -> Response:
    return Response(
        (
            '<ApiResponse Status="OK" xmlns="https://api.namecheap.com/xml.response">'
            f"<Errors/><CommandResponse>{result}</CommandResponse></ApiResponse>"
        ).encode()
    )


def nameservers(ours: str = "true") -> Response:
    return xml(
        f'<DomainDNSGetListResult Domain="new.test" IsUsingOurDNS="{ours}">'
        "<Nameserver>NS1.EXAMPLE.ORG.</Nameserver><Nameserver>ns2.example.org</Nameserver>"
        "</DomainDNSGetListResult>"
    )


async def test_namecheap_registrar_and_dns() -> None:
    listing = xml(
        '<DomainGetListResult><Domain Name="new.test" IsOurDNS="true"/>'
        '<Domain Name="other.test" IsOurDNS="false"/></DomainGetListResult><Paging>'
        "<CurrentPage>1</CurrentPage><PageSize>100</PageSize><TotalItems>2</TotalItems></Paging>"
    )
    client = Client(
        listing,
        listing,
        nameservers(),
        nameservers("false"),
        nameservers(),
        xml('<DomainDNSSetCustomResult Domain="new.test" Updated="true"/>'),
    )
    registrar = nc(client).registrar
    assert [r.domain for r in await registrar.list_domains()] == [NAME, "other.test"]
    assert [z.name for z in await nc(client).dns.list_zones()] == [NAME]
    assert await nc(client).dns.find_zone(NAME) == NC_ZONE
    assert await nc(client).dns.find_zone(NAME) is None
    assert await registrar.get_nameservers(NAME) == NS
    await registrar.set_nameservers(NAME, NS)
    method, url, kwargs = client.calls[-1]
    assert method == "POST" and "?" not in url
    assert kwargs["data"] == {
        "ApiUser": "demo",
        "ApiKey": "example",
        "UserName": "demo",
        "ClientIp": "192.0.2.12",
        "Command": "namecheap.domains.dns.setCustom",
        "SLD": "new",
        "TLD": "test",
        "NameServers": ",".join(NS),
    }


MAIL = (
    '<Host HostId="10" Name="@" Type="MX" Address="mail.new.test." MXPref="5" TTL="300"/>'
    '<host HostID="11" Name="_test" Type="TXT" Address="a &amp; b" TTL="60"/>'
)
WWW = '<Host HostId="12" Name="www" Type="A" Address="192.0.2.3" TTL="1800"/>'
CHANGE = Change(after=Record(name="www.new.test", type="A", content="192.0.2.3"))


def hosts(records: str = MAIL, mode: str = "MX") -> Response:
    return xml(
        f'<DomainDNSGetHostsResult Domain="new.test" IsUsingOurDNS="true" '
        f'EmailType="{mode}">{records}</DomainDNSGetHostsResult>'
    )


SAVED = xml('<DomainDNSSetHostsResult Domain="new.test" IsSuccess="true"/>')


async def test_namecheap_detects_replacement_with_identical_content() -> None:
    replaced = WWW.replace('HostId="12"', 'HostId="22"')
    client = Client(hosts(WWW + MAIL), hosts(MAIL + WWW), hosts(MAIL + replaced))
    dns = nc(client).dns
    snapshot = await dns.read_zone(NC_ZONE)
    reordered = await dns.read_zone(NC_ZONE)
    assert snapshot.revision == reordered.revision
    with pytest.raises(DomainFlowError, match="stale_plan"):
        await dns.apply_change(snapshot, Change(before=snapshot.records[0]))
    assert len(client.calls) == 3
    assert all(c[2]["data"]["Command"].endswith(".getHosts") for c in client.calls)


async def test_namecheap_revision_tracks_payload_but_permits_new_ids_after_write() -> None:
    reassigned = MAIL.replace('HostId="10"', 'HostId="100"')
    client = Client(
        hosts(),
        hosts(MAIL.replace("a &amp; b", "changed")),
        hosts(),
        SAVED,
        hosts(WWW + reassigned),
    )
    dns = nc(client).dns
    before = await dns.read_zone(NC_ZONE)
    changed = await dns.read_zone(NC_ZONE)
    assert before.revision and before.revision != changed.revision
    await dns.apply_change(before, CHANGE)
    assert len(client.calls) == 5


async def test_namecheap_preserves_every_host_and_checks_result() -> None:
    client = Client(hosts(), hosts(), SAVED, hosts(WWW + MAIL), hosts(WWW + MAIL), hosts())
    dns = nc(client).dns
    snapshot = await dns.read_zone(NC_ZONE)
    assert snapshot.complete and snapshot.records[0].priority == 5
    await dns.apply_change(snapshot, CHANGE)
    data = client.calls[2][2]["data"]
    assert data["Command"] == "namecheap.domains.dns.setHosts"
    assert data["EmailType"] == "MX"
    assert (data["HostName1"], data["Address1"], data["MXPref1"]) == ("@", "mail.new.test.", "5")
    assert data["Address2"] == "a & b"
    assert data["HostName3"] == "www"
    updated = await dns.read_zone(NC_ZONE)
    with pytest.raises(DomainFlowError, match="stale_plan"):
        await dns.apply_change(updated, Change(before=updated.records[0]))
    assert len(client.calls) == 6


@pytest.mark.parametrize(
    "response",
    [
        hosts(mode="FWD"),
        hosts("<Extra/>"),
        hosts('<Host HostId="1" Name="@" Type="URL" Address="https://new.test" TTL="60"/>'),
        hosts('<Host HostId="1" Name="@" Type="A" Address="192.0.2.2"/>'),
        hosts(WWW.replace('HostId="12"', "")),
        hosts(WWW + WWW),
    ],
)
async def test_namecheap_unsafe_snapshot_never_writes(response: Response) -> None:
    client = Client(response)
    dns = nc(client)
    with pytest.raises(DomainFlowError):
        await dns.apply_change(await dns.read_zone(NC_ZONE), CHANGE)
    assert len(client.calls) == 1


@pytest.mark.parametrize(
    "response",
    [
        Response(b"bad xml"),
        xml(""),
        nameservers("false"),
        xml('<DomainDNSGetHostsResult Domain="other.test" IsUsingOurDNS="true"/>'),
        xml('<DomainDNSGetHostsResult Domain="new.test" IsUsingOurDNS="false"/>'),
    ],
)
async def test_namecheap_incomplete_is_not_empty(response: Response) -> None:
    with pytest.raises(DomainFlowError):
        await nc(Client(response)).read_zone(NC_ZONE)


async def test_namecheap_absence_errors_and_rate_limit() -> None:
    def error(number: int) -> Response:
        return Response(
            (
                f'<ApiResponse Status="ERROR"><Errors><Error Number="{number}">'
                "secret</Error></Errors></ApiResponse>"
            ).encode()
        )

    api = nc(
        Client(
            error(2019166),
            error(2016166),
            Response(b"", 429, {"retry-after": "11"}),
            TimeoutError("secret"),
        )
    )
    assert await api.find_zone(NAME) is None
    with pytest.raises(DomainFlowError, match="forbidden") as exc:
        await api.get_nameservers(NAME)
    assert "secret" not in str(exc.value)
    with pytest.raises(DomainFlowError) as exc:
        await api.list_domains()
    assert exc.value.retry_after == 11
    with pytest.raises(DomainFlowError) as exc:
        await api.set_nameservers(NAME, NS)
    assert exc.value.outcome == "unknown"


async def test_access_denied_prevents_network_writes() -> None:
    client = Client()
    with pytest.raises(DomainFlowError, match="forbidden"):
        await cf(client).delete_zone(CF_ZONE.model_copy(update={"access": Access.DENIED}))
    assert client.calls == []


async def test_cloudflare_non_site_records_and_empty_zone() -> None:
    client = Client(page(total=0), success({"id": "txt"}), success({"id": "mail"}))
    dns = cf(client)
    snapshot = await dns.read_zone(CF_ZONE)
    assert snapshot.complete and not snapshot.records
    text = Record(name=NAME, type="TXT", content='v=x "test"')
    mail = Record(name=NAME, type="MX", content="mail.new.test", priority=10)
    await dns.apply_change(snapshot, Change(after=text))
    await dns.apply_change(snapshot, Change(after=mail))
    assert client.calls[1][2]["json"]["content"] == json.dumps(text.content)
    assert client.calls[2][2]["json"]["priority"] == 10
    with pytest.raises(DomainFlowError, match="stale_plan"):
        await dns.apply_change(snapshot, Change(before=text))
    with pytest.raises(DomainFlowError, match="unsupported_record"):
        await dns.apply_change(
            snapshot, Change(after=text.model_copy(update={"name": "else.test"}))
        )
    assert len(client.calls) == 3


@pytest.mark.parametrize(
    "row",
    [
        dict(A, type="MX"),
        dict(A, type="TXT", content='"abc" 1'),
        dict(A, name="other.test"),
        dict(A, id="../../"),
    ],
)
async def test_cloudflare_invalid_data(row: dict[str, object]) -> None:
    with pytest.raises(DomainFlowError):
        await cf(Client(page(row))).read_zone(CF_ZONE)


@pytest.mark.parametrize(
    ("kind", "content"),
    [("A", "192.0.2.1"), ("AAAA", "2001:db8::1"), ("CNAME", "origin.test")],
)
@pytest.mark.parametrize("proxy", [{}, {"proxied": "false"}, {"proxied": 0}, {"proxied": None}])
async def test_cloudflare_requires_explicit_proxy_flag(
    kind: str, content: str, proxy: dict[str, object]
) -> None:
    row = {"id": "a", "name": NAME, "type": kind, "content": content, "ttl": 1, **proxy}
    with pytest.raises(DomainFlowError, match="invalid_response"):
        await cf(Client(page(row))).read_zone(CF_ZONE)


@pytest.mark.parametrize(
    "extra",
    [
        {
            "type": "CNAME",
            "content": "origin.test",
            "proxied": False,
            "settings": {"flatten_cname": True},
        },
        {"settings": {"ipv4_only": True}},
        {"settings": {"ipv6_only": True}},
        {"private_routing": True},
    ],
)
async def test_cloudflare_cannot_transfer_special_routing(extra: dict[str, object]) -> None:
    with pytest.raises(DomainFlowError, match="unsupported_record_settings"):
        await cf(Client(page({**A, **extra}))).read_zone(CF_ZONE)


async def test_cloudflare_explicit_dns_only_and_default_settings() -> None:
    row = dict(A, proxied=False, settings={"ipv4_only": False, "ipv6_only": False})
    snapshot = await cf(Client(page(row))).read_zone(CF_ZONE)
    assert snapshot.complete and not snapshot.records[0].proxied


async def test_cloudflare_refuses_wrong_identity_or_permissions() -> None:
    client = Client(success(dict(ZONE, name="another.test")), page({"id": "x"}), success({}))
    dns = cf(client)
    with pytest.raises(DomainFlowError, match="stale_plan"):
        await dns.read_zone(NC_ZONE)
    with pytest.raises(DomainFlowError, match="forbidden"):
        await Cloudflare(client, account_id="a", create_access=Access.DENIED).create_zone(NAME)
    with pytest.raises(DomainFlowError, match="stale_plan") as error:
        await dns.create_zone(NAME)
    assert error.value.outcome == "unknown"
    with pytest.raises(DomainFlowError, match="invalid_response"):
        await dns.list_zones()
    with pytest.raises(DomainFlowError, match="invalid_response"):
        await dns.request_activation(CF_ZONE)


@pytest.mark.parametrize(
    ("response", "code"),
    [
        (xml('<DomainDNSSetCustomResult Domain="new.test" Updated="false"/>'), "provider_error"),
        (Response(b"", 403), "forbidden"),
        (Response(b"", 503), "network_error"),
        (Response(b"<!DOCTYPE data><ApiResponse/>"), "invalid_response"),
        (Response(b"<Wrong/>"), "invalid_response"),
        (Response(b'<ApiResponse Status="ERROR"/>'), "invalid_response"),
    ],
)
async def test_namecheap_failed_mutations(response: Response, code: str) -> None:
    client = Client(response)
    with pytest.raises(DomainFlowError, match=code):
        await nc(client).set_nameservers(NAME, NS)
    assert len(client.calls) == 1


async def test_namecheap_blocks_invalid_mutations() -> None:
    client = Client(hosts())
    api = nc(client)
    snap = await api.read_zone(NC_ZONE)
    with pytest.raises(DomainFlowError, match="stale_plan"):
        await api.read_zone(CF_ZONE)
    with pytest.raises(DomainFlowError, match="forbidden"):
        await api.apply_change(
            snap.model_copy(update={"zone": NC_ZONE.model_copy(update={"access": Access.DENIED})}),
            CHANGE,
        )
    with pytest.raises(DomainFlowError, match="forbidden"):
        await Namecheap(
            client, api_key="example", api_user="demo", client_ip="192.0.2.2", access=Access.DENIED
        ).set_nameservers(NAME, NS)
    with pytest.raises(DomainFlowError, match="invalid_nameservers"):
        await api.set_nameservers(NAME, (NS[0],))
    mail = snap.records[0].model_copy(update={"priority": None})
    with pytest.raises(DomainFlowError, match="stale_plan"):
        await api.apply_change(snap, Change(before=mail))
    for record in (mail, mail.model_copy(update={"type": "URL"})):
        with pytest.raises(DomainFlowError, match="unsupported_record"):
            await api.apply_change(snap, Change(after=record))
    assert len(client.calls) == 1


@pytest.mark.parametrize(
    ("response", "outcome"), [(hosts(), "partial"), (TimeoutError(), "unknown")]
)
async def test_namecheap_uncertain_after_write(
    response: Response | Exception, outcome: str
) -> None:
    client = Client(hosts(), hosts(), SAVED, response)
    api = nc(client)
    with pytest.raises(DomainFlowError) as error:
        await api.apply_change(await api.read_zone(NC_ZONE), CHANGE)
    assert error.value.outcome == outcome
    assert len(client.calls) == 4


async def test_namecheap_pagination() -> None:
    def listing(name: str, page: int) -> Response:
        return xml(
            f'<DomainGetListResult><Domain Name="{name}"/></DomainGetListResult>'
            f"<Paging><CurrentPage>{page}</CurrentPage><PageSize>1</PageSize>"
            "<TotalItems>2</TotalItems></Paging>"
        )

    first = listing(NAME, 1)
    second = listing("other.test", 2)
    client = Client(
        first,
        second,
        first,
        first,
        first,
        listing(NAME, 2),
        first,
        second,
        xml('<DomainDNSGetListResult Domain="new.test"/>'),
    )
    api = nc(client)
    assert [d.domain for d in await api.list_domains()] == [NAME, "other.test"]
    assert client.calls[1][2]["data"]["Page"] == "2"
    for _ in range(2):
        with pytest.raises(DomainFlowError, match="incomplete_page"):
            await api.list_domains()
    with pytest.raises(DomainFlowError, match="invalid_response"):
        await api.list_zones()
    with pytest.raises(DomainFlowError, match="invalid_response"):
        await api.get_nameservers(NAME)


async def test_cloudflare_exact_zone_search() -> None:
    client = Client(
        page(ZONE),
        page(total=0),
        page(dict(ZONE, name="other.test")),
        page(ZONE, total=2),
        page(dict(ZONE, id="z2"), number=2, total=2),
    )
    dns = cf(client)
    assert await dns.find_zone("NEW.TEST.") == CF_ZONE
    assert client.calls[0][2]["params"]["name"] == NAME
    assert await dns.find_zone(NAME) is None
    with pytest.raises(DomainFlowError, match="stale_plan"):
        await dns.find_zone(NAME)
    with pytest.raises(DomainFlowError, match="ambiguous_zone"):
        await dns.find_zone(NAME)


async def test_namecheap_service_flags_and_partial_responses() -> None:
    locked = xml(
        '<DomainGetListResult><Domain Name="new.test" IsLocked="true"/>'
        "</DomainGetListResult><Paging><CurrentPage>1</CurrentPage>"
        "<PageSize>100</PageSize><TotalItems>1</TotalItems></Paging>"
    )
    missing = xml('<DomainDNSGetHostsResult Domain="new.test" IsUsingOurDNS="true" HostCount="1"/>')
    dynamic = hosts(WWW.replace("/>", ' IsDDNSEnabled="true" IsActive="false"/>'))
    client = Client(locked, missing, dynamic)
    api = nc(client)
    assert (await api.list_domains())[0].access == Access.DENIED
    with pytest.raises(DomainFlowError, match="invalid_response"):
        await api.read_zone(NC_ZONE)
    snapshot = await api.read_zone(NC_ZONE)
    assert snapshot.risks == ("dynamic_dns", "inactive_record")
    with pytest.raises(DomainFlowError, match="unsafe_rewrite"):
        await api.apply_change(snapshot, CHANGE)
    assert len(client.calls) == 3


@pytest.mark.parametrize("attribute", ["page", "per_page", "count", "total_count", "total_pages"])
async def test_cloudflare_rejects_boolean_paging(attribute: str) -> None:
    data = json.loads(page(A).content)
    data["result_info"][attribute] = True
    with pytest.raises(DomainFlowError, match="incomplete_page"):
        await cf(Client(Response(json.dumps(data).encode()))).read_zone(CF_ZONE)


@pytest.mark.parametrize(
    "row",
    [
        dict(A, zone_id="other"),
        dict(A, zone_name="other.test"),
        dict(A, type="MX", content="mail.new.test", priority=True, proxied=False),
        dict(A, type="TXT", content="test"),
    ],
)
async def test_cloudflare_record_scope_and_settings(row: dict[str, object]) -> None:
    with pytest.raises(DomainFlowError):
        await cf(Client(page(row))).read_zone(CF_ZONE)


@pytest.mark.parametrize(
    "row",
    [
        dict(ZONE, type="partial"),
        dict(ZONE, type="secondary"),
        dict(ZONE, status="deactivated"),
        dict(ZONE, paused=True),
        dict(ZONE, name_servers=[NS[0], NS[0]]),
    ],
)
async def test_cloudflare_unusable_zone_does_not_look_ready(row: dict[str, object]) -> None:
    with pytest.raises(DomainFlowError):
        await cf(Client(page(row))).find_zone(NAME)


async def test_cloudflare_write_checks_returned_identity_and_errors() -> None:
    wrong = success({"id": "other"})
    client = Client(page(A), wrong, wrong, success({"id": "z"}, errors=[{"message": "secret"}]))
    dns = cf(client)
    snapshot = await dns.read_zone(CF_ZONE)
    with pytest.raises(DomainFlowError) as exc:
        await dns.apply_change(snapshot, Change(before=snapshot.records[0]))
    assert exc.value.outcome == "unknown"
    for _ in range(2):
        with pytest.raises(DomainFlowError) as exc:
            await dns.delete_zone(CF_ZONE)
        assert exc.value.outcome == "unknown" and "secret" not in str(exc.value)
    assert len(client.calls) == 4


@pytest.mark.parametrize(
    "response",
    [
        xml('<DomainDNSGetHostsResult Domain="new.test" IsUsingOurDNS="true"/>' * 2),
        xml(
            '<DomainDNSGetHostsResult Domain="new.test" IsUsingOurDNS="true">'
            "truncated</DomainDNSGetHostsResult>"
        ),
        hosts(WWW.replace("/>", ' IsDDNSEnabled="unknown"/>')),
        hosts(WWW.replace("/>", "><Extra/></Host>")),
        hosts(WWW.replace('Type="A"', 'Type="MX"')),
    ],
)
async def test_namecheap_ambiguous_hosts_never_authorize_rewrite(response: Response) -> None:
    client = Client(response)
    with pytest.raises(DomainFlowError, match="invalid_response"):
        await nc(client).read_zone(NC_ZONE)
    assert len(client.calls) == 1


async def test_namecheap_mail_mode_must_agree_with_records() -> None:
    snapshot = await nc(Client(hosts(mode="NONE"))).read_zone(NC_ZONE)
    assert "namecheap_email" in snapshot.risks


@pytest.mark.parametrize(
    "body",
    [
        "<Nameserver>ns1.example.org</Nameserver><Nameserver>NS1.EXAMPLE.ORG.</Nameserver>",
        "<Nameserver>ns1.example.org</Nameserver><Invalid/>",
        "<Nameserver>ns1.example.org</Nameserver>",
    ],
)
async def test_namecheap_incomplete_ns_set_is_unknown(body: str) -> None:
    response = xml(
        '<DomainDNSGetListResult Domain="new.test" IsUsingOurDNS="true">'
        f"{body}</DomainDNSGetListResult>"
    )
    with pytest.raises(DomainFlowError, match="invalid_response"):
        await nc(Client(response)).get_nameservers(NAME)


@pytest.mark.parametrize("attr", ['User="unrelated"', 'IsLocked="unknown"', 'IsExpired="1"'])
async def test_namecheap_checks_owner_and_access_evidence(attr: str) -> None:
    listing = xml(
        f'<DomainGetListResult><Domain Name="new.test" {attr}/></DomainGetListResult>'
        "<Paging><CurrentPage>1</CurrentPage><PageSize>100</PageSize><TotalItems>1</TotalItems>"
        "</Paging>"
    )
    with pytest.raises(DomainFlowError):
        await nc(Client(listing)).list_domains()


async def test_bad_provider_data_does_not_attach_raw_exceptions() -> None:
    for dns, zone in (
        (cf(Client(page(dict(A, content="secret")))), CF_ZONE),
        (nc(Client(hosts(WWW.replace('TTL="1800"', 'TTL="secret"')))), NC_ZONE),
    ):
        with pytest.raises(DomainFlowError) as exc:
            await dns.read_zone(zone)
        assert exc.value.__context__ is None
        assert "secret" not in exc.value.failure("step").model_dump_json()


async def test_cloudflare_duplicate_json_result_does_not_hide_records() -> None:
    payload = page(total=0).content.replace(b'"result": []', b'"result": [{}], "result": []')
    with pytest.raises(DomainFlowError, match="invalid_response"):
        await cf(Client(Response(payload))).read_zone(CF_ZONE)


async def test_namecheap_conflicting_paging_and_command() -> None:
    listing = xml(
        "<DomainGetListResult/><Paging><CurrentPage>1</CurrentPage><PageSize>100</PageSize>"
        "<TotalItems>0</TotalItems><TotalItems>1</TotalItems></Paging>"
    )
    with pytest.raises(DomainFlowError, match="incomplete_page"):
        await nc(Client(listing)).list_domains()
    wrong = hosts().content.replace(
        b"<CommandResponse>", b'<CommandResponse Type="namecheap.domains.dns.getList">'
    )
    with pytest.raises(DomainFlowError, match="invalid_response"):
        await nc(Client(Response(wrong))).read_zone(NC_ZONE)
