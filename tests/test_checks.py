import asyncio
import ssl
import traceback
from collections.abc import Iterable
from typing import cast
from unittest.mock import AsyncMock, Mock

import dns.asyncresolver
import dns.exception
import dns.flags
import dns.message
import dns.rcode
import dns.rdatatype
import dns.resolver
import dns.rrset
import pytest

from domainflow.models import Delegation, DomainFlowError, Record
from domainflow.providers.checks import Checks, pinned_web_probe

SITE = "site.example"
SERVERS = ("ns1.example", "ns2.example")
SERVERS_IP = ("8.8.8.8", "8.8.4.4")
SITE_IP = "1.1.1.1"
SECOND_IP = "2606:4700:4700::1111"
SOA = dns.rrset.from_text(
    "example.", 300, "IN", "SOA", "ns1.example. admin.example. 1 7200 3600 86400 300"
)


def rr(name: str, rdtype: str, *values: str) -> dns.rrset.RRset:
    return dns.rrset.from_text(f"{name}.", 300, "IN", rdtype, *values)


def response(
    request: dns.message.Message,
    records: Iterable[dns.rrset.RRset] = (),
    authority: Iterable[dns.rrset.RRset] = (),
    *,
    aa: bool = True,
    rcode: dns.rcode.Rcode = dns.rcode.NOERROR,
) -> dns.message.QueryMessage:
    reply = cast("dns.message.QueryMessage", dns.message.make_response(request))
    if aa:
        reply.flags |= dns.flags.AA
    reply.set_rcode(rcode)
    reply.answer.extend(records)
    reply.authority.extend(authority)
    return cast("dns.message.QueryMessage", dns.message.from_wire(reply.to_wire()))


class Clients:
    def __init__(self) -> None:
        self.resolver = dns.asyncresolver.Resolver(configure=False)
        self.resolver.resolve = AsyncMock(side_effect=self.resolve)  # type: ignore[method-assign]
        self.answers: dict[tuple[str, str], list[dns.rrset.RRset] | Exception] = {
            ("example", "SOA"): [SOA],
            ("example", "NS"): [rr("example", "NS", "ns1.example.", "ns2.example.")],
            (SERVERS[0], "A"): [rr(SERVERS[0], "A", SERVERS_IP[0])],
            (SERVERS[1], "A"): [rr(SERVERS[1], "A", SERVERS_IP[1])],
            (SITE, "A"): [rr(SITE, "A", SITE_IP)],
        }
        self.query = AsyncMock(side_effect=self.direct)
        self.web = AsyncMock(return_value=True)
        self.rdap = AsyncMock()
        self.direct_answers: dict[str, list[dns.rrset.RRset]] = {}
        self.direct_authority: dict[str, list[dns.rrset.RRset]] = {}
        self.aa = True
        self.rcode = dns.rcode.NOERROR
        self.failed_servers: set[str] = set()

    async def resolve(
        self,
        name: dns.name.Name,
        rdtype: dns.rdatatype.RdataType,
        *_args: object,
        **_kwargs: object,
    ) -> dns.resolver.Answer:
        request = dns.message.make_query(name, rdtype)
        records = self.answers.get((name.to_text(omit_final_dot=True), rdtype.name), [])
        if isinstance(records, Exception):
            raise records
        if not records:
            negative = response(request, authority=[SOA])
            raise dns.resolver.NoAnswer(response=negative)  # type: ignore[no-untyped-call]
        return dns.resolver.Answer(name, rdtype, dns.rdataclass.IN, response(request, records))

    async def direct(
        self, request: dns.message.Message, address: str, request_timeout: float
    ) -> tuple[dns.message.Message, bool]:
        assert not request.flags & dns.flags.RD
        assert request_timeout > 0
        if address in self.failed_servers:
            raise OSError("example network failure")
        assert address in SERVERS_IP
        rdtype = request.question[0].rdtype.name
        return response(
            request,
            self.direct_answers.get(rdtype, []),
            self.direct_authority.get(rdtype, [SOA]),
            aa=self.aa,
            rcode=self.rcode,
        ), False

    def checks(self) -> Checks:
        return Checks(self.resolver, query=self.query, web=self.web)


@pytest.mark.asyncio
async def test_parent_requires_referral_and_authoritative_ds_evidence() -> None:
    clients = Clients()
    clients.direct_authority["NS"] = [rr(SITE, "NS", "ns2.example.", "NS1.example.")]
    checks = clients.checks()

    assert await checks.delegation("SITE.Example.") == Delegation(
        nameservers=SERVERS, ds=False, source="parent"
    )

    clients.direct_answers["DS"] = [
        rr(SITE, "DS", "60485 8 2 " + "a" * 64),
    ]
    assert (await checks.delegation(SITE)).ds is True

    clients.direct_answers.clear()
    clients.direct_authority["DS"] = [rr(SITE, "NS", "ns1.example.")]
    assert (await checks.delegation(SITE)).ds is None
    clients.direct_authority["DS"] = [
        rr(SITE, "SOA", "ns1.example. admin.example. 1 7200 3600 86400 300")
    ]
    assert (await checks.delegation(SITE)).ds is None


@pytest.mark.asyncio
async def test_parent_unknown_does_not_prove_clear_ds_or_registration() -> None:
    clients = Clients()
    clients.direct_authority["NS"] = [rr(SITE, "NS", "ns1.example.")]
    clients.failed_servers.add(SERVERS_IP[0])
    assert (await clients.checks().delegation(SITE)).ds is None

    clients.failed_servers.clear()
    clients.direct_authority["NS"] = [SOA]
    clients.rcode = dns.rcode.NXDOMAIN
    delegation = await clients.checks().delegation(SITE)
    assert delegation.nameservers == ()
    assert delegation.ds is False
    assert delegation.registered is None


@pytest.mark.asyncio
@pytest.mark.parametrize("divergent_record", ["NS", "DS"])
async def test_parent_checks_both_addresses_of_a_nameserver(divergent_record: str) -> None:
    clients = Clients()
    additional = "9.9.9.9"
    clients.answers[(SERVERS[0], "A")] = [rr(SERVERS[0], "A", SERVERS_IP[0], additional)]
    clients.direct_authority["NS"] = [rr(SITE, "NS", "ns1.example.")]

    async def query(
        request: dns.message.Message, address: str, request_timeout: float
    ) -> tuple[dns.message.Message, bool]:
        kind = request.question[0].rdtype.name
        if address == additional:
            if kind == "NS":
                target = "ns2.example." if divergent_record == "NS" else "ns1.example."
                return response(request, authority=[rr(SITE, "NS", target)], aa=False), False
            if divergent_record == "DS":
                return response(request, [rr(SITE, "DS", "60485 8 2 " + "a" * 64)]), False
            return response(request, authority=[SOA]), False
        return await clients.direct(request, address, request_timeout)

    checks = Checks(clients.resolver, query=query)
    if divergent_record == "NS":
        with pytest.raises(DomainFlowError, match="verification_unavailable"):
            await checks.delegation(SITE)
    else:
        assert (await checks.delegation(SITE)).ds is True


@pytest.mark.asyncio
@pytest.mark.parametrize("denial", ["nxdomain", "child_soa", "referral_with_ds"])
async def test_parent_does_not_infer_clear_ds_from_conflicting_evidence(denial: str) -> None:
    clients = Clients()
    clients.direct_authority["NS"] = [rr(SITE, "NS", "ns1.example.")]
    if denial == "referral_with_ds":
        clients.direct_authority["NS"].append(rr(SITE, "DS", "60485 8 2 " + "a" * 64))

    async def query(
        request: dns.message.Message, address: str, request_timeout: float
    ) -> tuple[dns.message.Message, bool]:
        if request.question[0].rdtype == dns.rdatatype.DS:
            authority = [SOA]
            if denial == "child_soa":
                authority.append(
                    rr(SITE, "SOA", "ns1.example. admin.example. 1 7200 3600 86400 300")
                )
            rcode = dns.rcode.NXDOMAIN if denial == "nxdomain" else dns.rcode.NOERROR
            return response(request, authority=authority, rcode=rcode), False
        return await clients.direct(request, address, request_timeout)

    observed = await Checks(clients.resolver, query=query).delegation(SITE)
    assert observed.ds is (True if denial == "referral_with_ds" else None)


@pytest.mark.asyncio
async def test_rdap_is_fallback_when_parent_cannot_be_verified() -> None:
    clients = Clients()
    clients.direct_answers["NS"] = [rr(SITE, "NS", "ns1.example.")]
    clients.direct_authority["NS"] = []
    clients.rdap.return_value = Delegation(nameservers=SERVERS, registered=True)
    checks = Checks(clients.resolver, query=clients.query, rdap=clients.rdap)
    result = await checks.delegation(SITE)
    assert result.source == "rdap"
    assert result.registered
    assert result.ds is None
    clients.rdap.assert_awaited_once_with(SITE)
    with pytest.raises(DomainFlowError):
        await clients.checks().delegation(SITE)


@pytest.mark.asyncio
async def test_dns_only_checks_authoritative_and_recursive_values() -> None:
    clients = Clients()
    clients.direct_answers["A"] = [rr(SITE, "A", SITE_IP)]
    checks = clients.checks()
    wanted = (Record(name=SITE, type="A", content=SITE_IP),)
    assert await checks.dns(SITE, wanted, SERVERS)
    clients.answers[(SITE, "A")] = [rr(SITE, "A", "1.0.0.1")]
    assert not await checks.dns(SITE, wanted, SERVERS)
    clients.direct_answers["AAAA"] = [rr(SITE, "AAAA", "2606:4700:4700::1111")]
    assert not await checks.dns(SITE, wanted, SERVERS)


@pytest.mark.asyncio
async def test_proxied_dns_uses_published_addresses() -> None:
    clients = Clients()
    clients.direct_answers["A"] = [rr(SITE, "A", SITE_IP)]
    expected = (Record(name=SITE, type="A", content="192.0.2.3", proxied=True),)
    assert await clients.checks().dns(SITE, expected, SERVERS)
    clients.answers[(SITE, "A")] = [rr(SITE, "A", "10.0.0.1")]
    assert not await clients.checks().dns(SITE, expected, SERVERS)
    clients.answers[(SITE, "A")] = [rr(SITE, "A", "1.0.0.1")]
    assert not await clients.checks().dns(SITE, expected, SERVERS)
    clients.answers[(SITE, "A")] = [rr(SITE, "A", SITE_IP)]
    exposed_origin = (Record(name=SITE, type="A", content=SITE_IP, proxied=True),)
    assert not await clients.checks().dns(SITE, exposed_origin, SERVERS)
    clients.direct_answers.clear()
    assert not await clients.checks().dns(SITE, expected, SERVERS)


@pytest.mark.asyncio
async def test_proxied_dns_does_not_accept_a_published_origin_from_a_sibling_rrset() -> None:
    clients = Clients()
    clients.direct_answers["A"] = [rr(SITE, "A", SITE_IP)]
    clients.answers[(SITE, "AAAA")] = clients.direct_answers["AAAA"] = [rr(SITE, "AAAA", SECOND_IP)]
    expected = (
        Record(name=SITE, type="A", content="192.0.2.3", proxied=True),
        Record(name=SITE, type="AAAA", content=SECOND_IP),
    )
    assert not await clients.checks().dns(SITE, expected, SERVERS)


@pytest.mark.asyncio
async def test_cname_validation_and_flattening() -> None:
    clients = Clients()
    target = "target.example"
    wanted = (Record(name=SITE, type="CNAME", content=target),)
    cname = rr(SITE, "CNAME", target + ".")
    clients.direct_answers["CNAME"] = [cname]
    clients.direct_answers["A"] = [cname, rr(target, "A", SITE_IP)]
    clients.direct_answers["AAAA"] = [cname]
    clients.answers[(SITE, "CNAME")] = [cname]
    clients.answers[(SITE, "A")] = [cname, rr(target, "A", SITE_IP)]
    checks = clients.checks()
    assert await checks.dns(SITE, wanted, SERVERS)
    clients.direct_answers["CNAME"] = [rr(SITE, "CNAME", "other.example.")]
    assert not await checks.dns(SITE, wanted, SERVERS)

    clients.direct_answers = {"A": [rr(SITE, "A", SITE_IP)]}
    clients.answers.pop((SITE, "CNAME"))
    clients.answers[(SITE, "A")] = [rr(SITE, "A", SITE_IP)]
    clients.answers[(target, "A")] = [rr(target, "A", SITE_IP)]
    assert await checks.dns(SITE, wanted, SERVERS)
    clients.direct_answers["AAAA"] = [rr(SITE, "AAAA", "2001:db8::abcd")]
    assert not await checks.dns(SITE, wanted, SERVERS)
    clients.direct_answers["AAAA"] = [rr(SITE, "AAAA", "2606:4700:4700::1111")]
    clients.answers[(SITE, "AAAA")] = [rr(SITE, "AAAA", "2606:4700:4700::1111")]
    clients.answers[(target, "AAAA")] = [rr(target, "AAAA", "2606:4700:4700::1111")]
    assert await checks.dns(SITE, wanted, SERVERS)
    clients.answers[(SITE, "AAAA")] = [rr(SITE, "AAAA", "2001:db8::abcd")]
    assert not await checks.dns(SITE, wanted, SERVERS)
    clients.answers[(SITE, "AAAA")] = clients.answers[(target, "AAAA")]
    clients.answers[(target, "A")] = [rr(target, "A", "1.0.0.1")]
    assert not await checks.dns(SITE, wanted, SERVERS)


@pytest.mark.asyncio
async def test_cleanup_checks_authority_even_with_a_stale_recursive_answer() -> None:
    clients = Clients()
    checks = clients.checks()
    assert await checks.dns(SITE, (), SERVERS)
    clients.direct_answers["A"] = [rr(SITE, "A", SITE_IP)]
    assert not await checks.dns(SITE, (), SERVERS)
    clients.direct_answers.clear()
    clients.aa = False
    with pytest.raises(DomainFlowError):
        await checks.dns(SITE, (), SERVERS)
    with pytest.raises(DomainFlowError):
        await checks.dns(SITE, (), ())


@pytest.mark.asyncio
async def test_web_probes_only_explicit_public_destinations() -> None:
    clients = Clients()
    checks = clients.checks()
    assert await checks.http("SITE.Example.")
    clients.web.assert_awaited_once_with(SITE, SITE_IP, tls=False, certificate_only=False)
    assert await checks.https(SITE)
    clients.web.assert_awaited_with(SITE, SITE_IP, tls=True, certificate_only=False)
    assert await checks.certificate(SITE)
    clients.web.assert_awaited_with(SITE, SITE_IP, tls=True, certificate_only=True)

    clients.web.reset_mock()
    clients.answers[(SITE, "A")] = [rr(SITE, "A", "10.0.0.1")]
    clients.answers[(SITE, "AAAA")] = [rr(SITE, "AAAA", "::ffff:127.0.0.1")]
    assert not await checks.http(SITE)
    clients.web.assert_not_awaited()


@pytest.mark.asyncio
async def test_invalid_hosts_and_unavailable_web_are_safe() -> None:
    clients = Clients()
    checks = clients.checks()
    with pytest.raises(DomainFlowError):
        await checks.http("https://site.example/")
    with pytest.raises(DomainFlowError):
        await Checks(clients.resolver).http(SITE)
    clients.web.assert_not_awaited()


@pytest.mark.asyncio
async def test_recursive_transport_error_is_sanitized() -> None:
    clients = Clients()
    failure = dns.exception.Timeout("secret token")  # type: ignore[no-untyped-call]
    clients.answers[(SITE, "A")] = failure
    with pytest.raises(DomainFlowError) as error:
        await clients.checks().http(SITE)
    assert "secret token" not in str(error.value)
    assert error.value.retryable


@pytest.mark.asyncio
@pytest.mark.parametrize("source", ["web", "rdap", "resolver", "query"])
async def test_transport_callback_errors_are_sanitized(source: str) -> None:
    clients = Clients()
    failure = RuntimeError("sensitive-request-token")
    checks = Checks(clients.resolver, query=clients.query, web=clients.web, rdap=clients.rdap)
    if source == "web":
        clients.web.side_effect = failure
    elif source == "rdap":
        clients.direct_authority["NS"] = []
        clients.rdap.side_effect = failure
    elif source == "resolver":
        clients.answers[(SITE, "A")] = failure
    else:
        clients.query.side_effect = failure
    with pytest.raises(DomainFlowError) as error:
        if source == "rdap":
            await checks.delegation(SITE)
        elif source == "query":
            await checks.dns(SITE, (), SERVERS)
        else:
            await checks.http(SITE)
    assert error.value.code == "verification_unavailable"
    assert error.value.retryable
    assert "sensitive-request-token" not in "".join(traceback.format_exception(error.value))


@pytest.mark.asyncio
async def test_web_cancellation_is_propagated() -> None:
    clients = Clients()
    clients.web.side_effect = asyncio.CancelledError
    with pytest.raises(asyncio.CancelledError):
        await clients.checks().http(SITE)


@pytest.mark.asyncio
async def test_web_tries_other_public_address_after_timeout() -> None:
    clients = Clients()
    clients.answers[(SITE, "AAAA")] = [rr(SITE, "AAAA", SECOND_IP)]
    clients.web.side_effect = [TimeoutError(), True]

    assert await clients.checks().http(SITE)
    assert [call.args[1] for call in clients.web.await_args_list] == [SITE_IP, SECOND_IP]


@pytest.mark.asyncio
async def test_dns_finishes_pending_queries_before_reporting_transport_failure() -> None:
    clients = Clients()
    pending = asyncio.Event()
    finished = asyncio.Event()
    suspended: asyncio.Task[object] | None = None

    async def query(
        request: dns.message.Message, address: str, request_timeout: float
    ) -> tuple[dns.message.Message, bool]:
        nonlocal suspended
        if address == SERVERS_IP[0] and request.question[0].rdtype == dns.rdatatype.A:
            suspended = asyncio.current_task()
            pending.set()
            try:
                await asyncio.Event().wait()
            finally:
                finished.set()
        if request.question[0].rdtype == dns.rdatatype.AAAA:
            await pending.wait()
            raise RuntimeError("transport failed")
        return await clients.direct(request, address, request_timeout)

    try:
        checks = Checks(clients.resolver, query=query)
        with pytest.raises(DomainFlowError, match="verification_unavailable"):
            await checks.dns(SITE, (), SERVERS)
        assert finished.is_set()
    finally:
        if suspended is not None:
            suspended.cancel()
            await asyncio.gather(suspended, return_exceptions=True)


@pytest.mark.parametrize("value", [0, -1, float("nan"), float("inf")])
def test_check_timeout_is_finite_and_positive(value: float) -> None:
    with pytest.raises(ValueError, match="positive and finite"):
        Checks(Clients().resolver, timeout=value)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("status", "ok"),
    [(b"HTTP/1.1 200 OK\r\n", True), (b"HTTP/1.0 302 Found\r\n", False), (b"", False)],
)
async def test_pinned_http_stops_after_the_first_response(
    monkeypatch: pytest.MonkeyPatch, status: bytes, ok: bool
) -> None:
    stream = Mock(readline=AsyncMock(return_value=status))
    writer = Mock(drain=AsyncMock())
    connect = AsyncMock(return_value=(stream, writer))
    monkeypatch.setattr(asyncio, "open_connection", connect)

    assert await pinned_web_probe("Site.Example.", SITE_IP, tls=False, certificate_only=False) is ok
    connect.assert_awaited_once_with(SITE_IP, 80, ssl=None, server_hostname=None, limit=4096)
    writer.write.assert_called_once_with(
        b"GET / HTTP/1.1\r\nHost: site.example\r\nConnection: close\r\n\r\n"
    )
    writer.close.assert_called_once()


@pytest.mark.asyncio
async def test_pinned_https_checks_trust_and_hostname(monkeypatch: pytest.MonkeyPatch) -> None:
    stream = Mock(readline=AsyncMock(return_value=b"HTTP/1.1 204 No Content\r\n"))
    writer = Mock(drain=AsyncMock())
    connect = AsyncMock(return_value=(stream, writer))
    monkeypatch.setattr(asyncio, "open_connection", connect)
    trusted = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    default_context = Mock(return_value=trusted)
    monkeypatch.setattr(ssl, "create_default_context", default_context)

    assert await pinned_web_probe(SITE, SITE_IP, tls=True, certificate_only=True)
    default_context.assert_called_once_with()
    connect.assert_awaited_once_with(SITE_IP, 443, ssl=trusted, server_hostname=SITE, limit=4096)
    writer.write.assert_not_called()
    stream.readline.assert_not_awaited()
    writer.close.assert_called_once()

    assert await pinned_web_probe(SITE, SITE_IP, tls=True, certificate_only=False)
    writer.write.assert_called_once()
    connect.side_effect = OSError("TLS validation failure")
    assert not await pinned_web_probe(SITE, SITE_IP, tls=True, certificate_only=False)


@pytest.mark.asyncio
async def test_pinned_web_blocks_reserved_and_malformed_status(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    connect = AsyncMock()
    monkeypatch.setattr(asyncio, "open_connection", connect)
    assert not await pinned_web_probe(SITE, "2002::1", tls=True, certificate_only=True)
    assert not await pinned_web_probe(SITE, "fec0::1", tls=True, certificate_only=True)
    assert not await pinned_web_probe(SITE, "224.0.0.1", tls=False, certificate_only=False)
    assert not await pinned_web_probe(SITE, SITE_IP, tls=False, certificate_only=True)
    connect.assert_not_awaited()

    stream = Mock(readline=AsyncMock(side_effect=ValueError("status too long")))
    writer = Mock(drain=AsyncMock())
    connect.return_value = (stream, writer)
    assert not await pinned_web_probe(SITE, SITE_IP, tls=False, certificate_only=False)
    writer.close.assert_called_once()
