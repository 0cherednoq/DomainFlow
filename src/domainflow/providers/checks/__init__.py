"""Optional DNS and web verification using caller-owned clients."""

import asyncio
import math
from collections.abc import AsyncIterator, Awaitable, Callable, Coroutine, Iterable
from contextlib import asynccontextmanager
from typing import NamedTuple, Protocol

import dns.asyncquery
import dns.asyncresolver
import dns.exception
import dns.flags
import dns.message
import dns.name
import dns.rcode
import dns.rdataclass
import dns.rdatatype
import dns.resolver
import dns.rrset
from dns.name import Name
from dns.rdatatype import AAAA, CNAME, DS, NS, SOA, A, RdataType

from domainflow.models import Delegation, DomainFlowError, HostMapping, Record

from .web import WebProbe, pinned_web_probe, public_address

__all__ = ["Checks", "WebProbe", "pinned_web_probe"]

_ADDRESS_TYPES = (A, AAAA)
_ROUTE_TYPES = (A, AAAA, CNAME)
_ROUTE_NAMES = frozenset(rdtype.name for rdtype in _ROUTE_TYPES)


class AuthoritativeQuery(Protocol):
    async def __call__(
        self, request: dns.message.Message, address: str, request_timeout: float, /
    ) -> tuple[dns.message.Message, bool]: ...


class _ParentReply(NamedTuple):
    nameservers: frozenset[str] | None
    ds: bool | None
    ds_nxdomain: bool


async def _collect[T](calls: Iterable[Coroutine[object, object, T]]) -> list[T]:
    tasks = [asyncio.create_task(call) for call in calls]
    try:
        return await asyncio.gather(*tasks)
    except BaseException:
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        raise


def _name(value: str) -> dns.name.Name:
    try:
        return dns.name.from_text(HostMapping.normalize(value))
    except ValueError:
        raise DomainFlowError("invalid_hostname", role="verification") from None


def _rrset_values(rrset: dns.rrset.RRset | None) -> frozenset[str]:
    if rrset is None:
        return frozenset()
    return frozenset(item.to_text().lower().removesuffix(".") for item in rrset)


def _rrset(
    section: list[dns.rrset.RRset], name: dns.name.Name, rdtype: RdataType
) -> dns.rrset.RRset | None:
    return next(
        (
            rrset
            for rrset in section
            if rrset.name == name and rrset.rdclass == dns.rdataclass.IN and rrset.rdtype == rdtype
        ),
        None,
    )


def _available(name: dns.name.Name) -> DomainFlowError:
    return DomainFlowError(
        "verification_unavailable", role="verification", resource=name.to_text(True), retryable=True
    )


def _authoritative(
    reply: dns.message.Message,
    name: dns.name.Name,
    rdtype: RdataType,
    parent: dns.name.Name | None,
) -> frozenset[str] | None:
    if rdtype == NS and parent is not None and reply.rcode() == dns.rcode.NOERROR:
        # A server can host both zones. The child's own apex NS answer does not prove delegation.
        referral = _rrset(reply.authority, name, NS)
        if not reply.answer and referral:
            return _rrset_values(referral)
    if not reply.flags & dns.flags.AA:
        return None
    if reply.rcode() == dns.rcode.NOERROR:
        answer = _rrset(reply.answer, name, rdtype)
        if answer and (rdtype != NS or parent is None):
            return _rrset_values(answer)
        if rdtype in _ADDRESS_TYPES and _rrset(reply.answer, name, CNAME):
            return frozenset()
    if reply.rcode() not in (dns.rcode.NOERROR, dns.rcode.NXDOMAIN):
        return None
    soas = [
        rrset
        for rrset in reply.authority
        if rrset.rdtype == SOA and rrset.rdclass == dns.rdataclass.IN
    ]
    if len(soas) != 1 or not soas[0] or reply.answer:
        return None
    zone = soas[0].name
    # A child SOA does not establish the absence of DS at the parent.
    relevant = name.is_subdomain(zone) if parent is None else zone == parent
    return frozenset() if relevant else None


class Checks:
    """Attach to DomainFlow using a configured dnspython asynchronous resolver.

    The resolver bootstraps authority addresses and checks recursive visibility. The direct
    query client receives a numeric public IP and a DNS request with recursion disabled.
    For HTTP and TLS, explicitly pass `web=pinned_web_probe` or a compatible probe.
    If supplied, `rdap` returns registry evidence for the requested domain when the parent is
    unavailable. Set `Delegation.ds` to None unless the registry explicitly provides that fact.
    RDAP evidence has source `rdap` and cannot confirm publication in the parent.
    """

    def __init__(
        self,
        resolver: dns.asyncresolver.Resolver,
        *,
        query: AuthoritativeQuery = dns.asyncquery.udp_with_fallback,
        web: WebProbe | None = None,
        rdap: Callable[[str], Awaitable[Delegation]] | None = None,
        timeout: float = 5,
    ) -> None:
        if not math.isfinite(timeout) or timeout <= 0:
            raise ValueError("Check timeout must be positive and finite")
        self._resolver = resolver
        self._query = query
        self._web = web
        self._rdap = rdap
        self._timeout = timeout

    @asynccontextmanager
    async def _observation(self, name: dns.name.Name) -> AsyncIterator[None]:
        try:
            async with asyncio.timeout(self._timeout):
                yield
        except Exception:
            raise _available(name) from None

    async def _resolve(self, name: dns.name.Name, rdtype: RdataType) -> frozenset[str]:
        try:
            answer = await self._resolver.resolve(
                name, rdtype, lifetime=self._timeout, search=False
            )
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
            return frozenset()
        return _rrset_values(answer.rrset)

    async def _addresses(self, name: dns.name.Name) -> frozenset[str]:
        ipv4, ipv6 = await _collect(self._resolve(name, kind) for kind in _ADDRESS_TYPES)
        return ipv4 | ipv6

    async def _public_addresses(self, name: dns.name.Name) -> tuple[str, ...]:
        return tuple(
            sorted(value for value in await self._addresses(name) if public_address(value))
        )

    async def _authority_addresses(self, nameserver: str) -> tuple[str, ...]:
        try:
            return await self._public_addresses(_name(nameserver))
        except (dns.exception.DNSException, OSError):
            return ()

    async def _query_address(
        self,
        name: dns.name.Name,
        rdtype: RdataType,
        address: str,
        request_timeout: float,
    ) -> dns.message.Message | None:
        request = dns.message.make_query(name, rdtype, flags=0, want_dnssec=rdtype == NS)
        try:
            async with asyncio.timeout(request_timeout):
                reply, _ = await self._query(request, address, request_timeout)
        except (dns.exception.DNSException, OSError):
            return None
        if not request.is_response(reply) or reply.flags & dns.flags.TC:
            return None
        return reply

    async def _from_authority(
        self, name: dns.name.Name, rdtype: RdataType, addresses: tuple[str, ...]
    ) -> frozenset[str] | None:
        for address in addresses:
            reply = await self._query_address(name, rdtype, address, self._timeout)
            if reply is None:
                continue
            values = _authoritative(reply, name, rdtype, None)
            if values is not None:
                return values
        return None

    async def _parent_reply(
        self, name: Name, parent: Name, address: str, request_timeout: float
    ) -> _ParentReply:
        ns, ds = await _collect(
            self._query_address(name, kind, address, request_timeout) for kind in (NS, DS)
        )
        nameservers = _authoritative(ns, name, NS, parent) if ns is not None else None
        if ns is not None and nameservers and _rrset(ns.authority, name, DS):
            return _ParentReply(nameservers, True, False)
        ds_values = _authoritative(ds, name, DS, parent) if ds is not None else None
        ds_nxdomain = (
            ds is not None and ds_values == frozenset() and ds.rcode() == dns.rcode.NXDOMAIN
        )
        return _ParentReply(
            nameservers, None if ds_values is None else bool(ds_values), ds_nxdomain
        )

    async def _parent(self, name: dns.name.Name, budget: float) -> Delegation:
        loop = asyncio.get_running_loop()
        deadline = loop.time() + budget
        parent = await dns.asyncresolver.zone_for_name(
            name.parent(), resolver=self._resolver, lifetime=budget
        )
        nameservers = await self._resolve(parent, NS)
        addresses = await _collect(self._authority_addresses(ns) for ns in sorted(nameservers))
        # Leave time to use the other replies when one address exhausts its query budget.
        timeout = 0.9 * (deadline - loop.time())
        if timeout <= 0:
            raise _available(name)
        targets = sorted({address for group in addresses for address in group})
        replies = dict(
            zip(
                targets,
                await _collect(
                    self._parent_reply(name, parent, address, timeout) for address in targets
                ),
                strict=True,
            )
        )
        agreed = {reply.nameservers for reply in replies.values() if reply.nameservers is not None}
        if len(agreed) != 1:
            raise _available(name)
        observed = agreed.pop()
        has_ds = None
        if any(reply.ds is True for reply in replies.values()):
            has_ds = True
        elif not (observed and any(reply.ds_nxdomain for reply in replies.values())) and all(
            any(replies[address].ds is False for address in group) for group in addresses
        ):
            has_ds = False
        return Delegation(nameservers=tuple(sorted(observed)), ds=has_ds)

    async def delegation(self, domain: str) -> Delegation:
        name = _name(domain)
        async with self._observation(name):
            if self._rdap is None:
                return await self._parent(name, self._timeout)
            try:
                # Reserve time for the independently supplied registry client.
                budget = self._timeout / 2
                async with asyncio.timeout(budget):
                    return await self._parent(name, budget)
            except Exception:
                observed = await self._rdap(name.to_text(True))
                return observed.model_copy(update={"source": "rdap"})

    async def _routes(
        self, name: dns.name.Name, nameserver: str
    ) -> dict[RdataType, frozenset[str]]:
        addresses = await self._authority_addresses(nameserver)
        results = await _collect(
            self._from_authority(name, kind, addresses) for kind in _ROUTE_TYPES
        )
        if any(values is None for values in results):
            raise _available(name)
        return {
            kind: values or frozenset() for kind, values in zip(_ROUTE_TYPES, results, strict=True)
        }

    async def _recursive_routes(self, name: Name) -> dict[RdataType, frozenset[str]]:
        results = await _collect(self._resolve(name, kind) for kind in _ROUTE_TYPES)
        return dict(zip(_ROUTE_TYPES, results, strict=True))

    async def dns(
        self, name: str, expected: tuple[Record, ...], nameservers: tuple[str, ...]
    ) -> bool:
        host = _name(name)
        if not nameservers:
            raise _available(host)
        if any(
            record.name != host.to_text(True) or record.type not in _ROUTE_NAMES
            for record in expected
        ):
            raise DomainFlowError("invalid_expected_records", role="verification")
        async with self._observation(host):
            observations = await _collect(self._routes(host, ns) for ns in nameservers)
            if not expected:
                # Cleanup checks the authorities, independently of positively cached answers.
                return all(not any(routes.values()) for routes in observations)
            if any(record.proxied for record in expected):
                return await self._proxied(host, expected, observations)
            return await self._unproxied(host, expected, observations)

    async def _proxied(
        self,
        name: Name,
        expected: tuple[Record, ...],
        observations: list[dict[RdataType, frozenset[str]]],
    ) -> bool:
        published = await self._recursive_routes(name)
        addresses = published[A] | published[AAAA]
        # Proxying applies to all address records at the name.
        origins = {record.content for record in expected if record.type in {"A", "AAAA"}}
        return (
            bool(addresses)
            and not published[CNAME]
            and not addresses & origins
            and all(public_address(value) for value in addresses)
            and all(routes == published for routes in observations)
        )

    async def _unproxied(
        self,
        name: Name,
        expected: tuple[Record, ...],
        observations: list[dict[RdataType, frozenset[str]]],
    ) -> bool:
        wanted = {
            kind: frozenset(
                record.content.lower().removesuffix(".")
                for record in expected
                if record.type == kind.name
            )
            for kind in _ROUTE_TYPES
        }
        if all(routes == wanted for routes in observations):
            if wanted[CNAME]:
                aliases, addresses = await _collect(
                    [self._resolve(name, CNAME), self._addresses(name)]
                )
                return aliases == wanted[CNAME] and bool(addresses)
            return await self._recursive_routes(name) == wanted
        if len(wanted[CNAME]) != 1 or any(routes[CNAME] for routes in observations):
            return False
        # DNS-only flattening publishes the target's address RRsets directly at the alias.
        target = dns.name.from_text(next(iter(wanted[CNAME])))
        async with asyncio.TaskGroup() as group:
            recursive = group.create_task(self._recursive_routes(name))
            ipv4 = group.create_task(self._resolve(target, A))
            ipv6 = group.create_task(self._resolve(target, AAAA))
        flattened = {A: ipv4.result(), AAAA: ipv6.result(), CNAME: frozenset[str]()}
        return (
            bool(flattened[A] or flattened[AAAA])
            and recursive.result() == flattened
            and all(routes == flattened for routes in observations)
        )

    async def http(self, name: str) -> bool:
        return await self._probe(name, tls=False, certificate_only=False)

    async def https(self, name: str) -> bool:
        return await self._probe(name, tls=True, certificate_only=False)

    async def certificate(self, name: str) -> bool:
        return await self._probe(name, tls=True, certificate_only=True)

    async def _probe(self, name: str, *, tls: bool, certificate_only: bool) -> bool:
        host = _name(name)
        if self._web is None:
            raise DomainFlowError("unsupported_capability", role="verification")
        async with self._observation(host):
            addresses = await self._public_addresses(host)
            for address in addresses:
                try:
                    async with asyncio.timeout(self._timeout / len(addresses)):
                        if await self._web(
                            host.to_text(True),
                            address,
                            tls=tls,
                            certificate_only=certificate_only,
                        ):
                            return True
                except OSError:
                    continue
            return False
