"""Optional DNS and web verification using caller-owned clients."""

import asyncio
import math
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from typing import Protocol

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
    # The parent must supply its own SOA as proof of DS absence.
    soa = any(
        rrset.rdtype == SOA
        and rrset.rdclass == dns.rdataclass.IN
        and (name.is_subdomain(rrset.name) if parent is None else rrset.name == parent)
        for rrset in reply.authority
    )
    return frozenset() if soa and not reply.answer else None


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
        ipv4, ipv6 = await asyncio.gather(*(self._resolve(name, kind) for kind in _ADDRESS_TYPES))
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

    async def _from_authority(
        self,
        name: dns.name.Name,
        rdtype: RdataType,
        addresses: tuple[str, ...],
        parent: dns.name.Name | None,
    ) -> frozenset[str] | None:
        for address in addresses:
            request = dns.message.make_query(name, rdtype, flags=0)
            try:
                reply, _ = await self._query(request, address, self._timeout)
            except (dns.exception.DNSException, OSError):
                continue
            if not request.is_response(reply) or reply.flags & dns.flags.TC:
                continue
            values = _authoritative(reply, name, rdtype, parent)
            if values is not None:
                return values
        return None

    async def _parent(self, name: dns.name.Name) -> Delegation:
        parent = await dns.asyncresolver.zone_for_name(
            name.parent(), resolver=self._resolver, lifetime=self._timeout
        )
        nameservers = sorted(await self._resolve(parent, NS))
        addresses = await asyncio.gather(*(self._authority_addresses(ns) for ns in nameservers))
        ns, ds = await asyncio.gather(
            *(
                asyncio.gather(
                    *(self._from_authority(name, rdtype, ips, parent) for ips in addresses)
                )
                for rdtype in (NS, DS)
            )
        )
        agreed = {values for values in ns if values is not None}
        if len(agreed) != 1:
            raise _available(name)
        has_ds = True if any(ds) else False if ds and all(item is not None for item in ds) else None
        return Delegation(nameservers=tuple(sorted(agreed.pop())), ds=has_ds)

    async def delegation(self, domain: str) -> Delegation:
        name = _name(domain)
        async with self._observation(name):
            if self._rdap is None:
                return await self._parent(name)
            try:
                # Reserve time for the independently supplied registry client.
                async with asyncio.timeout(self._timeout / 2):
                    return await self._parent(name)
            except Exception:
                observed = await self._rdap(name.to_text(True))
                return observed.model_copy(update={"source": "rdap"})

    async def _routes(
        self, name: dns.name.Name, nameserver: str
    ) -> dict[RdataType, frozenset[str]]:
        addresses = await self._authority_addresses(nameserver)
        results = await asyncio.gather(
            *(self._from_authority(name, kind, addresses, None) for kind in _ROUTE_TYPES)
        )
        if any(values is None for values in results):
            raise _available(name)
        return {
            kind: values or frozenset() for kind, values in zip(_ROUTE_TYPES, results, strict=True)
        }

    async def _recursive_routes(self, name: Name) -> dict[RdataType, frozenset[str]]:
        results = await asyncio.gather(*(self._resolve(name, kind) for kind in _ROUTE_TYPES))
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
            observations = await asyncio.gather(*(self._routes(host, ns) for ns in nameservers))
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
        origins = {
            record.content for record in expected if record.proxied and record.type in {"A", "AAAA"}
        }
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
                aliases, addresses = await asyncio.gather(
                    self._resolve(name, CNAME), self._addresses(name)
                )
                return aliases == wanted[CNAME] and bool(addresses)
            return await self._recursive_routes(name) == wanted
        if len(wanted[CNAME]) != 1 or any(routes[CNAME] for routes in observations):
            return False
        # DNS-only flattening publishes the target's address RRsets directly at the alias.
        target = dns.name.from_text(next(iter(wanted[CNAME])))
        recursive, ipv4, ipv6 = await asyncio.gather(
            self._recursive_routes(name), self._resolve(target, A), self._resolve(target, AAAA)
        )
        flattened = {A: ipv4, AAAA: ipv6, CNAME: frozenset[str]()}
        return (
            bool(ipv4 or ipv6)
            and recursive == flattened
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
