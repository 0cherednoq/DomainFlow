"""Namecheap XML API. Credentials travel in POST bodies, never in URLs."""

import asyncio
import json
from collections import Counter
from collections.abc import Mapping
from hashlib import sha256
from typing import Protocol, Self
from xml.etree import ElementTree as ET
from xml.parsers import expat

from domainflow.models import (
    Access,
    Capabilities,
    Change,
    DomainFlowError,
    Record,
    Registration,
    Snapshot,
    Zone,
    normalized_ns,
    within,
)
from domainflow.models.hosts import hostname


class Response(Protocol):
    @property
    def status_code(self) -> int: ...
    @property
    def headers(self) -> Mapping[str, str]: ...
    @property
    def content(self) -> bytes: ...


class Client(Protocol):
    async def request(
        self,
        method: str,
        url: str,
        *,
        data: dict[str, str],
        follow_redirects: bool,
    ) -> Response: ...


def _error(
    code: str, *, role: str = "dns", uncertain: bool = False, delay: float | None = None
) -> DomainFlowError:
    return DomainFlowError(
        code,
        provider="namecheap",
        role=role,
        retryable=code in {"network_error", "rate_limit"},
        retry_after=delay,
        outcome="unknown" if uncertain else "not_applied",
    )


def _xml(content: bytes) -> ET.Element:
    """Accept only plain UTF-8 XML, without declarations of entities or DTDs."""
    text = content.decode("utf-8")
    if "<!" in text or "\x00" in text:
        raise ValueError
    parser = expat.ParserCreate(namespace_separator="}")
    tree = ET.TreeBuilder()
    parser.StartElementHandler = tree.start
    parser.EndElementHandler = tree.end
    parser.CharacterDataHandler = tree.data
    parser.Parse(text, True)
    root = tree.close()
    for item in root.iter():
        item.tag = item.tag.rsplit("}", 1)[-1].lower()
    return root


def _parse(response: Response, role: str, write: bool, command: str) -> ET.Element:
    status = response.status_code
    if status == 429:
        wait = response.headers.get("retry-after", response.headers.get("Retry-After", ""))
        raise _error(
            "rate_limit",
            role=role,
            delay=float(wait) if wait.isdecimal() and len(wait) < 10 else None,
        )
    if status >= 500 or status == 408:
        raise _error("network_error", role=role, uncertain=write)
    if status != 200:
        raise _error(
            {401: "unauthorized", 403: "forbidden"}.get(status, "provider_error"), role=role
        )
    root = _xml(response.content)
    if root.tag != "apiresponse":
        raise ValueError
    error = root.find("errors/error")
    if error is not None:
        code = {
            "2019166": "not_found",
            "2016166": "forbidden",
            "2030166": "forbidden",
            "2030288": "inactive_zone",
            "1010102": "unauthorized",
            "1011102": "unauthorized",
            "1016103": "unauthorized",
            "1011150": "forbidden",
            "1017150": "forbidden",
            "1017105": "forbidden",
            "1017101": "forbidden",
            "1017103": "forbidden",
            "1017411": "rate_limit",
        }.get(error.get("Number", ""), "provider_error")
        raise _error(code, role=role, uncertain=write and code == "provider_error")
    (result,) = root.findall("commandresponse")
    if (
        root.get("Status") != "OK"
        or result.get("Type", command).lower() != command.lower()
        or root.findtext("requestedcommand", command).lower() != command.lower()
    ):
        raise ValueError
    return result


def _flag(element: ET.Element, key: str) -> bool:
    return {"true": True, "false": False}[element.attrib[key].lower()]


def _page_number(paging: ET.Element, key: str) -> int:
    (element,) = paging.findall(key)
    return int(element.text or "")


def _children(parent: ET.Element, tag: str) -> None:
    # A partial or unexpected payload must never count as an empty list.
    if (parent.text or "").strip() or any(
        item.tag != tag or len(item) or (item.tail or "").strip() for item in parent
    ):
        raise ValueError


def _read_host(domain: str, host: ET.Element) -> Record:
    attr = host.attrib
    if (host.text or "").strip():
        raise ValueError
    owner = attr["Name"]
    return Record(
        name=domain if owner == "@" else f"{owner}.{domain}",
        type=attr["Type"],
        content=attr["Address"],
        ttl=int(attr["TTL"]),
        priority=int(attr["MXPref"]) if attr["Type"].upper() == "MX" else None,
    )


def _revision(result: ET.Element, records: tuple[Record, ...], mode: str) -> str:
    # A setHosts rewrite may reassign IDs. Bind them to the approval snapshot
    # without requiring the same IDs when verifying the result of our own write.
    hosts: dict[str, object] = {}
    for host, record in zip(result, records, strict=True):
        identifier = host.get("HostId") or host.get("HostID")
        if not identifier or identifier in hosts:
            raise ValueError
        hosts[identifier] = record.model_dump()
    return sha256(json.dumps([mode, hosts], sort_keys=True).encode()).hexdigest()


class Namecheap:
    """One Namecheap account. The caller supplies and closes the HTTP client."""

    provider = "namecheap"
    create_access = Access.DENIED
    capabilities = Capabilities(
        record_types=frozenset({"A", "AAAA", "CNAME", "TXT", "MX"}),
        min_ttl=60,
        max_ttl=60000,
        default_ttl=1800,
        early_records=False,
    )

    def __init__(
        self,
        client: Client,
        *,
        api_user: str,
        api_key: str,
        client_ip: str,
        username: str | None = None,
        sandbox: bool = False,
        access: Access = Access.UNKNOWN,
        timeout: float = 10,
    ) -> None:
        self._client = client
        self._url = (
            "https://api.sandbox.namecheap.com/xml.response"
            if sandbox
            else "https://api.namecheap.com/xml.response"
        )
        self._params = {
            "ApiUser": api_user,
            "ApiKey": api_key,
            "UserName": username or api_user,
            "ClientIp": client_ip,
        }
        self.account_id = ("sandbox:" if sandbox else "") + (username or api_user)
        self._access = access
        self._timeout = timeout

    @property
    def dns(self) -> Self:
        return self

    @property
    def registrar(self) -> Self:
        return self

    async def _call(self, command: str, domain: str | None = None, **fields: str) -> ET.Element:
        role = "dns" if command.endswith("Hosts") else "registrar"
        write = command.startswith("dns.set")
        if write and self._access == Access.DENIED:
            raise _error("forbidden", role=role)
        if domain:
            fields["SLD"], fields["TLD"] = hostname(domain).split(".", 1)
        fields.update(self._params, Command="namecheap.domains." + command)
        try:
            async with asyncio.timeout(self._timeout):
                response = await self._client.request(
                    "POST", self._url, data=fields, follow_redirects=False
                )
        except Exception:
            response = None
        if response is None:
            raise _error("network_error", role=role, uncertain=write)
        try:
            result = _parse(response, role, write, fields["Command"])
            if domain is None:
                return result
            (child,) = result.findall("domain" + command.replace(".", "").lower() + "result")
            if hostname(child.attrib["Domain"]) != domain:
                raise ValueError
            if write and not _flag(child, "Updated" if command == "dns.setCustom" else "IsSuccess"):
                raise _error("provider_error", role=role, uncertain=True)
            return child
        except (ValueError, KeyError, expat.ExpatError):
            error = _error("invalid_response", role=role, uncertain=write)
        raise error

    async def _domains(self) -> dict[str, ET.Element]:
        domains: dict[str, ET.Element] = {}
        expected = None
        for page in range(1, 10001):
            result = await self._call("getList", Page=str(page), PageSize="100", SortBy="NAME")
            try:
                (items,) = result.findall("domaingetlistresult")
                _children(items, "domain")
                (paging,) = result.findall("paging")
                current = _page_number(paging, "currentpage")
                total = _page_number(paging, "totalitems")
                size = _page_number(paging, "pagesize")
                if expected is None:
                    expected = (total, size)
                if (
                    current != page
                    or size < 1
                    or expected != (total, size)
                    or len(items) != min(size, total - len(domains))
                ):
                    raise ValueError
                for item in items:
                    name = hostname(item.attrib["Name"])
                    if name in domains:
                        raise ValueError
                    if (
                        item.get("User", self._params["UserName"]).lower()
                        != self._params["UserName"].lower()
                    ):
                        raise _error("stale_plan", role="registrar")
                    domains[name] = item
                if len(domains) == total:
                    return domains
            except (KeyError, ValueError):
                break
        raise _error("incomplete_page", role="registrar")

    def _domain_access(self, item: ET.Element) -> Access:
        try:
            if any(_flag(item, key) for key in ("IsExpired", "IsLocked") if key in item.attrib):
                return Access.DENIED
            return self._access
        except KeyError:
            error = _error("invalid_response", role="registrar")
        raise error

    async def list_domains(self) -> tuple[Registration, ...]:
        return tuple(
            Registration(domain=name, access=self._domain_access(item))
            for name, item in (await self._domains()).items()
        )

    def _zone(self, name: str, ns: tuple[str, ...] = ()) -> Zone:
        return Zone(
            id=name,
            name=name,
            provider=self.provider,
            account_id=self.account_id,
            nameservers=ns,
            active=True,
            access=self._access,
        )

    async def list_zones(self) -> tuple[Zone, ...]:
        """The account index omits nameservers. Use find_zone for current delegation."""
        try:
            return tuple(
                self._zone(name)
                for name, item in (await self._domains()).items()
                if _flag(item, "IsOurDNS")
            )
        except KeyError:
            error = _error("invalid_response")
        raise error

    async def _delegation(self, domain: str) -> tuple[bool, tuple[str, ...]]:
        result = await self._call("dns.getList", domain)
        try:
            _children(result, "nameserver")
            ns = normalized_ns(tuple(item.text or "" for item in result))
            if not self.capabilities.min_ns <= len(ns) <= self.capabilities.max_ns:
                raise ValueError
            return _flag(result, "IsUsingOurDNS"), ns
        except (KeyError, ValueError):
            error = _error("invalid_response", role="registrar")
        raise error

    async def find_zone(self, name: str) -> Zone | None:
        name = hostname(name)
        try:
            hosted, ns = await self._delegation(name)
        except DomainFlowError as exc:
            if exc.code == "not_found":
                return None
            raise
        return self._zone(name, ns) if hosted else None

    async def get_nameservers(self, domain: str) -> tuple[str, ...]:
        return (await self._delegation(hostname(domain)))[1]

    async def set_nameservers(self, domain: str, nameservers: tuple[str, ...]) -> None:
        ns = normalized_ns(nameservers)
        if (
            not self.capabilities.min_ns <= len(ns) <= self.capabilities.max_ns
            or len(",".join(ns)) > 1200
        ):
            raise _error("invalid_nameservers", role="registrar")
        await self._call("dns.setCustom", hostname(domain), NameServers=",".join(ns))

    async def read_zone(self, zone: Zone) -> Snapshot:
        if (zone.provider, zone.account_id, zone.id) != (self.provider, self.account_id, zone.name):
            raise _error("stale_plan")
        result = await self._call("dns.getHosts", zone.name)
        try:
            if not _flag(result, "IsUsingOurDNS"):
                raise _error("inactive_zone")
            _children(result, "host")
            records = tuple(_read_host(zone.name, host) for host in result)
            if "HostCount" in result.attrib and int(result.attrib["HostCount"]) != len(records):
                raise ValueError
            mode = result.get("EmailType", "").upper()
            risks = set()
            if mode not in {"", "MX", "NONE"} or (
                mode != "MX" and any(r.type == "MX" for r in records)
            ):
                risks.add("namecheap_email")
            if any(r.type not in self.capabilities.record_types for r in records):
                risks.add("unsupported_record")
            if any(not _flag(host, "IsActive") for host in result if "IsActive" in host.attrib):
                risks.add("inactive_record")
            if any(
                _flag(host, "IsDDNSEnabled") for host in result if "IsDDNSEnabled" in host.attrib
            ):
                risks.add("dynamic_dns")
            return Snapshot(
                zone=zone,
                records=records,
                complete=True,
                risks=tuple(sorted(risks)),
                revision=_revision(result, records, mode),
            )
        except (KeyError, ValueError):
            error = _error("invalid_response")
        raise error

    def _encode(self, domain: str, records: list[Record]) -> dict[str, str]:
        fields: dict[str, str] = {}
        for i, record in enumerate(records, 1):
            ttl = record.ttl or 1800
            if (
                not within(record.name, domain)
                or record.type not in self.capabilities.record_types
                or record.proxied
                or record.comment
                or (record.type == "CNAME" and record.name == domain)
                or (record.type != "MX" and record.priority is not None)
                or not 60 <= ttl <= 60000
            ):
                raise _error("unsupported_record")
            fields[f"HostName{i}"] = (
                "@" if record.name == domain else record.name.removesuffix("." + domain)
            )
            fields[f"RecordType{i}"] = record.type
            value = record.content
            if record.type in {"MX", "CNAME"} and value != ".":
                value += "."
            fields[f"Address{i}"] = value
            fields[f"TTL{i}"] = str(ttl)
            if record.type == "MX":
                if record.priority is None:
                    raise _error("unsupported_record")
                fields[f"MXPref{i}"] = str(record.priority)
                fields["EmailType"] = "MX"
        return fields

    async def apply_change(self, snapshot: Snapshot, change: Change) -> None:
        """setHosts replaces all records. Reconcile immediately before and after it."""
        zone = snapshot.zone
        if Access.DENIED in {zone.access, self._access}:
            raise _error("forbidden")
        if not snapshot.complete or snapshot.risks:
            raise _error("unsafe_rewrite")
        records = list(snapshot.records)
        if change.before:
            if records.count(change.before) != 1:
                raise _error("stale_plan")
            records.remove(change.before)
        if change.after:
            records.append(
                change.after.model_copy(update={"ttl": change.after.ttl or 1800, "id": None})
            )
        fields = self._encode(zone.name, records)
        current = await self.read_zone(zone)
        if (
            current.risks
            or current.revision != snapshot.revision
            or Counter(current.records) != Counter(snapshot.records)
        ):
            raise _error("stale_plan")
        await self._call("dns.setHosts", zone.name, **fields)
        try:
            saved = await self.read_zone(zone)
        except DomainFlowError as exc:
            raise _error(exc.code, uncertain=True, delay=exc.retry_after) from None
        if saved.risks or Counter(saved.records) != Counter(records):
            raise DomainFlowError(
                "verification_failed", provider=self.provider, role="dns", outcome="partial"
            )
