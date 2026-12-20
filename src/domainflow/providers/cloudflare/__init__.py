"""Cloudflare v4 API. The caller supplies an authenticated async HTTP client."""

import asyncio
import json
import re
from collections.abc import Mapping
from typing import Any, Protocol, Self

from domainflow.models import (
    Access,
    Capabilities,
    Change,
    DomainFlowError,
    Record,
    Snapshot,
    Zone,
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
        params: dict[str, str] | None,
        json: object,
        follow_redirects: bool,
    ) -> Response: ...


def _error(code: str, *, uncertain: bool = False, delay: float | None = None) -> DomainFlowError:
    return DomainFlowError(
        code,
        provider="cloudflare",
        role="dns",
        retryable=code in {"network_error", "rate_limit"},
        retry_after=delay,
        outcome="unknown" if uncertain else "not_applied",
    )


def _identifier(value: object) -> str:
    if not isinstance(value, str) or not re.fullmatch(r"[a-zA-Z0-9_-]+", value):
        raise ValueError
    return value


def _unique_fields(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    row = dict(pairs)
    if len(row) != len(pairs):
        raise ValueError
    return row


def _decode(response: Response, write: bool, expected_id: str | None) -> dict[str, Any]:
    status = response.status_code
    if status == 429:
        wait = response.headers.get("retry-after", response.headers.get("Retry-After", ""))
        raise _error(
            "rate_limit", delay=float(wait) if wait.isdecimal() and len(wait) < 10 else None
        )
    if status >= 500 or status == 408:
        raise _error("network_error", uncertain=write)
    if status not in {200, 201}:
        raise _error(
            {401: "unauthorized", 403: "forbidden", 404: "not_found", 409: "dns_conflict"}.get(
                status, "provider_error"
            )
        )
    data = json.loads(response.content, object_pairs_hook=_unique_fields)
    if not isinstance(data, dict) or data.get("success") is not True or data.get("errors"):
        raise _error("provider_error", uncertain=write)
    if write:
        identifier = _identifier(data["result"]["id"])
        if expected_id is not None and identifier != expected_id:
            raise _error("stale_plan", uncertain=True)
    return data


def _txt(content: str) -> str:
    # Cloudflare represents TXT as a sequence of quoted character strings.
    if not content.startswith('"'):
        return content
    parts = []
    while content:
        part, end = json.JSONDecoder().raw_decode(content)
        if not isinstance(part, str):
            raise ValueError
        parts.append(part)
        content = content[end:].lstrip()
    return "".join(parts)


def _record(row: dict[str, Any], zone: Zone) -> Record:
    if (
        row.get("zone_id", zone.id) != zone.id
        or hostname(row.get("zone_name", zone.name)) != zone.name
    ):
        raise _error("stale_plan")
    kind = row["type"].upper()
    content = row["content"]
    if type(row["ttl"]) is not int or (kind == "MX" and type(row.get("priority")) is not int):
        raise ValueError
    # Missing proxy state must never turn a private origin into a DNS-only target.
    proxied = row["proxied"] if kind in {"A", "AAAA", "CNAME"} else row.get("proxied", False)
    settings = row.get("settings", {})
    if (
        not isinstance(proxied, bool)
        or (proxied and kind not in {"A", "AAAA", "CNAME"})
        or not isinstance(settings, dict)
    ):
        raise ValueError
    if row.get("private_routing", False) is not False or any(
        value is not False for value in settings.values()
    ):
        raise _error("unsupported_record_settings")
    return Record(
        id=_identifier(row["id"]),
        name=row["name"],
        type=kind,
        content=_txt(content) if kind == "TXT" else content,
        ttl=None if row["ttl"] == 1 else row["ttl"],
        proxied=proxied,
        priority=row.get("priority"),
        comment=row.get("comment") or None,
    )


class Cloudflare:
    """Expose the DNS role for a single account. Does not own or close the client."""

    provider = "cloudflare"
    capabilities = Capabilities(
        record_types=frozenset({"A", "AAAA", "CNAME", "MX", "TXT"}),
        min_ttl=60,
        max_ttl=86400,
        proxy=True,
        apex_cname=True,
        comments=True,
    )

    def __init__(
        self,
        client: Client,
        *,
        account_id: str,
        access: Access = Access.UNKNOWN,
        create_access: Access = Access.UNKNOWN,
        timeout: float = 10,
    ) -> None:
        self.account_id = _identifier(account_id)
        self._client = client
        self._access = access
        self.create_access = create_access
        self._timeout = timeout

    @property
    def dns(self) -> Self:
        return self

    async def _request(
        self,
        method: str,
        path: str,
        *,
        params: dict[str, str] | None = None,
        body: object = None,
        expected_id: str | None = None,
    ) -> dict[str, Any]:
        write = method != "GET"
        try:
            async with asyncio.timeout(self._timeout):
                response = await self._client.request(
                    method,
                    "https://api.cloudflare.com/client/v4/zones" + path,
                    params=params,
                    json=body,
                    follow_redirects=False,
                )
        except Exception:
            # Don't propagate client exceptions with headers, URLs or response bodies.
            response = None
        if response is None:
            raise _error("network_error", uncertain=write)
        try:
            return _decode(response, write, expected_id)
        except (TypeError, KeyError, ValueError, RecursionError):
            error = _error("invalid_response", uncertain=write)
        raise error

    async def _pages(self, path: str, **query: str) -> list[dict[str, Any]]:
        rows: list[dict[str, Any]] = []
        seen: set[str] = set()
        expected = None
        for page in range(1, 10001):
            data = await self._request(
                "GET", path, params={**query, "page": str(page), "per_page": "50"}
            )
            try:
                items, info = data["result"], data["result_info"]
                limits = (info["total_count"], info["total_pages"], info["per_page"])
                total, pages, size = limits
                if expected is None:
                    expected = limits
                if (
                    any(type(n) is not int for n in (*limits, info["page"], info["count"]))
                    or limits != expected
                    or info["page"] != page
                    or size < 1
                    or pages not in ({0, 1} if total == 0 else {(total + size - 1) // size})
                    or not isinstance(items, list)
                    or len(items) != info["count"]
                    or len(items) != min(size, total - len(rows))
                ):
                    raise ValueError
                rows.extend(items)
                seen.update(_identifier(item["id"]) for item in items)
                if len(seen) != len(rows):
                    raise ValueError
                if page >= pages:
                    if len(rows) != total:
                        raise ValueError
                    return rows
            except (TypeError, KeyError, ValueError):
                break
        raise _error("incomplete_page")

    def _zone(self, row: dict[str, Any], *, created: bool = False) -> Zone:
        try:
            if row["account"]["id"] != self.account_id:
                raise _error("stale_plan", uncertain=created)
            if (
                row.get("type", "full") != "full"
                or row.get("paused", False) is not False
                or row["status"] not in {"active", "pending", "initializing"}
            ):
                raise _error("unsupported_zone", uncertain=created)
            zone = Zone(
                id=_identifier(row["id"]),
                name=row["name"],
                provider=self.provider,
                account_id=self.account_id,
                nameservers=row["name_servers"],
                active=row["status"] == "active",
                access=self._access,
            )
            if not self.capabilities.min_ns <= len(zone.nameservers) <= self.capabilities.max_ns:
                raise ValueError
            return zone
        except (TypeError, KeyError, ValueError):
            error = _error("invalid_response", uncertain=created)
        raise error

    async def list_zones(self) -> tuple[Zone, ...]:
        rows = await self._pages("", **{"account.id": self.account_id})
        return tuple(self._zone(row) for row in rows)

    async def find_zone(self, name: str) -> Zone | None:
        name = hostname(name)
        rows = await self._pages("", name=name, match="all", **{"account.id": self.account_id})
        if not rows:
            return None
        if len(rows) != 1:
            raise _error("ambiguous_zone")
        zone = self._zone(rows[0])
        if zone.name != name:
            raise _error("stale_plan")
        return zone

    async def create_zone(self, name: str) -> Zone:
        if self.create_access == Access.DENIED:
            raise _error("forbidden")
        name = hostname(name)
        data = await self._request(
            "POST", "", body={"account": {"id": self.account_id}, "name": name, "type": "full"}
        )
        zone = self._zone(data["result"], created=True)
        if zone.name != name:
            raise _error("stale_plan", uncertain=True)
        return zone

    def _path(self, zone: Zone, *, write: bool = True) -> str:
        if zone.account_id != self.account_id or zone.provider != self.provider:
            raise _error("stale_plan")
        if write and Access.DENIED in {self._access, zone.access}:
            raise _error("forbidden")
        return "/" + _identifier(zone.id)

    async def request_activation(self, zone: Zone) -> None:
        await self._request("PUT", self._path(zone) + "/activation_check", expected_id=zone.id)

    async def delete_zone(self, zone: Zone) -> None:
        await self._request("DELETE", self._path(zone), expected_id=zone.id)

    async def read_zone(self, zone: Zone) -> Snapshot:
        rows = await self._pages(self._path(zone, write=False) + "/dns_records")
        try:
            records = tuple(_record(row, zone) for row in rows)
            return Snapshot(zone=zone, records=records, complete=True)
        except (TypeError, KeyError, ValueError, AttributeError, RecursionError):
            error = _error("invalid_response")
        raise error

    def _body(self, record: Record, zone: Zone) -> dict[str, object]:
        if (
            not within(record.name, zone.name)
            or record.type not in self.capabilities.record_types
            or (record.type == "MX") != (record.priority is not None)
            or (record.proxied and (record.ttl is not None or record.type in {"TXT", "MX"}))
            or (record.ttl is not None and not 60 <= record.ttl <= 86400)
        ):
            raise _error("unsupported_record")
        body: dict[str, object] = {
            "name": record.name,
            "type": record.type,
            "ttl": record.ttl or 1,
            "content": record.content,
        }
        if record.comment is not None:
            body["comment"] = record.comment
        if record.type == "TXT":
            body["content"] = json.dumps(record.content, ensure_ascii=False)
        elif record.type == "MX":
            body["priority"] = record.priority
        else:
            body["proxied"] = record.proxied
        return body

    async def apply_change(self, snapshot: Snapshot, change: Change) -> None:
        path = self._path(snapshot.zone) + "/dns_records"
        before, after = change.before, change.after
        if before:
            if before not in snapshot.records or not before.id:
                raise _error("stale_plan")
            path += "/" + _identifier(before.id)
        if after:
            body = self._body(after, snapshot.zone)
            if before and before.comment and after.comment is None:
                body["comment"] = ""
            await self._request(
                "PATCH" if before else "POST",
                path,
                body=body,
                expected_id=before.id if before else None,
            )
        elif before:
            await self._request("DELETE", path, expected_id=before.id)
