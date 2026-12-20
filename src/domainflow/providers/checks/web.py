"""Direct HTTP and TLS checks over a pinned public IP."""

import asyncio
import re
import ssl
from ipaddress import IPv6Address, ip_address, ip_network
from typing import Protocol

from domainflow.models import HostMapping

_STATUS = re.compile(rb"HTTP/1\.[01] ([0-9]{3})(?: [^\r\n]*)?\r\n")
_TRANSITION = tuple(ip_network(prefix) for prefix in ("2001::/32", "2002::/16", "64:ff9b::/96"))


class WebProbe(Protocol):
    async def __call__(
        self, name: str, address: str, /, *, tls: bool, certificate_only: bool
    ) -> bool: ...


def public_address(value: str) -> bool:
    address = ip_address(value)
    if not address.is_global or address.is_multicast or address.is_reserved:
        return False
    return not isinstance(address, IPv6Address) or (
        address.scope_id is None
        and not address.is_site_local
        and address.ipv4_mapped is None
        and not any(address in prefix for prefix in _TRANSITION)
    )


async def pinned_web_probe(
    name: str, address: str, /, *, tls: bool, certificate_only: bool
) -> bool:
    """Run one HTTP GET or verify the TLS handshake for an explicit hostname and address."""
    name = HostMapping.normalize(name)
    if not public_address(address) or (certificate_only and not tls):
        return False
    context = ssl.create_default_context() if tls else None
    try:
        stream, writer = await asyncio.open_connection(
            str(ip_address(address)),
            443 if tls else 80,
            ssl=context,
            server_hostname=name if tls else None,
            limit=4096,
        )
    except OSError:
        return False
    try:
        if certificate_only:
            return True
        writer.write(f"GET / HTTP/1.1\r\nHost: {name}\r\nConnection: close\r\n\r\n".encode("ascii"))
        await writer.drain()
        status = _STATUS.fullmatch(await stream.readline())
        return status is not None and 200 <= int(status[1]) < 300
    except (OSError, ValueError):
        return False
    finally:
        writer.close()
