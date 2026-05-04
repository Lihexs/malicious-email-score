import asyncio
import ipaddress
import socket
from urllib.parse import urlparse


class FetchBlocked(Exception):
    pass


async def assert_fetchable_url(url: str, resolve_hosts: bool) -> None:
    parsed = urlparse(url)
    host = parsed.hostname
    if parsed.scheme not in {"http", "https"} or not host:
        raise FetchBlocked("Only HTTP and HTTPS URLs can be fetched.")

    if is_blocked_host(host):
        raise FetchBlocked("Private, local, and internal hosts are not fetched.")

    if resolve_hosts:
        await assert_public_dns_resolution(host, parsed.port)


async def assert_public_dns_resolution(host: str, port: int | None) -> None:
    try:
        addresses = await asyncio.to_thread(socket.getaddrinfo, host, port or 443)
    except socket.gaierror as error:
        raise FetchBlocked("Host could not be resolved.") from error

    for address in addresses:
        ip = ipaddress.ip_address(address[4][0])
        if is_blocked_ip(ip):
            raise FetchBlocked("Host resolves to a private or internal address.")


def is_blocked_host(host: str) -> bool:
    normalized = host.lower().rstrip(".")
    if normalized in {"localhost", "localhost.localdomain"}:
        return True

    try:
        return is_blocked_ip(ipaddress.ip_address(normalized))
    except ValueError:
        return False


def is_blocked_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    return any(
        (
            ip.is_private,
            ip.is_loopback,
            ip.is_link_local,
            ip.is_multicast,
            ip.is_reserved,
            ip.is_unspecified,
        )
    )
