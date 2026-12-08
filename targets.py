"""Validate targets and pin connections to approved DNS results."""
import ipaddress
import re
import socket

import config


class TargetRejected(ValueError):
    pass


def normalize_target(value: str) -> str:
    value = value.strip().rstrip(".")
    if value.startswith("[") and value.endswith("]"):
        value = value[1:-1]
    if not value or any(c in value for c in "/\\@?#%"):
        raise ValueError("Enter a hostname or IP address, without a URL, path, or credentials")
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        pass
    try:
        value = value.encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise ValueError("Invalid hostname") from exc
    if len(value) > 253 or not all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label) for label in value.split(".")):
        raise ValueError("Invalid hostname; put the port in the separate port field")
    return value


def resolve_target(target: str, port: int):
    """Reject mixed public/private answers too; never resolve again when connecting."""
    addresses = socket.getaddrinfo(target, port, type=socket.SOCK_STREAM)
    unique = []
    for family, kind, protocol, _, address in addresses:
        ip = ipaddress.ip_address(address[0])
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
            ip = ip.ipv4_mapped
        if ip.is_multicast or ip.is_unspecified:
            raise TargetRejected("Enter a unicast endpoint address")
        if not config.ALLOW_PRIVATE_TARGETS and not ip.is_global:
            raise TargetRejected("Private, loopback, link-local, and reserved targets are disabled")
        entry = (family, kind, protocol, address)
        if entry not in unique:
            unique.append(entry)
    if not unique:
        raise OSError("Target has no usable DNS addresses")
    return unique
