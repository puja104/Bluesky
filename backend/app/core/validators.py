"""Validation and normalisation of network identifiers.

These functions are used by the API schemas, so every IP address, network,
hostname and MAC address is checked and stored in one canonical form
(for example ``AA:BB:CC:DD:EE:FF`` for MAC addresses). Each raises
``ValueError`` with a message that is safe to show to the user.
"""

import ipaddress
import re

IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network

_HOSTNAME_LABEL = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$")
_MAC_HEX = re.compile(r"^[0-9a-f]{12}$")


def normalize_ip_address(value: str) -> str:
    """Return the canonical text form of a single IPv4 or IPv6 address."""
    try:
        address = ipaddress.ip_address(value.strip())
    except ValueError:
        raise ValueError(f"'{value}' is not a valid IPv4 or IPv6 address") from None
    if address.is_unspecified or address.is_multicast:
        raise ValueError(f"'{address}' is not a usable host address")
    return str(address)


def parse_network(value: str, max_addresses: int) -> IPNetwork:
    """Parse a network in CIDR notation (a bare address means a single host).

    Host bits must be zero, so ``192.168.1.0/24`` is accepted but
    ``192.168.1.5/24`` is rejected rather than silently changed: an
    authorization record should say exactly what the user typed and meant.
    """
    text = value.strip()
    try:
        network = ipaddress.ip_network(text, strict=True)
    except ValueError as exc:
        if "has host bits set" in str(exc):
            suggestion = ipaddress.ip_network(text, strict=False)
            raise ValueError(f"'{text}' has host bits set; did you mean '{suggestion}'?") from None
        raise ValueError(f"'{text}' is not a valid IP address or CIDR network") from None

    if network.network_address.is_unspecified:
        raise ValueError("The unspecified address range (0.0.0.0 or ::) cannot be in scope")
    if network.is_multicast or network.is_reserved:
        raise ValueError(f"'{network}' is a multicast or reserved range and cannot be in scope")
    if network.num_addresses > max_addresses:
        raise ValueError(
            f"'{network}' contains {network.num_addresses:,} addresses; "
            f"the maximum allowed is {max_addresses:,}. Split it into smaller ranges."
        )
    return network


def normalize_hostname(value: str) -> str:
    """Validate a DNS hostname (RFC 1123) and return it in lower case."""
    name = value.strip().lower().rstrip(".")
    if not name or len(name) > 253:
        raise ValueError("Hostname must be between 1 and 253 characters")
    if not all(_HOSTNAME_LABEL.match(label) for label in name.split(".")):
        raise ValueError(
            "Hostname may only contain letters, digits, hyphens and dots, "
            "and labels cannot start or end with a hyphen"
        )
    return name


def normalize_mac_address(value: str) -> str:
    """Accept common MAC formats and return ``AA:BB:CC:DD:EE:FF``."""
    digits = re.sub(r"[:\-.]", "", value.strip().lower())
    if not _MAC_HEX.match(digits):
        raise ValueError(f"'{value}' is not a valid MAC address")
    return ":".join(digits[i : i + 2] for i in range(0, 12, 2)).upper()
