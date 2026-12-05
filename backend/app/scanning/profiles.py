"""Scan profiles: the only Nmap command lines SecureStart will run.

Users choose a profile by name; they can never pass their own Nmap flags.
This prevents option injection (for example ``--script`` or ``-oN`` to
write files) and keeps scans predictable and non-intrusive.

All profiles use a TCP connect scan (``-sT``) or a ping scan (``-sn``),
which work without administrator rights.
"""

from dataclasses import dataclass
from enum import StrEnum


class ScanProfile(StrEnum):
    DISCOVERY = "discovery"
    QUICK = "quick"
    STANDARD = "standard"


@dataclass(frozen=True)
class ProfileSpec:
    name: ScanProfile
    title: str
    description: str
    args: tuple[str, ...]
    detects_services: bool


# Options added to every scan:
#   -oX -            XML output on stdout, which SecureStart parses
#   --noninteractive ignore keyboard input
#   -T3              normal timing (gentle on small-business networks)
#   --max-retries 2  limit retransmissions
#   --host-timeout   give up on a single unresponsive host after 15 minutes
COMMON_ARGS: tuple[str, ...] = (
    "-oX",
    "-",
    "--noninteractive",
    "-T3",
    "--max-retries",
    "2",
    "--host-timeout",
    "15m",
)

PROFILES: dict[ScanProfile, ProfileSpec] = {
    ScanProfile.DISCOVERY: ProfileSpec(
        name=ScanProfile.DISCOVERY,
        title="Host discovery",
        description="Finds which hosts are online. Does not scan ports.",
        args=("-sn",),
        detects_services=False,
    ),
    ScanProfile.QUICK: ProfileSpec(
        name=ScanProfile.QUICK,
        title="Quick scan",
        description="The 100 most common TCP ports, with light service and version detection.",
        args=("-sT", "-F", "-sV", "--version-light"),
        detects_services=True,
    ),
    ScanProfile.STANDARD: ProfileSpec(
        name=ScanProfile.STANDARD,
        title="Standard scan",
        description="The 1,000 most common TCP ports, with service and version detection.",
        args=("-sT", "--top-ports", "1000", "-sV"),
        detects_services=True,
    ),
}


def build_command(nmap_path: str, profile: ScanProfile, target: str) -> list[str]:
    """Return the full argument list for ``subprocess`` (no shell is used).

    ``target`` must already be a validated IP address or CIDR network, so it
    can never start with ``-`` and be mistaken for an option.
    """
    if target.startswith("-"):
        raise ValueError("Invalid scan target")
    return [nmap_path, *PROFILES[profile].args, *COMMON_ARGS, target]
