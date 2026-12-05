"""Request and response schemas for scans."""

from datetime import datetime
from typing import Annotated

from pydantic import Field

from app.models.enums import ScanStatus
from app.scanning.profiles import ScanProfile
from app.schemas.common import InputModel, OutputModel


class ScanCreate(InputModel):
    target: Annotated[
        str,
        Field(
            min_length=1,
            max_length=64,
            examples=["192.168.1.0/24"],
            description="An IP address or CIDR network inside the authorized scope.",
        ),
    ]
    profile: ScanProfile = ScanProfile.QUICK


class ScanRead(OutputModel):
    id: int
    target: str
    profile: ScanProfile
    status: ScanStatus
    scope_target_id: int | None
    scope_cidr: str
    scope_authorized_by: str
    command_line: str | None = Field(description="The exact Nmap command that was run.")
    nmap_version: str | None
    raw_output_file: str | None = Field(description="Raw Nmap XML saved in the scans/ folder.")
    error_message: str | None
    hosts_up: int | None
    hosts_down: int | None
    open_ports: int | None
    created_at: datetime
    started_at: datetime | None
    finished_at: datetime | None


class ScanPortRead(OutputModel):
    port: int
    protocol: str
    state: str
    reason: str | None
    service_name: str | None
    product: str | None
    version: str | None
    extra_info: str | None
    detection_method: str | None = Field(
        description="'probed': confirmed by Nmap. 'table': guessed from the port number only."
    )
    confidence: int | None = Field(description="Nmap's confidence, 0-10.")
    cpes: list[str]


class ScanHostRead(OutputModel):
    id: int
    asset_id: int | None
    ip_address: str
    hostname: str | None
    mac_address: str | None
    mac_vendor: str | None
    os_guess: str | None
    status_reason: str | None
    ports: list[ScanPortRead]


class ScanDetail(ScanRead):
    hosts: list[ScanHostRead]


class ProfileRead(OutputModel):
    name: ScanProfile
    title: str
    description: str
    nmap_arguments: list[str]
    detects_services: bool


class EngineRead(OutputModel):
    available: bool
    version: str | None


class AssetServices(OutputModel):
    """Open ports and services found on an asset by its latest port scan."""

    asset_id: int
    scan_id: int | None
    scanned_at: datetime | None
    ports: list[ScanPortRead]
