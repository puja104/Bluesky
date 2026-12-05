"""Request and response schemas for the asset inventory."""

from datetime import datetime
from typing import Annotated

from pydantic import AfterValidator, Field

from app.core.validators import normalize_hostname, normalize_ip_address, normalize_mac_address
from app.models.enums import Criticality, DataSource, DeviceType
from app.schemas.common import InputModel, OutputModel, UpdateModel, optional_validator, text_field

Hostname = Annotated[text_field(253), optional_validator(normalize_hostname)]
MacAddress = Annotated[text_field(32), optional_validator(normalize_mac_address)]


class AssetCreate(InputModel):
    """A manually added asset. The source is always ``manual``.

    ``scan`` assets are only created by real scans and ``demo`` assets only
    by the demo seed command, so the API cannot be used to pass off made-up
    data as scan results.
    """

    ip_address: Annotated[
        str,
        Field(max_length=45, examples=["192.168.1.10"]),
        AfterValidator(normalize_ip_address),
    ]
    hostname: Hostname = None
    mac_address: MacAddress = None
    os_name: text_field(200)
    device_type: DeviceType = DeviceType.UNKNOWN
    criticality: Criticality = Criticality.MEDIUM
    owner: text_field(200)
    notes: text_field(2000)


class AssetUpdate(UpdateModel):
    """Fields that can be edited. The IP address and source cannot change."""

    not_nullable = frozenset({"device_type", "criticality"})

    hostname: Hostname = None
    mac_address: MacAddress = None
    os_name: text_field(200)
    device_type: DeviceType | None = None
    criticality: Criticality | None = None
    owner: text_field(200)
    notes: text_field(2000)


class AssetRead(OutputModel):
    id: int
    ip_address: str
    hostname: str | None
    mac_address: str | None
    os_name: str | None
    device_type: DeviceType
    criticality: Criticality
    owner: str | None
    notes: str | None
    source: DataSource
    first_seen: datetime
    last_seen: datetime
    created_at: datetime
    updated_at: datetime
