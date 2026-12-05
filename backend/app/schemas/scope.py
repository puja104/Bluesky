"""Request and response schemas for the authorized scope."""

from datetime import UTC, datetime
from typing import Annotated

from pydantic import AwareDatetime, Field, field_validator, model_validator

from app.schemas.common import InputModel, OutputModel, UpdateModel, required_text, text_field


class ScopeCreate(InputModel):
    name: required_text(100)
    cidr: Annotated[str, Field(min_length=1, max_length=64, examples=["192.168.1.0/24"])]
    description: text_field(2000)
    authorized_by: Annotated[
        str,
        Field(
            min_length=1,
            max_length=200,
            description="Person who authorized assessment of this network.",
        ),
    ]
    authorization_reference: text_field(200)
    authorized_at: AwareDatetime | None = Field(
        default=None, description="When authorization was given. Defaults to now."
    )
    expires_at: AwareDatetime | None = Field(
        default=None, description="Optional end of the authorization period."
    )
    authorization_confirmed: bool = Field(
        description=(
            "Must be true: confirms you own this network or have written permission to assess it."
        ),
    )

    @field_validator("authorization_confirmed")
    @classmethod
    def _must_confirm(cls, value: bool) -> bool:
        if value is not True:
            raise ValueError(
                "You must confirm that you own this network or have permission to assess it"
            )
        return value

    @field_validator("authorized_at")
    @classmethod
    def _not_in_future(cls, value: datetime | None) -> datetime | None:
        if value is not None and value > datetime.now(UTC):
            raise ValueError("authorized_at cannot be in the future")
        return value

    @model_validator(mode="after")
    def _expiry_after_authorization(self) -> "ScopeCreate":
        start = self.authorized_at or datetime.now(UTC)
        if self.expires_at is not None and self.expires_at <= start:
            raise ValueError("expires_at must be later than authorized_at")
        return self


class ScopeUpdate(UpdateModel):
    """Only descriptive fields can change; the authorization record is fixed."""

    not_nullable = frozenset({"name", "is_active"})

    name: required_text(100) | None = None
    description: text_field(2000)
    is_active: bool | None = None
    expires_at: AwareDatetime | None = None


class ScopeRead(OutputModel):
    id: int
    name: str
    cidr: str
    description: str | None
    authorized_by: str
    authorization_reference: str | None
    authorized_at: datetime
    expires_at: datetime | None
    is_active: bool
    created_at: datetime
    updated_at: datetime
    num_addresses: int = Field(description="Number of IP addresses in the range.")
    is_private: bool = Field(description="True for private (RFC 1918 / ULA) ranges.")
    is_expired: bool
    is_effective: bool = Field(description="Active and not expired: scans are allowed.")


class ScopeCheck(OutputModel):
    ip_address: str
    in_scope: bool
    matching_scope_ids: list[int]
