"""Building blocks shared by all API schemas."""

from typing import Annotated, ClassVar, Generic, TypeVar

from pydantic import (
    AfterValidator,
    BaseModel,
    BeforeValidator,
    ConfigDict,
    Field,
    StringConstraints,
    model_validator,
)

T = TypeVar("T")


class InputModel(BaseModel):
    """Base for request bodies: unknown fields are rejected, text is trimmed."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class UpdateModel(InputModel):
    """Base for PATCH bodies: only the fields sent are changed.

    Fields listed in ``not_nullable`` may be omitted but not set to null.
    """

    not_nullable: ClassVar[frozenset[str]] = frozenset()

    @model_validator(mode="after")
    def _reject_nulls(self):
        for name in self.not_nullable & self.model_fields_set:
            if getattr(self, name) is None:
                raise ValueError(f"'{name}' cannot be null")
        return self

    def changes(self) -> dict:
        """The fields the client actually sent."""
        return self.model_dump(exclude_unset=True)


class OutputModel(BaseModel):
    """Base for responses, built from database objects."""

    model_config = ConfigDict(from_attributes=True)


def _blank_to_none(value: object) -> object:
    if isinstance(value, str) and not value.strip():
        return None
    return value


def text_field(max_length: int):
    """An optional text field: blank strings become ``None``."""
    return Annotated[
        Annotated[str, StringConstraints(max_length=max_length)] | None,
        BeforeValidator(_blank_to_none),
        Field(default=None),
    ]


def required_text(max_length: int):
    return Annotated[str, Field(min_length=1, max_length=max_length)]


def optional_validator(validator):
    """Wrap a validator so it can be used with ``AfterValidator`` on optional fields."""

    def check(value):
        return None if value is None else validator(value)

    return AfterValidator(check)


class Page(BaseModel, Generic[T]):
    """A page of results with the information needed to fetch the next one."""

    items: list[T]
    total: int
    limit: int
    offset: int
