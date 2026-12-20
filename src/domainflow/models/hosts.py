"""Names of the two sites in a single migration."""

import re
from ipaddress import ip_address
from typing import Self

from pydantic import BaseModel, ConfigDict, field_validator, model_validator

_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")


def hostname(value: str) -> str:
    name = value.removesuffix(".").lower()
    labels = name.split(".")
    if (
        not value.isascii()
        or len(name) > 253
        or len(labels) < 2
        or not all(_LABEL.fullmatch(label) for label in labels)
    ):
        raise ValueError("Expected a fully qualified ASCII site hostname")
    try:
        ip_address(name)
    except ValueError:
        return name
    raise ValueError("A site hostname cannot be an IP address")


class HostMapping(BaseModel):
    """Map one absolute site hostname to another. Supply IDNs in ASCII form."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    old: str
    new: str
    required: bool = True

    @field_validator("old", "new")
    @classmethod
    def normalize(cls, value: str) -> str:
        return hostname(value)

    @model_validator(mode="after")
    def distinct(self) -> Self:
        if self.old == self.new:
            raise ValueError("Source and destination must differ")
        return self
