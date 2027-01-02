from datetime import datetime
from typing import Annotated, Optional

from pydantic import AfterValidator, BaseModel, Field, StringConstraints, field_validator

from app.services.ignored_indicators import DEFAULT_DAYS, MAX_DAYS, normalise_pattern


def _one_line(v: str) -> str:
    if any(ord(c) < 32 or ord(c) == 127 for c in v):
        raise ValueError("Line breaks and control characters are not allowed")
    return v


Note = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=200), AfterValidator(_one_line)]


class IgnoredIndicatorCreate(BaseModel):
    pattern: str = Field(max_length=255, description="IPv4 address, IPv4 CIDR range, domain, or *.domain for its subdomains")
    note: Note
    days: Optional[int] = Field(DEFAULT_DAYS, ge=1, le=MAX_DAYS, description="Expires this many days from now; null = never.")

    @field_validator("pattern")
    @classmethod
    def _pattern(cls, v):
        return normalise_pattern(v)


class IgnoredIndicatorUpdate(BaseModel):
    note: Optional[Note] = None
    days: Optional[int] = Field(None, ge=1, le=MAX_DAYS, description=(
        "Renew: expires this many days from now; null = never. Leave it out to keep the expiry."))


class IgnoredIndicatorOut(BaseModel):
    id: int
    pattern: str
    note: str
    expires_at: Optional[datetime] = None
    created_by: Optional[int] = None
    created_at: Optional[datetime] = None

    class Config:
        from_attributes = True


Name = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=120), AfterValidator(_one_line)]
Description = Annotated[str, StringConstraints(strip_whitespace=True, max_length=500), AfterValidator(_one_line)]


class IgnoredListCreate(BaseModel):
    name: Name
    description: Optional[Description] = None
    shared: bool = False
    show_author: bool = Field(False, description="Let organizations see your name and the organization you are working in.")


class IgnoredListUpdate(BaseModel):
    name: Optional[Name] = None
    description: Optional[Description] = None
    shared: Optional[bool] = Field(None, description="Organizations can subscribe, and subscriptions have effect.")
    show_author: Optional[bool] = Field(None, description="Let organizations see the author and their organization.")


class IgnoredListOut(BaseModel):
    id: int
    name: str
    description: Optional[str] = None
    shared: bool
    show_author: bool
    author: Optional[str] = Field(None, description=(
        "Name of the super admin who created it, never an email address. Organizations get it with show_author only."))
    author_organization: Optional[str] = Field(None, description="The organization they were working in.")
    entries: int = Field(description="Entries that have not expired.")
    expired: int
    subscribed: bool = Field(description="Whether the active organization subscribes to it.")
    subscribers: Optional[int] = Field(None, description="Organizations that subscribe; super admins only.")
