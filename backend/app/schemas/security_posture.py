from typing import Literal

from pydantic import BaseModel


class SecurityRisk(BaseModel):
    area: str
    kind: str
    severity: Literal["critical", "high", "medium", "low"]
    count: int
    # The first few names of what it is about: listeners, certificates, users …
    items: list[str] = []
    # How many names there are in all. Only differs from `count` where that counts events, like sign-ins.
    item_count: int


class SecurityRisksResponse(BaseModel):
    """Dashboard: open risks, the worst first, and which areas were checked."""

    risks: list[SecurityRisk] = []
    areas: dict[str, Literal["ok", "risk", "off"]] = {}


__all__ = ["SecurityRisk", "SecurityRisksResponse"]
