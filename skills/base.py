from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Any

from core.models import ExecutionTier


@dataclass(frozen=True)
class SkillResult:
    ok: bool
    message: str
    verified: bool = True
    details: dict[str, Any] | None = None


class BaseSkill(ABC):
    name: str
    tier: ExecutionTier

    @abstractmethod
    def stop(self) -> None:
        """Idempotent cleanup hook called on graceful shutdown."""

    @abstractmethod
    def status(self) -> dict[str, Any]:
        """Return lightweight diagnostic status for CLI/UI display."""
