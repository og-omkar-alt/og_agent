from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any


class RiskTier(str, Enum):
    SAFE = "safe"
    ASK = "ask"
    DENY = "deny"


class ExecutionTier(int, Enum):
    TIER_0_OS_API = 0
    TIER_1_UIA_DOM = 1
    TIER_2_LOCAL_PERCEPTION = 2
    TIER_3_LOCAL_LLM = 3


class ActionOrigin(str, Enum):
    USER_DIRECT = "user_direct"
    DETERMINISTIC_RULE = "deterministic_rule"
    LLM_PLANNER = "llm_planner"


class EffectType(str, Enum):
    READ_ONLY_LOCAL = "read_only_local"
    OS_STATE = "os_state"
    UI_INPUT = "ui_input"
    FILE_WRITE = "file_write"
    SHELL_EXEC = "shell_exec"
    EXTERNAL_NETWORK = "external_network"
    READ_ONLY_WEB = "read_only_web"
    EXTERNAL_SEND = "external_send"


class PolicyDecision(str, Enum):
    ALLOW = "ALLOW"
    ALLOW_USER = "ALLOW_USER"
    DENY_POLICY = "DENY_POLICY"
    DENY_USER = "DENY_USER"
    DENY_TIMEOUT = "DENY_TIMEOUT"
    DENY_TAINTED = "DENY_TAINTED"
    DENY_PRIVACY_BLIND_SPOT = "DENY_PRIVACY_BLIND_SPOT"
    SHADOW_WOULD_ALLOW = "SHADOW_WOULD_ALLOW"
    SHADOW_WOULD_ASK = "SHADOW_WOULD_ASK"
    ABORTED_HEALTH = "ABORTED_HEALTH"
    ABORTED_TOCTOU = "ABORTED_TOCTOU"


@dataclass(frozen=True)
class ConfirmOutcome:
    approved: bool
    decision: PolicyDecision
    reason: str


@dataclass(frozen=True)
class ActionRequest:
    skill: str
    action: str
    tier: ExecutionTier
    effect: EffectType
    origin: ActionOrigin = ActionOrigin.USER_DIRECT
    consumed_untrusted_data: bool = False
    command: str | None = None
    working_dir: str | None = None
    target_summary: str = ""
    requires_perception: bool = False
    metadata: dict[str, Any] = field(default_factory=dict)

    @property
    def qualified_name(self) -> str:
        return f"{self.skill}.{self.action}"


@dataclass(frozen=True)
class PolicyResult:
    allowed: bool
    decision: PolicyDecision
    reason: str
    risk_tier: RiskTier
    shadow_mode: bool = False


@dataclass(frozen=True)
class AuditRecord:
    timestamp: str
    origin: str
    skill: str
    action: str
    tier_used: int
    effect: str
    risk_tier: str
    decision: str
    reason: str
    target_summary: str
    llm_tainted: bool
    latency_ms: int = 0

    @staticmethod
    def now_iso() -> str:
        return datetime.now(timezone.utc).isoformat(timespec="milliseconds")
