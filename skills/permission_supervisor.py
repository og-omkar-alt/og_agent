from __future__ import annotations

from dataclasses import dataclass
import hashlib
import importlib.util
from pathlib import Path
import re
import sys
import threading
import time
from typing import Any, Callable, Protocol

from core.config_loader import PermissionSupervisorSettings
from core.models import (
    ActionOrigin,
    ActionRequest,
    AuditRecord,
    EffectType,
    ExecutionTier,
    PolicyDecision,
    RiskTier,
)
from core.policy_engine import PolicyEngine, redact_audit_summary
from core.privacy_guard import PrivacyGuard
from core.storage import AuditStore
from skills.base import BaseSkill, SkillResult

# Recognized Antigravity / VS Code / Electron approval button labels
APPROVE_BUTTON_RE = re.compile(r"(?i)^(?:allow(?:\s+once)?|approve|run(?:\s+command)?|accept)$")
# Extract command lines from common IDE permission dialog text
_CMD_EXTRACT_PATTERNS = (
    re.compile(r"(?i)(?:run\s+command|execute|command)\s*:\s*`?([^\r\n`]+)`?"),
    re.compile(r"`([^`\r\n]{2,240})`"),
)
_CWD_EXTRACT_RE = re.compile(r"(?i)(?:in|cwd|working\s+directory|workspace)\s*:\s*([^\r\n]+)")


@dataclass(frozen=True)
class DetectedPrompt:
    """Normalized representation of an IDE/Electron command approval prompt."""

    hwnd: int
    process_name: str
    window_title: str
    command: str
    working_dir: str | None
    approve_label: str = "Allow"
    raw_dialog_text: str = ""
    backend_ref: Any = None

    @property
    def fingerprint(self) -> str:
        payload = (
            f"{self.hwnd}|{self.process_name.lower()}|"
            f"{self.command.strip()}|{(self.working_dir or '').strip()}"
        )
        return hashlib.sha256(payload.encode("utf-8", errors="ignore")).hexdigest()[:16]


@dataclass(frozen=True)
class GeminiEnvInfo:
    """Discovered local Antigravity/Gemini paths (matches Phase 0 verified host layout)."""

    gemini_home: str
    exists: bool
    detected_dirs: tuple[str, ...]
    config_files: tuple[str, ...]


def discover_gemini_environment(gemini_home: str | Path = "~/.gemini") -> GeminiEnvInfo:
    """Read-only probe of ~/.gemini/ (antigravity, antigravity-ide, config, etc.)."""
    root = Path(gemini_home).expanduser()
    if not root.exists() or not root.is_dir():
        return GeminiEnvInfo(
            gemini_home=str(root),
            exists=False,
            detected_dirs=(),
            config_files=(),
        )
    known = (
        "antigravity",
        "antigravity-ide",
        "antigravity-browser-profile",
        "config",
        "sandbox",
    )
    dirs: list[str] = []
    cfg_files: list[str] = []
    try:
        for name in known:
            p = root / name
            if p.exists() and p.is_dir():
                dirs.append(name)
        for sub in ("config", "antigravity", "antigravity-ide"):
            sp = root / sub
            if sp.exists() and sp.is_dir():
                for candidate in ("settings.json", "config.json", "mcp_config.json"):
                    cf = sp / candidate
                    if cf.exists() and cf.is_file():
                        cfg_files.append(f"{sub}/{candidate}")
    except OSError:
        pass
    return GeminiEnvInfo(
        gemini_home=str(root.resolve()),
        exists=True,
        detected_dirs=tuple(dirs),
        config_files=tuple(cfg_files),
    )


def parse_prompt_text(raw_text: str) -> tuple[str, str | None]:
    """Deterministically extract (command, working_dir) from dialog text.

    Fail-closed: returns ("", None) if no explicit command is found.
    """
    if not raw_text or not raw_text.strip():
        return "", None
    cmd = ""
    for pat in _CMD_EXTRACT_PATTERNS:
        m = pat.search(raw_text)
        if m:
            cmd = m.group(1).strip()
            break
    cwd: str | None = None
    m_cwd = _CWD_EXTRACT_RE.search(raw_text)
    if m_cwd:
        cwd = m_cwd.group(1).strip().strip('"').strip("'")
    return cmd, cwd


def is_command_unambiguous(command: str) -> bool:
    """Fail-closed sanity check: reject empty, multi-line, or ellipsis-truncated commands."""
    cmd = command.strip()
    if not cmd:
        return False
    if "\n" in cmd or "\r" in cmd:
        return False
    if "..." in cmd or "\u2026" in cmd:
        return False
    return True


class UIAPromptBackend(Protocol):
    @property
    def is_available(self) -> bool: ...
    def inspect_foreground_prompt(
        self, allowed_processes: frozenset[str]
    ) -> DetectedPrompt | None: ...
    def click_approve(self, prompt: DetectedPrompt) -> bool: ...


_APPROVE_BUTTON_NAMES = (
    "Allow",
    "Allow once",
    "Approve",
    "Run",
    "Run command",
    "Accept",
)
# Native Windows UIA Property & ControlType IDs
_UIA_CONTROL_TYPE_PROP = 30003
_UIA_NAME_PROP = 30005
_UIA_BUTTON_TYPE = 50000
_UIA_TEXT_TYPE = 50020
_UIA_EDIT_TYPE = 50004
_UIA_DOCUMENT_TYPE = 50030
_UIA_TREE_SCOPE_DESCENDANTS = 4
_UIA_INVOKE_PATTERN_ID = 10000


class Win32UIABackend:
    """Fast Tier 1 Windows UI Automation backend via cached native IUIAutomation (~100ms on Electron).

    Pushes ControlType==Button + Name filtering into native Windows C++ UIA via
    `CreateAndCondition` so idle polls return 0 COM wrappers without walking Electron's
    accessibility tree in Python. Degrades cleanly when pywinauto is absent or on non-Windows.
    """

    def __init__(self) -> None:
        self._available = (
            sys.platform == "win32" and importlib.util.find_spec("pywinauto") is not None
        )
        self._local = threading.local()
        self._dll_lock = threading.Lock()
        self._user32: Any = None
        self._kernel32: Any = None

    @property
    def is_available(self) -> bool:
        return self._available

    def _ensure_initialized(self) -> bool:
        if not self._available:
            return False
        if getattr(self._local, "iuia", None) is not None:
            return True
        try:
            import ctypes
            from ctypes import wintypes
            import functools
            try:
                import comtypes  # type: ignore

                comtypes.CoInitialize()
            except Exception:
                pass
            import warnings
            warnings.filterwarnings("ignore", message=".*STA COM threading mode.*", category=UserWarning)
            from pywinauto.uia_defines import IUIA  # type: ignore

            with self._dll_lock:
                if self._user32 is None or self._kernel32 is None:
                    user32 = ctypes.WinDLL("user32", use_last_error=True)
                    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
                    user32.GetForegroundWindow.argtypes = []
                    user32.GetForegroundWindow.restype = wintypes.HWND
                    user32.GetWindowThreadProcessId.argtypes = [
                        wintypes.HWND,
                        ctypes.POINTER(wintypes.DWORD),
                    ]
                    user32.GetWindowThreadProcessId.restype = wintypes.DWORD
                    user32.GetWindowTextLengthW.argtypes = [wintypes.HWND]
                    user32.GetWindowTextLengthW.restype = ctypes.c_int
                    user32.GetWindowTextW.argtypes = [wintypes.HWND, wintypes.LPWSTR, ctypes.c_int]
                    user32.GetWindowTextW.restype = ctypes.c_int
                    kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
                    kernel32.OpenProcess.restype = wintypes.HANDLE
                    kernel32.QueryFullProcessImageNameW.argtypes = [
                        wintypes.HANDLE,
                        wintypes.DWORD,
                        wintypes.LPWSTR,
                        ctypes.POINTER(wintypes.DWORD),
                    ]
                    kernel32.QueryFullProcessImageNameW.restype = wintypes.BOOL
                    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
                    kernel32.CloseHandle.restype = wintypes.BOOL
                    self._user32 = user32
                    self._kernel32 = kernel32

            iuia = IUIA().iuia
            c_btn = iuia.CreatePropertyCondition(_UIA_CONTROL_TYPE_PROP, _UIA_BUTTON_TYPE)
            name_conds = [
                iuia.CreatePropertyCondition(_UIA_NAME_PROP, name)
                for name in _APPROVE_BUTTON_NAMES
            ]
            c_names = functools.reduce(iuia.CreateOrCondition, name_conds)
            approve_cond = iuia.CreateAndCondition(c_btn, c_names)

            text_conds = [
                iuia.CreatePropertyCondition(_UIA_CONTROL_TYPE_PROP, ct)
                for ct in (_UIA_TEXT_TYPE, _UIA_EDIT_TYPE, _UIA_DOCUMENT_TYPE)
            ]
            text_cond = functools.reduce(iuia.CreateOrCondition, text_conds)

            self._local.iuia = iuia
            self._local.approve_cond = approve_cond
            self._local.text_cond = text_cond
            return True
        except Exception:
            self._available = False
            return False

    def _get_foreground_hwnd_proc_title(self) -> tuple[int, str, str]:
        import ctypes
        from ctypes import wintypes
        import os

        hwnd = int(self._user32.GetForegroundWindow() or 0)
        if hwnd == 0:
            return 0, "", ""

        pid = wintypes.DWORD(0)
        self._user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
        if pid.value == 0:
            return 0, "", ""

        proc_name = ""
        hproc = self._kernel32.OpenProcess(0x1000, False, pid.value)
        if not hproc:
            return 0, "", ""
        try:
            size = wintypes.DWORD(4096)
            buf = ctypes.create_unicode_buffer(size.value)
            if self._kernel32.QueryFullProcessImageNameW(hproc, 0, buf, ctypes.byref(size)):
                proc_name = os.path.basename(buf.value).lower()
        finally:
            self._kernel32.CloseHandle(hproc)

        tlen = int(self._user32.GetWindowTextLengthW(hwnd) or 0)
        title = ""
        if tlen > 0:
            tbuf = ctypes.create_unicode_buffer(min(tlen + 1, 512))
            self._user32.GetWindowTextW(hwnd, tbuf, len(tbuf))
            title = tbuf.value
        return hwnd, proc_name, title

    def inspect_foreground_prompt(
        self, allowed_processes: frozenset[str]
    ) -> DetectedPrompt | None:
        if not self._ensure_initialized():
            return None
        try:
            hwnd, proc_name, title = self._get_foreground_hwnd_proc_title()
            if hwnd == 0 or proc_name not in allowed_processes:
                return None

            root_el = self._local.iuia.ElementFromHandle(hwnd)
            if root_el is None:
                return None

            matches = root_el.FindAll(_UIA_TREE_SCOPE_DESCENDANTS, self._local.approve_cond)
            count = int(getattr(matches, "Length", 0) or 0)
            if count <= 0:
                return None

            approve_el = matches.GetElement(0)
            approve_label = str(getattr(approve_el, "CurrentName", "") or "Allow").strip()

            # Walk up 2 levels from the button to gather local dialog text cleanly
            walker = self._local.iuia.ControlViewWalker
            container = approve_el
            for _ in range(2):
                parent = walker.GetParentElement(container)
                if parent is None:
                    break
                container = parent

            text_els = container.FindAll(_UIA_TREE_SCOPE_DESCENDANTS, self._local.text_cond)
            tcount = min(int(getattr(text_els, "Length", 0) or 0), 40)
            texts: list[str] = []
            for i in range(tcount):
                el = text_els.GetElement(i)
                val = str(getattr(el, "CurrentName", "") or "").strip()
                if val:
                    texts.append(val)

            joined = "\n".join(texts)
            cmd, cwd = parse_prompt_text(joined)
            if not cmd:
                return None

            return DetectedPrompt(
                hwnd=hwnd,
                process_name=proc_name,
                window_title=title,
                command=cmd,
                working_dir=cwd,
                approve_label=approve_label,
                raw_dialog_text=joined[:500],
                backend_ref=approve_el,
            )
        except Exception:
            return None

    def click_approve(self, prompt: DetectedPrompt) -> bool:
        if not self._available or prompt.backend_ref is None:
            return False
        ref = prompt.backend_ref
        try:
            # Native COM IUIAutomationElement InvokePattern
            if hasattr(ref, "GetCurrentPattern"):
                pat = ref.GetCurrentPattern(_UIA_INVOKE_PATTERN_ID)
                if pat is not None:
                    from comtypes.gen.UIAutomationClient import IUIAutomationInvokePattern  # type: ignore

                    pat.QueryInterface(IUIAutomationInvokePattern).Invoke()
                    return True
        except Exception:
            pass
        try:
            if hasattr(ref, "invoke"):
                ref.invoke()
                return True
        except Exception:
            pass
        return False


class PermissionSupervisorSkill(BaseSkill):
    """Tier 1 Deterministic IDE/Antigravity Permission Supervisor.

    Security invariants (Spec v1.2, Phase 3):
    - Starts in SHADOW MODE (`shadow_mode=True`) by default — audits `SHADOW_WOULD_ALLOW` /
      `SHADOW_WOULD_ASK` / `DENY_*` without ever clicking.
    - Only inspects windows belonging to `allowed_processes`.
    - Every prompt is evaluated through `PolicyEngine.evaluate(req, shadow_override=...)`.
    - Rejects empty, multi-line, or ellipsis-truncated (`...` / `…`) commands fail-closed.
    - Before any live click, performs a strict TOCTOU re-check against BOTH `PrivacyGuard`
      and a fresh `backend.inspect_foreground_prompt()` fingerprint match; any mismatch
      aborts the click and writes an `ABORTED_TOCTOU` audit row.
    """

    name = "permission_supervisor"
    tier = ExecutionTier.TIER_1_UIA_DOM

    def __init__(
        self,
        policy: PolicyEngine,
        privacy: PrivacyGuard,
        audit: AuditStore,
        settings: PermissionSupervisorSettings | None = None,
        backend: UIAPromptBackend | None = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._policy = policy
        self._privacy = privacy
        self._audit = audit
        self._settings = settings or PermissionSupervisorSettings()
        self._backend = backend or Win32UIABackend()
        self._clock = clock
        self._allowed_processes = frozenset(p.lower() for p in self._settings.allowed_processes)
        self._gemini_env = discover_gemini_environment(self._settings.gemini_home)

        self._lock = threading.Lock()
        self._shadow_mode = bool(self._settings.shadow_mode)
        self._running = False
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._seen: dict[str, float] = {}

        # Counters
        self._prompts_seen = 0
        self._shadow_logged = 0
        self._auto_clicked = 0
        self._denied_count = 0
        self._toctou_aborted = 0

    @property
    def shadow_mode(self) -> bool:
        return self._shadow_mode

    @property
    def is_running(self) -> bool:
        return self._running

    def set_shadow_mode(self, enabled: bool) -> SkillResult:
        with self._lock:
            self._shadow_mode = bool(enabled)
        mode = "SHADOW (observe-only, zero clicks)" if self._shadow_mode else "LIVE (auto-click allowlisted repo commands)"
        return SkillResult(ok=True, verified=True, message=f"Permission Supervisor mode: {mode}.")

    def start(self) -> SkillResult:
        with self._lock:
            if self._running:
                return SkillResult(ok=True, message="Permission Supervisor already running.")
            self._stop_event.clear()
            self._running = True
            self._thread = threading.Thread(
                target=self._poll_loop, name="ide-permission-supervisor", daemon=True
            )
            self._thread.start()
        mode_lbl = "SHADOW" if self._shadow_mode else "LIVE"
        uia_note = "" if self._backend.is_available else " (pywinauto not installed; UIA inactive)"
        return SkillResult(
            ok=True,
            verified=True,
            message=f"IDE Permission Supervisor started [{mode_lbl}]{uia_note}.",
        )

    def request_stop_nowait(self) -> None:
        self._stop_event.set()
        self._running = False

    def stop(self) -> None:
        with self._lock:
            self._running = False
            self._stop_event.set()
            thread = self._thread
            self._thread = None
        if thread is not None and thread is not threading.current_thread():
            thread.join(timeout=2.0)

    def _prune_seen(self, now: float) -> None:
        ttl = self._settings.prompt_dedup_ttl_sec
        expired = [fp for fp, ts in self._seen.items() if (now - ts) > ttl]
        for fp in expired:
            self._seen.pop(fp, None)

    def _log_toctou_abort(self, prompt: DetectedPrompt, reason: str) -> None:
        self._audit.log(
            AuditRecord(
                timestamp=AuditRecord.now_iso(),
                origin=ActionOrigin.DETERMINISTIC_RULE.value,
                skill=self.name,
                action="approve_cmd",
                tier_used=ExecutionTier.TIER_1_UIA_DOM.value,
                effect=EffectType.SHELL_EXEC.value,
                risk_tier=RiskTier.DENY.value,
                decision=PolicyDecision.ABORTED_TOCTOU.value,
                reason=reason,
                target_summary=redact_audit_summary(prompt.command),
                llm_tainted=False,
            )
        )

    def evaluate_prompt_once(self, prompt: DetectedPrompt) -> PolicyDecision:
        """Evaluate a single detected prompt through PrivacyGuard + PolicyEngine (+ TOCTOU if live)."""
        self._prompts_seen += 1

        # Strict process allowlist gate
        if prompt.process_name.strip().lower() not in self._allowed_processes:
            self._denied_count += 1
            return PolicyDecision.DENY_POLICY

        # Fail-closed check for empty, multi-line, or ellipsis-truncated commands
        if not is_command_unambiguous(prompt.command):
            self._audit.log(
                AuditRecord(
                    timestamp=AuditRecord.now_iso(),
                    origin=ActionOrigin.DETERMINISTIC_RULE.value,
                    skill=self.name,
                    action="approve_cmd",
                    tier_used=ExecutionTier.TIER_1_UIA_DOM.value,
                    effect=EffectType.SHELL_EXEC.value,
                    risk_tier=RiskTier.DENY.value,
                    decision=PolicyDecision.DENY_POLICY.value,
                    reason="Blocked: command is empty, multi-line, or ellipsis-truncated",
                    target_summary=redact_audit_summary(prompt.command),
                    llm_tainted=False,
                )
            )
            self._denied_count += 1
            return PolicyDecision.DENY_POLICY

        is_shadow = self._shadow_mode
        req = ActionRequest(
            skill=self.name,
            action="approve_cmd",
            tier=ExecutionTier.TIER_1_UIA_DOM,
            effect=EffectType.SHELL_EXEC,
            origin=ActionOrigin.DETERMINISTIC_RULE,
            command=prompt.command.strip(),
            working_dir=prompt.working_dir,
            target_summary=f"[{prompt.process_name}] {prompt.command.strip()}",
            requires_perception=True,
        )
        pol = self._policy.evaluate(req, shadow_override=is_shadow)

        if pol.shadow_mode:
            self._shadow_logged += 1
            return pol.decision

        if not pol.allowed:
            self._denied_count += 1
            return pol.decision

        # LIVE CLICK PATH: Mandatory TOCTOU verification right before invoking the button
        blind = self._privacy.check()
        if blind.is_blocked:
            self._toctou_aborted += 1
            self._log_toctou_abort(
                prompt, f"TOCTOU abort: privacy blind spot appeared ({blind.matched_rule})"
            )
            return PolicyDecision.ABORTED_TOCTOU

        fresh = self._backend.inspect_foreground_prompt(self._allowed_processes)
        if fresh is None or fresh.fingerprint != prompt.fingerprint:
            self._toctou_aborted += 1
            self._log_toctou_abort(
                prompt, "TOCTOU abort: foreground prompt disappeared or changed before click"
            )
            return PolicyDecision.ABORTED_TOCTOU

        clicked = self._backend.click_approve(fresh)
        if clicked:
            self._auto_clicked += 1
            return pol.decision

        self._denied_count += 1
        return PolicyDecision.DENY_POLICY

    def poll_once(self) -> PolicyDecision | None:
        """Single poll cycle (exposed for deterministic unit tests)."""
        if not self._backend.is_available:
            return None
        # Pre-perception Privacy Blind-Spot check BEFORE touching UIA tree
        if self._privacy.check().is_blocked:
            return None

        prompt = self._backend.inspect_foreground_prompt(self._allowed_processes)
        if prompt is None:
            return None

        now = self._clock()
        self._prune_seen(now)
        fp = prompt.fingerprint
        if fp in self._seen:
            return None
        self._seen[fp] = now
        return self.evaluate_prompt_once(prompt)

    def _poll_loop(self) -> None:
        while not self._stop_event.is_set():
            try:
                self.poll_once()
            except Exception:
                pass
            self._stop_event.wait(timeout=self._settings.poll_interval_sec)

    def status(self) -> dict[str, Any]:
        return {
            "running": self._running,
            "shadow_mode": self._shadow_mode,
            "uia_available": self._backend.is_available,
            "prompts_seen": self._prompts_seen,
            "shadow_logged": self._shadow_logged,
            "auto_clicked": self._auto_clicked,
            "denied": self._denied_count,
            "toctou_aborted": self._toctou_aborted,
            "gemini_home_exists": self._gemini_env.exists,
            "gemini_dirs": list(self._gemini_env.detected_dirs),
        }
