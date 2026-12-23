from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
import re
import threading
import time
from typing import Any, Callable

import yaml

from core.config_loader import WorkflowSettings
from core.models import ActionOrigin, ActionRequest, EffectType, ExecutionTier, PolicyDecision
from core.policy_engine import PolicyEngine
from skills.keep_awake import KeepAwakeSkill
from skills.local_finder import LocalFinderSkill, is_symlink_or_reparse_point

VALID_WORKFLOW_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,47}$")
ALLOWED_FINDER_SOURCES = frozenset({"downloads", "local_files", "whatsapp"})
ALLOWED_STEP_ACTIONS = frozenset(
    {
        "keep_awake.stay_awake",
        "keep_awake.input_activity",
        "local_finder.index",
        "local_finder.search",
        "wait",
    }
)
ALLOWED_TOP_KEYS = frozenset({"id", "name", "description", "enabled", "shadow_mode", "steps"})
ALLOWED_STEP_KEYS = frozenset({"action", "params", "label"})

MAX_YAML_ALIASES = 10
MAX_YAML_NODES = 500


@dataclass(frozen=True)
class WorkflowStep:
    action: str
    params: dict[str, Any]
    label: str = ""


@dataclass(frozen=True)
class WorkflowSpec:
    workflow_id: str
    name: str
    description: str
    enabled: bool
    shadow_mode: bool
    steps: tuple[WorkflowStep, ...]
    source_file: str


@dataclass(frozen=True)
class StepOutcome:
    index: int
    action: str
    decision: str
    ok: bool
    message: str


@dataclass(frozen=True)
class WorkflowRunResult:
    workflow_id: str
    ok: bool
    aborted: bool
    shadow_mode: bool
    steps_completed: int
    outcomes: tuple[StepOutcome, ...]
    summary: str


def _count_yaml_nodes(obj: Any, limit: int = MAX_YAML_NODES) -> int:
    count = 1
    if isinstance(obj, dict):
        for k, v in obj.items():
            count += _count_yaml_nodes(k, limit)
            count += _count_yaml_nodes(v, limit)
            if count > limit:
                return count
    elif isinstance(obj, list):
        for item in obj:
            count += _count_yaml_nodes(item, limit)
            if count > limit:
                return count
    return count


def _validate_step(
    raw_step: Any, idx: int, max_wait_sec: float
) -> WorkflowStep:
    if not isinstance(raw_step, dict):
        raise ValueError(f"Step #{idx + 1} must be a mapping.")
    unknown_keys = set(raw_step.keys()) - ALLOWED_STEP_KEYS
    if unknown_keys:
        raise ValueError(f"Step #{idx + 1} has unsupported keys: {sorted(unknown_keys)}")

    action = str(raw_step.get("action", "")).strip()
    if action not in ALLOWED_STEP_ACTIONS:
        raise ValueError(
            f"Step #{idx + 1} action '{action}' is forbidden (allowed: {sorted(ALLOWED_STEP_ACTIONS)})."
        )

    params = raw_step.get("params", {})
    if params is None:
        params = {}
    if not isinstance(params, dict):
        raise ValueError(f"Step #{idx + 1} params must be a mapping.")

    label = str(raw_step.get("label", "")).strip()[:80]

    # Action-specific parameter validation (strict allowlist)
    if action == "keep_awake.stay_awake":
        if not set(params.keys()).issubset({"enabled"}):
            raise ValueError(f"Step #{idx + 1} keep_awake.stay_awake accepts only 'enabled'.")
        clean_params = {"enabled": bool(params.get("enabled", True))}
    elif action == "keep_awake.input_activity":
        if not set(params.keys()).issubset({"enabled", "duration_min"}):
            raise ValueError(
                f"Step #{idx + 1} keep_awake.input_activity accepts only 'enabled' and 'duration_min'."
            )
        dur = int(params.get("duration_min", 60))
        if dur < 1 or dur > 240:
            raise ValueError(f"Step #{idx + 1} duration_min must be between 1 and 240.")
        clean_params = {"enabled": bool(params.get("enabled", True)), "duration_min": dur}
    elif action == "local_finder.index":
        if not set(params.keys()).issubset({"sources"}):
            raise ValueError(f"Step #{idx + 1} local_finder.index accepts only 'sources'.")
        raw_sources = params.get("sources", ["downloads"])
        if not isinstance(raw_sources, list) or not raw_sources:
            raise ValueError(f"Step #{idx + 1} sources must be a non-empty list.")
        clean_sources = [str(s).strip().lower() for s in raw_sources]
        bad = [s for s in clean_sources if s not in ALLOWED_FINDER_SOURCES]
        if bad:
            raise ValueError(f"Step #{idx + 1} invalid finder source(s): {bad}")
        clean_params = {"sources": clean_sources}
    elif action == "local_finder.search":
        if not set(params.keys()).issubset({"query", "sources", "limit"}):
            raise ValueError(f"Step #{idx + 1} local_finder.search has invalid params.")
        query = str(params.get("query", "")).strip()
        if not query or len(query) > 120:
            raise ValueError(f"Step #{idx + 1} search query must be 1..120 chars.")
        raw_sources = params.get("sources", ["downloads"])
        if not isinstance(raw_sources, list):
            raise ValueError(f"Step #{idx + 1} sources must be a list.")
        clean_sources = [str(s).strip().lower() for s in raw_sources]
        bad = [s for s in clean_sources if s not in ALLOWED_FINDER_SOURCES]
        if bad:
            raise ValueError(f"Step #{idx + 1} invalid finder source(s): {bad}")
        limit = max(1, min(int(params.get("limit", 5)), 20))
        clean_params = {"query": query, "sources": clean_sources, "limit": limit}
    elif action == "wait":
        if not set(params.keys()).issubset({"seconds"}):
            raise ValueError(f"Step #{idx + 1} wait accepts only 'seconds'.")
        secs = float(params.get("seconds", 1.0))
        if secs <= 0.0 or secs > max_wait_sec:
            raise ValueError(f"Step #{idx + 1} wait seconds must be in (0, {max_wait_sec}].")
        clean_params = {"seconds": secs}
    else:
        raise ValueError(f"Unsupported action: {action}")

    return WorkflowStep(action=action, params=clean_params, label=label)


def parse_workflow_file(path: Path, settings: WorkflowSettings) -> WorkflowSpec:
    """Safely load and strictly validate a single YAML workflow file."""
    max_bytes = settings.max_file_kb * 1024
    st = path.stat()
    if st.st_size > max_bytes:
        raise ValueError(f"Workflow file exceeds {settings.max_file_kb} KB cap.")

    raw_text = path.read_text(encoding="utf-8")
    # Guard against YAML billion-laughs anchor/alias expansion before parsing
    alias_tokens = len(re.findall(r"(?:^|\s)[&*][A-Za-z0-9_-]+", raw_text))
    if alias_tokens > MAX_YAML_ALIASES:
        raise ValueError(f"Too many YAML anchors/aliases ({alias_tokens} > {MAX_YAML_ALIASES}).")

    data = yaml.safe_load(raw_text)
    if not isinstance(data, dict):
        raise ValueError("Workflow YAML root must be a mapping.")
    if _count_yaml_nodes(data) > MAX_YAML_NODES:
        raise ValueError(f"Workflow YAML exceeds {MAX_YAML_NODES} nodes.")

    unknown_top = set(data.keys()) - ALLOWED_TOP_KEYS
    if unknown_top:
        raise ValueError(f"Unsupported top-level workflow keys: {sorted(unknown_top)}")

    wf_id = str(data.get("id", path.stem)).strip().lower()
    if not VALID_WORKFLOW_ID_RE.match(wf_id):
        raise ValueError(
            f"Invalid workflow id '{wf_id}' (use lowercase a-z, 0-9, '_', '-'; max 48 chars)."
        )

    name = str(data.get("name", wf_id)).strip()[:80]
    if not name:
        raise ValueError("Workflow 'name' cannot be empty.")
    description = str(data.get("description", "")).strip()[:200]
    enabled = bool(data.get("enabled", True))
    shadow_mode = bool(data.get("shadow_mode", False))

    raw_steps = data.get("steps")
    if not isinstance(raw_steps, list) or not raw_steps:
        raise ValueError("Workflow must define a non-empty 'steps' list.")
    if len(raw_steps) > settings.max_steps:
        raise ValueError(f"Workflow exceeds max_steps ({len(raw_steps)} > {settings.max_steps}).")

    steps = tuple(
        _validate_step(step, i, max_wait_sec=settings.max_wait_sec)
        for i, step in enumerate(raw_steps)
    )
    return WorkflowSpec(
        workflow_id=wf_id,
        name=name,
        description=description,
        enabled=enabled,
        shadow_mode=shadow_mode,
        steps=steps,
        source_file=path.name,
    )


class WorkflowEngine:
    """Auto-loads `workflows/*.yaml` and executes validated deterministic steps via PolicyEngine."""

    def __init__(
        self,
        policy: PolicyEngine,
        keep_awake: KeepAwakeSkill,
        local_finder: LocalFinderSkill,
        settings: WorkflowSettings | None = None,
    ) -> None:
        self._policy = policy
        self._keep_awake = keep_awake
        self._local_finder = local_finder
        self._settings = settings or WorkflowSettings()

        self._lock = threading.Lock()
        self._run_lock = threading.Lock()
        self._stop_event = threading.Event()
        self._is_running = False
        self._active_workflow_id: str | None = None
        self._workflows: dict[str, WorkflowSpec] = {}
        self._load_errors: dict[str, str] = {}
        self.reload()

    @property
    def workflows_dir(self) -> Path:
        return Path(self._settings.dir).resolve()

    @property
    def is_running(self) -> bool:
        return self._is_running

    def request_stop_nowait(self) -> None:
        self._stop_event.set()
        self._local_finder.request_stop()

    def reload(self) -> tuple[list[WorkflowSpec], dict[str, str]]:
        wf_dir = self.workflows_dir
        loaded: dict[str, WorkflowSpec] = {}
        errors: dict[str, str] = {}

        if wf_dir.exists() and wf_dir.is_dir() and not is_symlink_or_reparse_point(wf_dir):
            candidates = sorted(
                list(wf_dir.glob("*.yaml")) + list(wf_dir.glob("*.yml")),
                key=lambda p: p.name.lower(),
            )
            for fp in candidates:
                if is_symlink_or_reparse_point(fp):
                    errors[fp.name] = "Skipped symlink/junction workflow file"
                    continue
                try:
                    resolved = fp.resolve()
                    if not resolved.is_relative_to(wf_dir):
                        errors[fp.name] = "Blocked path escaping workflows directory"
                        continue
                    spec = parse_workflow_file(resolved, self._settings)
                    if spec.workflow_id in loaded:
                        errors[fp.name] = f"Duplicate workflow id '{spec.workflow_id}'"
                        continue
                    loaded[spec.workflow_id] = spec
                except Exception as exc:
                    errors[fp.name] = str(exc)

        with self._lock:
            self._workflows = loaded
            self._load_errors = errors
        return list(loaded.values()), dict(errors)

    def list_workflows(self) -> list[WorkflowSpec]:
        with self._lock:
            return list(self._workflows.values())

    def load_errors(self) -> dict[str, str]:
        with self._lock:
            return dict(self._load_errors)

    def run_workflow(
        self,
        workflow_id: str,
        shadow_override: bool = False,
    ) -> WorkflowRunResult:
        with self._lock:
            spec = self._workflows.get(workflow_id.strip().lower())

        if spec is None:
            return WorkflowRunResult(
                workflow_id=workflow_id,
                ok=False,
                aborted=False,
                shadow_mode=shadow_override,
                steps_completed=0,
                outcomes=(),
                summary=f"Workflow '{workflow_id}' not found.",
            )

        if not spec.enabled:
            return WorkflowRunResult(
                workflow_id=spec.workflow_id,
                ok=False,
                aborted=False,
                shadow_mode=spec.shadow_mode or shadow_override,
                steps_completed=0,
                outcomes=(),
                summary=f"Workflow '{spec.workflow_id}' is disabled in YAML.",
            )

        effective_shadow = bool(spec.shadow_mode or shadow_override)

        # Gate workflow invocation itself through PolicyEngine
        run_req = ActionRequest(
            skill="workflow",
            action="run",
            tier=ExecutionTier.TIER_0_OS_API,
            effect=EffectType.OS_STATE,
            origin=ActionOrigin.DETERMINISTIC_RULE,
            target_summary=f"Run workflow '{spec.workflow_id}' ({len(spec.steps)} steps)",
        )
        run_pol = self._policy.evaluate(run_req, shadow_override=False)
        if not run_pol.allowed:
            return WorkflowRunResult(
                workflow_id=spec.workflow_id,
                ok=False,
                aborted=False,
                shadow_mode=effective_shadow,
                steps_completed=0,
                outcomes=(),
                summary=f"[{run_pol.decision.value}] {run_pol.reason}",
            )

        if not self._run_lock.acquire(blocking=False):
            return WorkflowRunResult(
                workflow_id=spec.workflow_id,
                ok=False,
                aborted=False,
                shadow_mode=effective_shadow,
                steps_completed=0,
                outcomes=(),
                summary="Another workflow is already running.",
            )

        outcomes: list[StepOutcome] = []
        aborted = False
        all_ok = True
        self._stop_event.clear()
        self._is_running = True
        self._active_workflow_id = spec.workflow_id
        try:
            for idx, step in enumerate(spec.steps):
                if self._stop_event.is_set():
                    aborted = True
                    all_ok = False
                    break
                outcome = self._execute_step(idx, step, effective_shadow)
                outcomes.append(outcome)
                if not outcome.ok:
                    all_ok = False
                    break
        finally:
            self._is_running = False
            self._active_workflow_id = None
            self._run_lock.release()

        mode_str = " (SHADOW)" if effective_shadow else ""
        if aborted:
            summary = f"Workflow '{spec.workflow_id}'{mode_str} aborted after {len(outcomes)}/{len(spec.steps)} steps."
        elif all_ok:
            summary = f"Workflow '{spec.workflow_id}'{mode_str} completed ({len(outcomes)}/{len(spec.steps)} steps)."
        else:
            last = outcomes[-1] if outcomes else None
            detail = f"{last.decision}: {last.message}" if last else "failed"
            summary = f"Workflow '{spec.workflow_id}'{mode_str} stopped at step {len(outcomes)}: {detail}"

        return WorkflowRunResult(
            workflow_id=spec.workflow_id,
            ok=all_ok and not aborted,
            aborted=aborted,
            shadow_mode=effective_shadow,
            steps_completed=len(outcomes),
            outcomes=tuple(outcomes),
            summary=summary,
        )

    def _execute_step(
        self, idx: int, step: WorkflowStep, shadow: bool
    ) -> StepOutcome:
        action = step.action
        p = step.params

        if action == "wait":
            req = ActionRequest(
                skill="workflow",
                action="wait",
                tier=ExecutionTier.TIER_0_OS_API,
                effect=EffectType.READ_ONLY_LOCAL,
                origin=ActionOrigin.DETERMINISTIC_RULE,
                target_summary=f"Workflow wait {p['seconds']}s",
            )
            pol = self._policy.evaluate(req, shadow_override=shadow)
            if pol.shadow_mode:
                return StepOutcome(idx, action, pol.decision.value, True, pol.reason)
            if not pol.allowed:
                return StepOutcome(idx, action, pol.decision.value, False, pol.reason)
            cancelled = self._stop_event.wait(timeout=float(p["seconds"]))
            if cancelled:
                return StepOutcome(idx, action, "ABORTED", False, "Cancelled during wait")
            return StepOutcome(idx, action, pol.decision.value, True, f"Waited {p['seconds']}s")

        if action == "keep_awake.stay_awake":
            enabled = bool(p["enabled"])
            sub_action = "stay_awake" if enabled else "stay_awake_off"
            req = ActionRequest(
                skill="keep_awake",
                action=sub_action,
                tier=ExecutionTier.TIER_0_OS_API,
                effect=EffectType.OS_STATE,
                origin=ActionOrigin.DETERMINISTIC_RULE,
                target_summary=f"Workflow: Stay Awake {'ON' if enabled else 'OFF'}",
            )
            pol = self._policy.evaluate(req, shadow_override=shadow)
            if pol.shadow_mode:
                return StepOutcome(idx, action, pol.decision.value, True, pol.reason)
            if not pol.allowed:
                return StepOutcome(idx, action, pol.decision.value, False, pol.reason)
            res = (
                self._keep_awake.enable_stay_awake()
                if enabled
                else self._keep_awake.disable_stay_awake()
            )
            return StepOutcome(idx, action, pol.decision.value, res.ok, res.message)

        if action == "keep_awake.input_activity":
            enabled = bool(p["enabled"])
            dur = int(p.get("duration_min", 60))
            sub_action = "input_activity" if enabled else "input_activity_off"
            req = ActionRequest(
                skill="keep_awake",
                action=sub_action,
                tier=ExecutionTier.TIER_0_OS_API,
                effect=EffectType.UI_INPUT if enabled else EffectType.OS_STATE,
                origin=ActionOrigin.DETERMINISTIC_RULE,
                target_summary=f"Workflow: Input-Activity {'ON ' + str(dur) + 'm' if enabled else 'OFF'}",
            )
            pol = self._policy.evaluate(req, shadow_override=shadow)
            if pol.shadow_mode:
                return StepOutcome(idx, action, pol.decision.value, True, pol.reason)
            if not pol.allowed:
                return StepOutcome(idx, action, pol.decision.value, False, pol.reason)
            res = (
                self._keep_awake.enable_input_activity(duration_min=dur)
                if enabled
                else self._keep_awake.disable_input_activity()
            )
            return StepOutcome(idx, action, pol.decision.value, res.ok, res.message)

        if action == "local_finder.index":
            sources = list(p["sources"])
            req = ActionRequest(
                skill="local_finder",
                action="index",
                tier=ExecutionTier.TIER_0_OS_API,
                effect=EffectType.READ_ONLY_LOCAL,
                origin=ActionOrigin.DETERMINISTIC_RULE,
                target_summary=f"Workflow: index {', '.join(sources)}",
            )
            pol = self._policy.evaluate(req, shadow_override=shadow)
            if pol.shadow_mode:
                return StepOutcome(idx, action, pol.decision.value, True, pol.reason)
            if not pol.allowed:
                return StepOutcome(idx, action, pol.decision.value, False, pol.reason)
            s = self._local_finder.index_sources(sources)
            return StepOutcome(
                idx,
                action,
                pol.decision.value,
                True,
                f"Indexed {s.indexed} files (scanned {s.scanned})",
            )

        if action == "local_finder.search":
            query = str(p["query"])
            sources = list(p["sources"])
            limit = int(p["limit"])
            req = ActionRequest(
                skill="local_finder",
                action="search",
                tier=ExecutionTier.TIER_0_OS_API,
                effect=EffectType.READ_ONLY_LOCAL,
                origin=ActionOrigin.DETERMINISTIC_RULE,
                target_summary=f"Workflow: search '{query}'",
            )
            pol = self._policy.evaluate(req, shadow_override=shadow)
            if pol.shadow_mode:
                return StepOutcome(idx, action, pol.decision.value, True, pol.reason)
            if not pol.allowed:
                return StepOutcome(idx, action, pol.decision.value, False, pol.reason)
            hits = self._local_finder.search(query=query, enabled_sources=sources, limit=limit)
            return StepOutcome(idx, action, pol.decision.value, True, f"Found {len(hits)} hit(s)")

        return StepOutcome(idx, action, PolicyDecision.DENY_POLICY.value, False, "Unknown action")

    def status(self) -> dict[str, Any]:
        with self._lock:
            return {
                "loaded_count": len(self._workflows),
                "workflow_ids": list(self._workflows.keys()),
                "error_count": len(self._load_errors),
                "errors": dict(self._load_errors),
                "is_running": self._is_running,
                "active_workflow": self._active_workflow_id,
            }
