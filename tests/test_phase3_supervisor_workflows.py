from pathlib import Path
import threading
import time

from core.config_loader import (
    PermissionSupervisorSettings,
    WorkflowSettings,
    load_policies,
)
from core.controller import AgentController, UISnapshot
from core.daemon import AgentDaemon
from core.models import ConfirmOutcome, PolicyDecision
from core.pii_scrubber import scrub_for_index
from core.policy_engine import PolicyEngine
from core.privacy_guard import ForegroundContext, PrivacyGuard
from core.storage import AuditStore
from core.ui_state import UIStateStore
from core.workflows import WorkflowEngine, parse_workflow_file
from skills.permission_supervisor import (
    DetectedPrompt,
    PermissionSupervisorSkill,
    discover_gemini_environment,
    is_command_unambiguous,
    parse_prompt_text,
)


class FakeUIABackend:
    def __init__(self, prompts: list[DetectedPrompt | None]) -> None:
        self._prompts = list(prompts)
        self.clicks: list[DetectedPrompt] = []
        self.is_available = True

    def inspect_foreground_prompt(
        self, allowed_processes: frozenset[str]
    ) -> DetectedPrompt | None:
        if not self._prompts:
            return None
        p = self._prompts.pop(0) if len(self._prompts) > 1 else self._prompts[0]
        if p is not None and p.process_name.lower() not in allowed_processes:
            return None
        return p

    def click_approve(self, prompt: DetectedPrompt) -> bool:
        self.clicks.append(prompt)
        return True


def _make_supervisor(
    tmp_path: Path,
    trusted_root: Path,
    backend: FakeUIABackend,
    shadow_mode: bool = True,
    fg_provider=None,
    confirm_result: bool = False,
) -> tuple[PermissionSupervisorSkill, AuditStore]:
    cfg = load_policies("config/policies.yaml")
    cfg.trusted_workspace_roots = [str(trusted_root)]
    store = AuditStore(tmp_path / "sup_audit.db")
    ctx_fn = fg_provider or (
        lambda: ForegroundContext(process_name="antigravity.exe", window_title="Antigravity")
    )
    privacy = PrivacyGuard(cfg, context_provider=ctx_fn)
    policy = PolicyEngine(
        policy=cfg,
        audit_store=store,
        privacy_guard=privacy,
        confirm_callback=lambda _r, _s: confirm_result,
    )
    sup = PermissionSupervisorSkill(
        policy=policy,
        privacy=privacy,
        audit=store,
        settings=PermissionSupervisorSettings(shadow_mode=shadow_mode, poll_interval_sec=0.25),
        backend=backend,
    )
    return sup, store


def test_phase2_minor_polish_split_pan_and_tight_invoice() -> None:
    for pan_var in ["ABCDE 1234 F", "ABCDE-1234-F", "ABCDE1234F"]:
        res = scrub_for_index(f"Ref {pan_var} submitted", filename="note.txt")
        assert res.is_sensitive_doc is True, f"Missed PAN variant: {pan_var}"
        assert "pan" in res.doc_tags
        assert res.indexed_body == ""

    bare_phone = scrub_for_index("Call me at 919876543211 tomorrow", filename="memo.txt")
    assert "invoice" not in bare_phone.doc_tags


def test_supervisor_shadow_mode_never_clicks_and_logs_shadow_would_allow(tmp_path: Path) -> None:
    repo = tmp_path / "trusted_repo"
    repo.mkdir()
    prompt = DetectedPrompt(
        hwnd=101,
        process_name="antigravity ide.exe",
        window_title="Antigravity IDE",
        command="pytest -v tests/",
        working_dir=str(repo),
    )
    backend = FakeUIABackend([prompt])
    sup, store = _make_supervisor(tmp_path, repo, backend, shadow_mode=True)
    try:
        dec = sup.poll_once()
        assert dec == PolicyDecision.SHADOW_WOULD_ALLOW
        assert len(backend.clicks) == 0
        assert sup.status()["shadow_logged"] == 1
        assert sup.status()["auto_clicked"] == 0
    finally:
        store.close()


def test_supervisor_live_clicks_allowlisted_and_blocks_truncated_and_destructive(tmp_path: Path) -> None:
    repo = tmp_path / "trusted_repo"
    repo.mkdir()
    good = DetectedPrompt(
        hwnd=202,
        process_name="code.exe",
        window_title="VS Code",
        command="pytest -q tests/test_storage.py",
        working_dir=str(repo),
    )
    truncated = DetectedPrompt(
        hwnd=203,
        process_name="code.exe",
        window_title="VS Code",
        command="pytest...",
        working_dir=str(repo),
    )
    evil = DetectedPrompt(
        hwnd=204,
        process_name="code.exe",
        window_title="VS Code",
        command="rm -rf /",
        working_dir=str(repo),
    )
    # Two inspections for `good` (initial + TOCTOU re-check)
    backend = FakeUIABackend([good, good])
    sup, store = _make_supervisor(tmp_path, repo, backend, shadow_mode=False)
    try:
        assert sup.poll_once() == PolicyDecision.ALLOW
        assert len(backend.clicks) == 1

        # Ellipsis-truncated command MUST be rejected fail-closed with zero click
        assert is_command_unambiguous("pytest...") is False
        assert is_command_unambiguous("pytest\u2026") is False
        assert sup.evaluate_prompt_once(truncated) == PolicyDecision.DENY_POLICY
        assert len(backend.clicks) == 1

        # Destructive command denied
        assert sup.evaluate_prompt_once(evil) == PolicyDecision.DENY_POLICY
        assert len(backend.clicks) == 1
    finally:
        store.close()


def test_supervisor_toctou_aborts_on_prompt_swap_or_privacy_blind_spot(tmp_path: Path) -> None:
    repo = tmp_path / "trusted_repo"
    repo.mkdir()
    safe_prompt = DetectedPrompt(
        hwnd=301,
        process_name="antigravity.exe",
        window_title="Antigravity",
        command="pytest -v",
        working_dir=str(repo),
    )
    swapped_prompt = DetectedPrompt(
        hwnd=301,
        process_name="antigravity.exe",
        window_title="Antigravity",
        command="rm -rf C:/Users",
        working_dir=str(repo),
    )
    # 1. Prompt swaps between check and click -> ABORTED_TOCTOU, zero click
    backend = FakeUIABackend([safe_prompt, swapped_prompt])
    sup, store = _make_supervisor(tmp_path, repo, backend, shadow_mode=False)
    try:
        dec = sup.poll_once()
        assert dec == PolicyDecision.ABORTED_TOCTOU
        assert len(backend.clicks) == 0
        assert sup.status()["toctou_aborted"] == 1
    finally:
        store.close()

    # 2. User switches to Bitwarden mid-evaluation -> ABORTED_TOCTOU, zero click
    calls = {"n": 0}

    def _shifting_fg() -> ForegroundContext:
        calls["n"] += 1
        # Call 1 (poll_once pre-check) & Call 2 (PolicyEngine check) = IDE; Call 3 (pre-click TOCTOU) = Bitwarden!
        if calls["n"] >= 3:
            return ForegroundContext(process_name="bitwarden.exe", window_title="Bitwarden")
        return ForegroundContext(process_name="antigravity.exe", window_title="Antigravity")

    backend2 = FakeUIABackend([safe_prompt, safe_prompt])
    sup2, store2 = _make_supervisor(
        tmp_path, repo, backend2, shadow_mode=False, fg_provider=_shifting_fg
    )
    try:
        dec2 = sup2.poll_once()
        assert dec2 == PolicyDecision.ABORTED_TOCTOU
        assert len(backend2.clicks) == 0
    finally:
        store2.close()


def test_parse_prompt_text_and_gemini_discovery(tmp_path: Path) -> None:
    cmd, cwd = parse_prompt_text("Run command: `pytest -v tests/`\nWorkspace: C:\\Projects\\demo")
    assert cmd == "pytest -v tests/"
    assert cwd == "C:\\Projects\\demo"

    fake_gem = tmp_path / ".gemini"
    (fake_gem / "antigravity-ide").mkdir(parents=True)
    (fake_gem / "config").mkdir(parents=True)
    (fake_gem / "config" / "settings.json").write_text("{}", encoding="utf-8")
    info = discover_gemini_environment(fake_gem)
    assert info.exists is True
    assert "antigravity-ide" in info.detected_dirs
    assert "config/settings.json" in info.config_files


def test_yaml_workflow_validation_blocks_forbidden_actions_and_yaml_bombs(tmp_path: Path) -> None:
    wf_dir = tmp_path / "workflows"
    wf_dir.mkdir()
    settings = WorkflowSettings(dir=str(wf_dir), max_steps=5, max_file_kb=16, max_wait_sec=10.0)

    # 1. Forbidden shell action
    bad_action = wf_dir / "evil.yaml"
    bad_action.write_text(
        "id: evil\nname: Evil\nsteps:\n  - action: shell.exec\n    params:\n      command: calc.exe\n",
        encoding="utf-8",
    )
    try:
        parse_workflow_file(bad_action, settings)
        raise AssertionError("Expected ValueError for forbidden action")
    except ValueError:
        pass

    # 2. YAML alias/billion-laughs bomb
    bomb = wf_dir / "bomb.yaml"
    bomb.write_text(
        "id: bomb\nname: Bomb\n"
        "a: &a [1, 2]\nb: &b [*a, *a, *a, *a, *a, *a, *a, *a, *a, *a, *a]\n"
        "steps:\n  - action: wait\n    params:\n      seconds: 1\n",
        encoding="utf-8",
    )
    try:
        parse_workflow_file(bomb, settings)
        raise AssertionError("Expected ValueError for YAML alias bomb")
    except ValueError:
        pass

    # 3. Excessive wait duration
    long_wait = wf_dir / "long_wait.yaml"
    long_wait.write_text(
        "id: long_wait\nname: Long\nsteps:\n  - action: wait\n    params:\n      seconds: 999\n",
        encoding="utf-8",
    )
    try:
        parse_workflow_file(long_wait, settings)
        raise AssertionError("Expected ValueError for excessive wait")
    except ValueError:
        pass


def test_workflow_execution_shadow_mode_ask_gate_and_nonblocking_master_off(tmp_path: Path) -> None:
    wf_dir = tmp_path / "workflows"
    wf_dir.mkdir()
    dl_dir = tmp_path / "downloads"
    dl_dir.mkdir()
    (dl_dir / "notes.txt").write_text("Algorithmic trading notes", encoding="utf-8")

    # Workflow 1: shadow dry-run (must NOT enable Stay Awake!)
    (wf_dir / "shadow_wf.yaml").write_text(
        "id: shadow_wf\nname: Shadow Test\nenabled: true\nshadow_mode: true\n"
        "steps:\n"
        "  - action: keep_awake.stay_awake\n"
        "    params:\n"
        "      enabled: true\n",
        encoding="utf-8",
    )
    # Workflow 2: ASK-gated input_activity (denied by confirm_cb=False -> stops workflow!)
    (wf_dir / "ask_wf.yaml").write_text(
        "id: ask_wf\nname: Ask Gate Test\nenabled: true\nshadow_mode: false\n"
        "steps:\n"
        "  - action: keep_awake.input_activity\n"
        "    params:\n"
        "      enabled: true\n"
        "      duration_min: 15\n",
        encoding="utf-8",
    )
    # Workflow 3: slow wait workflow to verify Master OFF cancels it immediately without blocking
    (wf_dir / "slow_wf.yaml").write_text(
        "id: slow_wf\nname: Slow Wait\nenabled: true\nshadow_mode: false\n"
        "steps:\n"
        "  - action: keep_awake.stay_awake\n"
        "    params:\n"
        "      enabled: true\n"
        "  - action: wait\n"
        "    params:\n"
        "      seconds: 5.0\n",
        encoding="utf-8",
    )

    settings_file = tmp_path / "settings.yaml"
    settings_file.write_text(
        f"""agent:
  phase: "3"
  data_dir: "{(tmp_path / 'data').as_posix()}"
  audit_db: "{(tmp_path / 'data' / 'audit.db').as_posix()}"
  file_index_db: "{(tmp_path / 'data' / 'file_index.db').as_posix()}"
  ui_state_file: "{(tmp_path / 'data' / 'ui_state.json').as_posix()}"
  kill_switch_log: "{(tmp_path / 'data' / 'kill_switch.log').as_posix()}"
local_finder:
  ocr_enabled: false
  custom_roots:
    downloads:
      - "{dl_dir.as_posix()}"
workflows:
  dir: "{wf_dir.as_posix()}"
""",
        encoding="utf-8",
    )

    daemon = AgentDaemon(
        settings_path=settings_file,
        policies_path="config/policies.yaml",
        confirm_callback=lambda _r, _s: ConfirmOutcome(False, PolicyDecision.DENY_USER, "Denied in test"),
    )

    class DummyBackend:
        def set_execution_state(self, _flags: int) -> bool:
            return True
        def send_zero_drift_mouse_nudge(self) -> bool:
            return True

    daemon.keep_awake._backend = DummyBackend()
    ctrl = AgentController(daemon, UIStateStore(tmp_path / "data" / "ui_state.json"))
    ctrl.start()
    try:
        # 1. Shadow workflow produces zero side effects
        s_res = daemon.workflows.run_workflow("shadow_wf")
        assert s_res.ok is True
        assert s_res.outcomes[0].decision == PolicyDecision.SHADOW_WOULD_ALLOW.value
        assert daemon.keep_awake.status()["stay_awake_active"] is False

        # 2. ASK-gated step stops workflow when denied
        a_res = daemon.workflows.run_workflow("ask_wf")
        assert a_res.ok is False
        assert a_res.outcomes[0].decision == PolicyDecision.DENY_USER.value
        assert daemon.keep_awake.status()["input_activity_active"] is False

        # 3. Attempting to disable Supervisor shadow mode via controller hits ASK and stays SHADOW when denied
        done = threading.Event()
        snaps: list[UISnapshot] = []
        ctrl.submit("supervisor_set_shadow", {"shadow": False}, done_cb=lambda s: (snaps.append(s), done.set()))
        assert done.wait(timeout=1.5) is True
        assert snaps[-1].supervisor_shadow is True
        assert "DENY_USER" in snaps[-1].last_message

        # 4. Enable custom_workflows, start 5s slow workflow, then Master OFF must complete in <0.5s
        done.clear()
        ctrl.submit("set_other_work", {"key": "custom_workflows", "enabled": True}, done_cb=lambda _s: done.set())
        assert done.wait(timeout=1.5) is True

        wf_done = threading.Event()
        ctrl.submit("workflow_run", {"workflow_id": "slow_wf"}, done_cb=lambda _s: wf_done.set())
        time.sleep(0.15)
        assert daemon.keep_awake.status()["stay_awake_active"] is True

        t0 = time.perf_counter()
        off_done = threading.Event()
        ctrl.submit("set_master", {"enabled": False}, done_cb=lambda _s: off_done.set())
        assert off_done.wait(timeout=0.8) is True
        elapsed = time.perf_counter() - t0
        assert elapsed < 0.5, f"Master OFF blocked for {elapsed:.2f}s behind slow workflow!"
        assert daemon.keep_awake.status()["stay_awake_active"] is False
        assert wf_done.wait(timeout=1.0) is True
    finally:
        ctrl.stop()
        daemon.shutdown()
