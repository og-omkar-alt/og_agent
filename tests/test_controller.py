from pathlib import Path
import threading

from core.controller import AgentController, UISnapshot
from core.daemon import AgentDaemon
from core.models import ConfirmOutcome, PolicyDecision
from core.privacy_guard import ForegroundContext
from core.ui_state import UIStateStore


def _make_daemon(tmp_path: Path, confirm_cb) -> AgentDaemon:
    settings_file = tmp_path / "settings.yaml"
    settings_file.write_text(
        f"""agent:
  phase: "1B"
  data_dir: "{tmp_path.as_posix()}"
  audit_db: "{(tmp_path / 'audit.db').as_posix()}"
  file_index_db: "{(tmp_path / 'file_index.db').as_posix()}"
  ui_state_file: "{(tmp_path / 'ui_state.json').as_posix()}"
  kill_switch_log: "{(tmp_path / 'kill_switch.log').as_posix()}"
kill_switch:
  modifiers:
    - "ctrl"
    - "alt"
  key: "k"
  hard_exit_timeout_sec: 0.15
keep_awake:
  input_activity_interval_sec: 45
""",
        encoding="utf-8",
    )
    daemon = AgentDaemon(
        settings_path=settings_file,
        policies_path="config/policies.yaml",
        confirm_callback=confirm_cb,
    )
    daemon.privacy._context_provider = lambda: ForegroundContext(
        process_name="code.exe", window_title="workspace"
    )
    return daemon


def test_controller_runs_policy_off_caller_thread_and_respects_master_toggle(tmp_path: Path) -> None:
    caller_tid = threading.get_ident()
    confirm_tids: list[int] = []

    def confirm_cb(_req, _reason) -> ConfirmOutcome:
        confirm_tids.append(threading.get_ident())
        return ConfirmOutcome(
            approved=True,
            decision=PolicyDecision.ALLOW_USER,
            reason="Approved in test",
        )

    daemon = _make_daemon(tmp_path, confirm_cb)

    class DummyBackend:
        def set_execution_state(self, _flags: int) -> bool:
            return True
        def send_zero_drift_mouse_nudge(self) -> bool:
            return True

    daemon.keep_awake._backend = DummyBackend()
    ctrl = AgentController(daemon, UIStateStore(tmp_path / "ui_state.json"))
    ctrl.start()
    try:
        done = threading.Event()
        snaps: list[UISnapshot] = []

        def on_done(snap: UISnapshot) -> None:
            snaps.append(snap)
            done.set()

        ctrl.submit("test_ask", {}, done_cb=on_done)
        assert done.wait(timeout=2.0) is True
        assert len(confirm_tids) == 1
        assert confirm_tids[0] != caller_tid
        assert "ALLOW_USER" in snaps[-1].last_message

        done.clear()
        ctrl.submit("set_stay_awake", {"enabled": True}, done_cb=on_done)
        assert done.wait(timeout=2.0) is True
        assert snaps[-1].stay_awake_active is True

        done.clear()
        ctrl.submit("set_master", {"enabled": False}, done_cb=on_done)
        assert done.wait(timeout=2.0) is True
        assert snaps[-1].ui_state.master_enabled is False
        assert snaps[-1].stay_awake_active is False

        done.clear()
        ctrl.submit("set_stay_awake", {"enabled": True}, done_cb=on_done)
        assert done.wait(timeout=2.0) is True
        assert snaps[-1].stay_awake_active is False
        assert "Master toggle ON" in snaps[-1].last_message
    finally:
        ctrl.stop()
        daemon.shutdown()
