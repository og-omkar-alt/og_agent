import os
from pathlib import Path

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

try:
    from PySide6.QtWidgets import QApplication
    from ui.panel import AgentTrayPanel
    HAS_PYSIDE6 = True
except ImportError:
    HAS_PYSIDE6 = False


def test_panel_smoke_if_pyside6_installed(tmp_path: Path) -> None:
    if not HAS_PYSIDE6:
        return
    from core.controller import AgentController
    from core.daemon import AgentDaemon
    from core.ui_state import UIStateStore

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
    app = QApplication.instance() or QApplication([])
    daemon = AgentDaemon(settings_path=settings_file, policies_path="config/policies.yaml")
    ctrl = AgentController(daemon, UIStateStore(tmp_path / "ui_state.json"))
    panel = AgentTrayPanel(ctrl, on_quit=app.quit, on_emergency_stop=lambda: None)
    try:
        panel.apply_snapshot(ctrl.get_snapshot())
        assert panel._master_btn.isChecked() is True
    finally:
        panel.close()
        ctrl.stop()
        daemon.shutdown()


def test_confirm_and_disambiguate_dialogs_are_titled_topmost() -> None:
    if not HAS_PYSIDE6:
        return
    import threading
    from types import SimpleNamespace
    from PySide6.QtCore import Qt
    from ui.confirm_bridge import (
        ConfirmDialog,
        DisambiguateChatDialog,
        QtConfirmBridge,
        _PendingDisambig,
        _PendingPrompt,
    )

    app = QApplication.instance() or QApplication([])
    bridge = QtConfirmBridge(timeout_sec=5.0)
    assert bridge.has_active_dialog is False

    prompt = _PendingPrompt(
        request_id=1,
        skill_action="web_whatsapp.fill_draft",
        reason="Test approval",
        effect="external_send",
        timeout_sec=5.0,
        done=threading.Event(),
    )
    dlg = ConfirmDialog(prompt)
    try:
        flags = dlg.windowFlags()
        assert bool(flags & Qt.WindowType.WindowStaysOnTopHint)
        assert bool(flags & Qt.WindowType.WindowTitleHint)
        assert bool(flags & Qt.WindowType.WindowCloseButtonHint)
        assert not bool(flags & Qt.WindowType.FramelessWindowHint)
    finally:
        dlg.close()

    pd = _PendingDisambig(
        request_id=2,
        alias="nimish",
        candidates=[SimpleNamespace(display_name="Nimish", last_message_snippet="hi")],
        timeout_sec=5.0,
        done=threading.Event(),
    )
    ddlg = DisambiguateChatDialog(pd)
    try:
        flags = ddlg.windowFlags()
        assert bool(flags & Qt.WindowType.WindowStaysOnTopHint)
        assert bool(flags & Qt.WindowType.WindowTitleHint)
        assert bool(flags & Qt.WindowType.WindowCloseButtonHint)
        assert not bool(flags & Qt.WindowType.FramelessWindowHint)
    finally:
        ddlg.close()
    app.processEvents()
