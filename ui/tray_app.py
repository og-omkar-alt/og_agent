from __future__ import annotations

from datetime import datetime, timezone
import os
from pathlib import Path
import sys
import threading
import traceback

from PySide6.QtCore import QRect, Qt
from PySide6.QtGui import QAction, QColor, QIcon, QPainter, QPen, QPixmap
from PySide6.QtNetwork import QLocalServer, QLocalSocket
from PySide6.QtWidgets import QApplication, QMenu, QMessageBox, QSystemTrayIcon

from core.controller import AgentController, UISnapshot
from core.daemon import AgentDaemon
from core.paths import resolve_project_path
from ui.confirm_bridge import QtConfirmBridge
from ui.panel import AgentTrayPanel
from ui.theme import ACCENT_ACTIVE, ACCENT_IDLE, ACCENT_WARN, BG_CARD, BORDER_STRONG

INSTANCE_KEY = "local-os-agent-tray-v1b"


def _log_startup_error(log_path: Path, exc: BaseException) -> None:
    """Persist fatal startup tracebacks so pythonw.exe failures are never silent (B1)."""
    try:
        log_path.parent.mkdir(parents=True, exist_ok=True)
        ts = datetime.now(timezone.utc).isoformat(timespec="seconds")
        tb = "".join(traceback.format_exception(type(exc), exc, exc.__traceback__))
        with log_path.open("a", encoding="utf-8") as fh:
            fh.write(f"=== {ts} ===\n{tb}\n")
            fh.flush()
    except OSError:
        pass


def _build_tray_icon(dot_hex: str) -> QIcon:
    """Programmatic crisp 64x64 minimalist geometric icon (GUI thread only)."""
    pm = QPixmap(64, 64)
    pm.fill(Qt.GlobalColor.transparent)
    painter = QPainter(pm)
    painter.setRenderHint(QPainter.RenderHint.Antialiasing)

    painter.setBrush(QColor(BG_CARD))
    painter.setPen(QPen(QColor(BORDER_STRONG), 3))
    painter.drawRoundedRect(6, 6, 52, 52, 12, 12)

    painter.setBrush(QColor(dot_hex))
    painter.setPen(Qt.PenStyle.NoPen)
    painter.drawEllipse(22, 22, 20, 20)
    painter.end()
    return QIcon(pm)


def _acquire_single_instance_server(key: str = INSTANCE_KEY) -> tuple[QLocalServer | None, bool]:
    """Ensure only one tray instance runs.

    Returns (server, already_running).
    - If another live instance responds, sends SHOW and returns (None, True).
    - Otherwise removes any stale Unix socket (Windows named pipes clear automatically
      when the process exits) and binds a new QLocalServer; raises RuntimeError on failure.
    """
    probe = QLocalSocket()
    probe.connectToServer(key)
    if probe.waitForConnected(150):
        probe.write(b"SHOW\n")
        probe.waitForBytesWritten(150)
        probe.disconnectFromServer()
        return None, True

    QLocalServer.removeServer(key)
    server = QLocalServer()
    if not server.listen(key):
        raise RuntimeError(f"Single-instance IPC server failed to listen on '{key}': {server.errorString()}")
    return server, False


def _run_tray(app: QApplication) -> int:
    server, already_running = _acquire_single_instance_server()
    if already_running or server is None:
        return 0

    settings_path = resolve_project_path("config/settings.yaml")
    policies_path = resolve_project_path("config/policies.yaml")

    bridge = QtConfirmBridge(timeout_sec=45.0)
    daemon = AgentDaemon(
        settings_path=settings_path,
        policies_path=policies_path,
        confirm_callback=bridge.confirm,
    )
    bridge._timeout_sec = max(1.0, float(daemon.settings.confirm_timeout_sec))
    daemon.browser_bridge.set_disambiguate_callback(bridge.disambiguate_chat)

    # Refuse to launch tray UI if global kill switch fails to register (B1)
    try:
        daemon.start_background()
    except Exception:
        daemon.audit.close()
        server.close()
        QLocalServer.removeServer(INSTANCE_KEY)
        raise

    controller = AgentController(daemon=daemon)
    controller.start()

    icon_idle = _build_tray_icon(ACCENT_IDLE)
    icon_active = _build_tray_icon(ACCENT_ACTIVE)
    icon_warn = _build_tray_icon(ACCENT_WARN)

    tray = QSystemTrayIcon(app)
    tray.setIcon(icon_idle)
    tray.setToolTip(f"Local OS Agent ({daemon.kill_switch_label} kill switch)")

    quitting = {"flag": False}

    def _clean_quit() -> None:
        if quitting["flag"]:
            return
        quitting["flag"] = True
        # Hard-exit watchdog so a hung teardown never leaves the app frozen (#2)
        watchdog = threading.Timer(3.0, lambda: os._exit(1))
        watchdog.daemon = True
        watchdog.start()
        try:
            panel.hide()
            bridge.cancel_all()
            controller.stop(timeout_sec=2.0)
            daemon.shutdown()
            server.close()
            QLocalServer.removeServer(INSTANCE_KEY)
            tray.hide()
            app.quit()
        finally:
            watchdog.cancel()

    panel = AgentTrayPanel(
        controller=controller,
        on_quit=_clean_quit,
        on_emergency_stop=daemon.emergency_stop,
        confirm_bridge=bridge,
    )
    bridge.set_anchor_widget(panel)
    bridge._on_prompt_shown = lambda title, body: tray.showMessage(
        title, body, QSystemTrayIcon.MessageIcon.Information, 5000
    )

    def _update_tray_icon_on_gui(snap: UISnapshot) -> None:
        if snap.input_activity_active:
            tray.setIcon(icon_warn)
        elif snap.stay_awake_active and snap.ui_state.master_enabled:
            tray.setIcon(icon_active)
        else:
            tray.setIcon(icon_idle)

    panel.snapshot_applied.connect(_update_tray_icon_on_gui)
    controller._on_snapshot = panel.notify_snapshot

    def _toggle_panel() -> None:
        if panel.isVisible():
            panel.hide()
        else:
            geom: QRect = tray.geometry()
            panel.show_near_tray(geom)

    def _on_tray_activated(reason: QSystemTrayIcon.ActivationReason) -> None:
        if reason in (
            QSystemTrayIcon.ActivationReason.Trigger,
            QSystemTrayIcon.ActivationReason.DoubleClick,
        ):
            _toggle_panel()

    def _on_ipc_connection() -> None:
        sock = server.nextPendingConnection()
        if sock is None:
            return
        sock.waitForReadyRead(100)
        data = bytes(sock.readAll()).decode("utf-8", errors="ignore").strip()
        sock.disconnectFromServer()
        if data == "SHOW":
            panel.show_near_tray(tray.geometry())

    server.newConnection.connect(_on_ipc_connection)

    menu = QMenu()
    act_open = QAction("Open Control Panel", menu)
    act_open.triggered.connect(lambda: panel.show_near_tray(tray.geometry()))
    menu.addAction(act_open)

    menu.addSeparator()

    act_awake_on = QAction("Stay Awake ON", menu)
    act_awake_on.triggered.connect(lambda: controller.submit("set_stay_awake", {"enabled": True}))
    menu.addAction(act_awake_on)

    act_awake_off = QAction("Stay Awake OFF", menu)
    act_awake_off.triggered.connect(lambda: controller.submit("set_stay_awake", {"enabled": False}))
    menu.addAction(act_awake_off)

    act_ia_off = QAction("Input-Activity OFF", menu)
    act_ia_off.triggered.connect(lambda: controller.submit("set_input_activity", {"enabled": False}))
    menu.addAction(act_ia_off)

    menu.addSeparator()

    act_stop_all = QAction("Pause All (Master OFF)", menu)
    act_stop_all.triggered.connect(lambda: controller.submit("set_master", {"enabled": False}))
    menu.addAction(act_stop_all)

    act_kill = QAction(f"Emergency Stop ({daemon.kill_switch_label})", menu)
    act_kill.triggered.connect(daemon.emergency_stop)
    menu.addAction(act_kill)

    act_quit = QAction("Quit", menu)
    act_quit.triggered.connect(_clean_quit)
    menu.addAction(act_quit)

    tray.setContextMenu(menu)
    tray.activated.connect(_on_tray_activated)
    tray.show()

    return app.exec()


def main() -> int:
    app = QApplication(sys.argv)
    app.setApplicationName("Local OS Agent")
    app.setQuitOnLastWindowClosed(False)

    error_log = resolve_project_path("data/tray_error.log")
    try:
        return _run_tray(app)
    except Exception as exc:
        _log_startup_error(error_log, exc)
        QMessageBox.critical(
            None,
            "Local OS Agent — Startup Error",
            f"Local OS Agent failed to start:\n\n{exc}\n\nDetails written to:\n{error_log}",
        )
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
