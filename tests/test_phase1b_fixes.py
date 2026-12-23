import os
from pathlib import Path

from core.config_loader import load_policies, load_settings
from core.controller import AgentController
from core.daemon import AgentDaemon
from core.paths import PROJECT_ROOT, resolve_project_path
from core.policy_engine import redact_audit_summary
from core.ui_state import UIStateStore


def test_b1_paths_resolve_against_project_root_from_different_cwd(tmp_path: Path) -> None:
    orig_cwd = os.getcwd()
    try:
        os.chdir(tmp_path)  # Launch from an arbitrary directory (e.g. System32 / Startup)
        settings = load_settings("config/settings.yaml")
        policies = load_policies("config/policies.yaml")
        assert Path(settings.audit_db).is_absolute()
        assert Path(settings.audit_db).is_relative_to(PROJECT_ROOT)
        assert Path(settings.ui_state_file).is_relative_to(PROJECT_ROOT)
        assert resolve_project_path("extensions/yt_ad_skipper").exists()
        assert policies.version == "1.2"
    finally:
        os.chdir(orig_cwd)


def test_edge2_daemon_shutdown_unregisters_kill_switch_last(tmp_path: Path) -> None:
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
""",
        encoding="utf-8",
    )
    daemon = AgentDaemon(settings_path=settings_file, policies_path="config/policies.yaml")
    order: list[str] = []

    orig_ka_stop = daemon.keep_awake.stop
    orig_audit_close = daemon.audit.close
    orig_ks_stop = daemon._kill_switch.stop

    def _ka_stop() -> None:
        order.append("keep_awake")
        orig_ka_stop()

    def _audit_close() -> None:
        order.append("audit")
        orig_audit_close()

    def _ks_stop() -> None:
        order.append("kill_switch")
        orig_ks_stop()

    daemon.keep_awake.stop = _ka_stop  # type: ignore[method-assign]
    daemon.audit.close = _audit_close  # type: ignore[method-assign]
    daemon._kill_switch.stop = _ks_stop  # type: ignore[method-assign]

    daemon.shutdown()
    assert order == ["keep_awake", "audit", "kill_switch"]


def test_edge3_extended_redaction_npm_az_openssl_sqlcmd_and_x_auth_token() -> None:
    cases = [
        ("npm config set //registry.npmjs.org/:_authToken npm_abc123456789", "npm_abc123456789"),
        ("az login -u alice@corp.com -p AzPass999", "AzPass999"),
        ("openssl enc -aes-256-cbc -k OpenSSLKey77 -in a -out b", "OpenSSLKey77"),
        ("sqlcmd -S localhost -U sa -P SqlPass123!", "SqlPass123!"),
    ]
    for raw, leaked in cases:
        redacted = redact_audit_summary(raw)
        assert leaked not in redacted, f"Leaked in: {redacted}"

    x_auth = redact_audit_summary('curl -H "X-Auth-Token: super_secret_99"')
    assert x_auth == 'curl -H "X-Auth-Token: [REDACTED]"'


def test_edge5_get_snapshot_never_blocks_on_audit_lock(tmp_path: Path) -> None:
    settings_file = tmp_path / "settings.yaml"
    settings_file.write_text(
        f"""agent:
  phase: "1B"
  data_dir: "{tmp_path.as_posix()}"
  audit_db: "{(tmp_path / 'audit.db').as_posix()}"
  file_index_db: "{(tmp_path / 'file_index.db').as_posix()}"
  ui_state_file: "{(tmp_path / 'ui_state.json').as_posix()}"
""",
        encoding="utf-8",
    )
    daemon = AgentDaemon(settings_path=settings_file, policies_path="config/policies.yaml")
    ctrl = AgentController(daemon, UIStateStore(tmp_path / "ui_state.json"))
    try:
        # Hold audit lock; get_snapshot() MUST still return immediately without touching SQLite
        daemon.audit._lock.acquire()
        try:
            snap = ctrl.get_snapshot()
            assert snap.phase == "1B"
            assert snap.pending_tasks == 0
        finally:
            daemon.audit._lock.release()
    finally:
        daemon.shutdown()


def test_edge9_ui_state_does_not_mutate_memory_if_disk_write_fails(tmp_path: Path) -> None:
    store = UIStateStore(tmp_path / "ui_state.json")
    assert store.get().master_enabled is True

    def _boom(_cand) -> None:
        raise OSError("disk full")

    store._write_candidate_unlocked = _boom  # type: ignore[method-assign]
    try:
        store.set_master_enabled(False)
        raise AssertionError("Expected OSError")
    except OSError:
        pass
    assert store.get().master_enabled is True
