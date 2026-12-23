from pathlib import Path
import threading
import time

from core.daemon import AgentDaemon
from core.kill_switch import GlobalKillSwitch
from skills.keep_awake import (
    ES_CONTINUOUS,
    ES_DISPLAY_REQUIRED,
    ES_SYSTEM_REQUIRED,
    KeepAwakeSkill,
)
from skills.mouse_hook import Win32PhysicalInputMonitor


class FakeOSBackend:
    def __init__(self) -> None:
        self.state_calls: list[tuple[int, int]] = []
        self.nudges: int = 0

    def set_execution_state(self, flags: int) -> bool:
        self.state_calls.append((threading.get_ident(), flags))
        return True

    def send_zero_drift_mouse_nudge(self) -> bool:
        self.nudges += 1
        return True


class FakeInputMonitor:
    def __init__(self, idle_sec: float = 100.0) -> None:
        self.idle_sec = idle_sec
        self.started = False
        self.stopped = False
        self.nowait_stopped = False
        self._physical = 0
        self._synthetic = 0

    def start(self) -> None:
        self.started = True

    def stop(self) -> None:
        self.stopped = True

    def request_stop_nowait(self) -> None:
        self.nowait_stopped = True

    def seconds_since_physical_input(self) -> float:
        return self.idle_sec

    @property
    def physical_event_count(self) -> int:
        return self._physical

    @property
    def synthetic_event_count(self) -> int:
        return self._synthetic


def _write_temp_settings(tmp_path: Path) -> Path:
    settings_file = tmp_path / "settings.yaml"
    settings_file.write_text(
        f"""agent:
  phase: "1B"
  data_dir: "{tmp_path.as_posix()}"
  audit_db: "{(tmp_path / 'test_audit.db').as_posix()}"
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
    return settings_file


def test_stay_awake_runs_enable_and_disable_on_same_thread() -> None:
    backend = FakeOSBackend()
    skill = KeepAwakeSkill(backend=backend, input_monitor=FakeInputMonitor())
    try:
        assert skill.enable_stay_awake().ok is True
        assert skill.disable_stay_awake().ok is True
        t1, flags1 = backend.state_calls[0]
        t2, flags2 = backend.state_calls[1]
        assert t1 == t2
        assert flags1 == (ES_CONTINUOUS | ES_SYSTEM_REQUIRED | ES_DISPLAY_REQUIRED)
        assert flags2 == ES_CONTINUOUS
    finally:
        skill.stop()


def test_input_activity_pauses_when_physical_input_recent() -> None:
    backend = FakeOSBackend()
    monitor = FakeInputMonitor(idle_sec=2.0)
    skill = KeepAwakeSkill(
        backend=backend,
        input_monitor=monitor,
        interval_sec=0.03,
        pause_after_physical_sec=60.0,
    )
    try:
        assert skill.enable_input_activity(duration_min=1).ok is True
        time.sleep(0.12)
        assert backend.nudges == 0
    finally:
        skill.stop()
        assert monitor.stopped is True


def test_input_activity_expires_promptly_and_fires_callback() -> None:
    backend = FakeOSBackend()
    monitor = FakeInputMonitor(idle_sec=120.0)
    expired = threading.Event()
    skill = KeepAwakeSkill(
        backend=backend,
        input_monitor=monitor,
        interval_sec=45.0,
        pause_after_physical_sec=60.0,
        on_input_activity_expired=expired.set,
    )
    try:
        t0 = time.monotonic()
        skill._start_input_activity_seconds(0.08, label="0.08s", mins=1)
        assert expired.wait(timeout=0.5) is True
        assert (time.monotonic() - t0) < 0.45
    finally:
        skill.stop()


def test_generation_guard_blocks_stale_startup_and_teardown() -> None:
    ks = GlobalKillSwitch(["ctrl", "alt"], "k", on_trigger=lambda: None)
    ks._generation = 2
    assert ks._activate_state_if_generation(1, 1111) is False
    assert ks._running is False
    assert ks._tid is None
    assert ks._activate_state_if_generation(2, 2222) is True
    assert ks._running is True
    assert ks._tid == 2222
    ks._clear_state_if_generation(1)
    assert ks._running is True
    ks._clear_state_if_generation(2)
    assert ks._running is False
    assert ks._tid is None

    mon = Win32PhysicalInputMonitor()
    mon._generation = 3
    assert mon._activate_state_if_generation(2, 3333) is False
    assert mon._activate_state_if_generation(3, 4444) is True
    mon._clear_state_if_generation(2)
    assert mon._running is True
    mon._clear_state_if_generation(3)
    assert mon._running is False


def test_emergency_stop_under_200ms_and_fallback_log_written(tmp_path: Path) -> None:
    exit_codes: list[int] = []
    daemon = AgentDaemon(
        settings_path=_write_temp_settings(tmp_path),
        policies_path="config/policies.yaml",
        confirm_callback=lambda _r, _s: False,
        exit_fn=exit_codes.append,
    )
    try:
        daemon._shutdown_event.set()
        daemon.keep_awake._input_lock.acquire()
        daemon.keep_awake._state_lock.acquire()
        daemon.audit._lock.acquire()
        try:
            t0 = time.perf_counter()
            daemon.emergency_stop()
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
        finally:
            daemon.audit._lock.release()
            daemon.keep_awake._state_lock.release()
            daemon.keep_awake._input_lock.release()

        assert exit_codes == [0]
        assert elapsed_ms < 200.0, f"emergency_stop took {elapsed_ms:.1f}ms"
        fb = tmp_path / "kill_switch.log"
        assert fb.exists(), "Expected fallback kill_switch.log when SQLite lock is contended"
        assert "kill_switch.emergency_stop" in fb.read_text(encoding="utf-8")
    finally:
        daemon.audit.close()
