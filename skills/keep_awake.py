from __future__ import annotations

import ctypes
import queue
import sys
import threading
import time
from typing import Any, Callable, Protocol

from core.models import ExecutionTier
from skills.base import BaseSkill, SkillResult
from skills.mouse_hook import PhysicalInputMonitor, Win32PhysicalInputMonitor

ES_CONTINUOUS = 0x80000000
ES_SYSTEM_REQUIRED = 0x00000001
ES_DISPLAY_REQUIRED = 0x00000002

INPUT_MOUSE = 0
MOUSEEVENTF_MOVE = 0x0001


class OSBackend(Protocol):
    def set_execution_state(self, flags: int) -> bool: ...
    def send_zero_drift_mouse_nudge(self) -> bool: ...


class Win32OSBackend:
    """Thin Win32 wrapper for SetThreadExecutionState and zero-drift SendInput."""

    def set_execution_state(self, flags: int) -> bool:
        if sys.platform != "win32":
            return True
        from ctypes import wintypes

        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.SetThreadExecutionState.argtypes = [wintypes.DWORD]
        kernel32.SetThreadExecutionState.restype = wintypes.DWORD
        res = kernel32.SetThreadExecutionState(flags)
        return bool(res)

    def send_zero_drift_mouse_nudge(self) -> bool:
        if sys.platform != "win32":
            return True
        from ctypes import wintypes

        ULONG_PTR = ctypes.c_size_t

        class MOUSEINPUT(ctypes.Structure):
            _fields_ = [
                ("dx", wintypes.LONG),
                ("dy", wintypes.LONG),
                ("mouseData", wintypes.DWORD),
                ("dwFlags", wintypes.DWORD),
                ("time", wintypes.DWORD),
                ("dwExtraInfo", ULONG_PTR),
            ]

        class _INPUTunion(ctypes.Union):
            _fields_ = [("mi", MOUSEINPUT)]

        class INPUT(ctypes.Structure):
            _anonymous_ = ("_union",)
            _fields_ = [("type", wintypes.DWORD), ("_union", _INPUTunion)]

        user32 = ctypes.WinDLL("user32", use_last_error=True)
        user32.SendInput.argtypes = [wintypes.UINT, ctypes.POINTER(INPUT), ctypes.c_int]
        user32.SendInput.restype = wintypes.UINT

        events = (INPUT * 2)(
            INPUT(type=INPUT_MOUSE, mi=MOUSEINPUT(dx=1, dy=0, dwFlags=MOUSEEVENTF_MOVE)),
            INPUT(type=INPUT_MOUSE, mi=MOUSEINPUT(dx=-1, dy=0, dwFlags=MOUSEEVENTF_MOVE)),
        )
        sent = user32.SendInput(2, events, ctypes.sizeof(INPUT))
        return sent == 2


class KeepAwakeSkill(BaseSkill):
    """Tier 0 Screen-Active Controller with two strictly separated modes."""

    name = "keep_awake"
    tier = ExecutionTier.TIER_0_OS_API

    def __init__(
        self,
        backend: OSBackend | None = None,
        input_monitor: PhysicalInputMonitor | None = None,
        interval_sec: float = 45.0,
        pause_after_physical_sec: float = 60.0,
        default_duration_min: int = 60,
        max_duration_min: int = 240,
        clock: Callable[[], float] = time.monotonic,
        on_input_activity_expired: Callable[[], None] | None = None,
        on_input_activity_failed: Callable[[str], None] | None = None,
    ) -> None:
        self._backend = backend or Win32OSBackend()
        self._monitor = input_monitor or Win32PhysicalInputMonitor(monitor_keyboard=True)
        self._interval_sec = float(interval_sec)
        self._pause_after_physical_sec = float(pause_after_physical_sec)
        self._default_duration_min = int(default_duration_min)
        self._max_duration_min = int(max_duration_min)
        self._clock = clock
        self._on_input_activity_expired = on_input_activity_expired
        self._on_input_activity_failed = on_input_activity_failed

        self._stay_awake_active = False
        self._state_queue: queue.Queue[tuple[str, threading.Event, list[bool]]] = queue.Queue()
        self._state_thread: threading.Thread | None = None
        self._state_lock = threading.Lock()

        self._input_active = False
        self._input_stop_event = threading.Event()
        self._input_thread: threading.Thread | None = None
        self._input_expires_at: float | None = None
        self._nudges_sent: int = 0
        self._input_lock = threading.Lock()

    def _ensure_state_thread(self) -> None:
        if self._state_thread is None or not self._state_thread.is_alive():
            self._state_thread = threading.Thread(
                target=self._state_worker, name="keep-awake-state", daemon=True
            )
            self._state_thread.start()

    def _state_worker(self) -> None:
        worker_awake = False
        while True:
            cmd, done, result_box = self._state_queue.get()
            if cmd == "enable":
                ok = self._backend.set_execution_state(
                    ES_CONTINUOUS | ES_SYSTEM_REQUIRED | ES_DISPLAY_REQUIRED
                )
                if ok:
                    worker_awake = True
                result_box.append(ok)
                done.set()
            elif cmd == "disable":
                ok = self._backend.set_execution_state(ES_CONTINUOUS)
                if ok:
                    worker_awake = False
                result_box.append(ok)
                done.set()
            elif cmd == "shutdown":
                if worker_awake:
                    self._backend.set_execution_state(ES_CONTINUOUS)
                    worker_awake = False
                result_box.append(True)
                done.set()
                break

    def _dispatch_state_cmd(self, cmd: str, timeout_sec: float = 2.0) -> bool:
        self._ensure_state_thread()
        done = threading.Event()
        result_box: list[bool] = []
        self._state_queue.put((cmd, done, result_box))
        done.wait(timeout=timeout_sec)
        return bool(result_box and result_box[0])

    def enable_stay_awake(self) -> SkillResult:
        with self._state_lock:
            ok = self._dispatch_state_cmd("enable")
            self._stay_awake_active = ok
            return SkillResult(
                ok=ok,
                verified=ok,
                message=(
                    "Stay Awake enabled (OS SetThreadExecutionState; zero synthetic input)."
                    if ok
                    else "Failed to set OS execution state."
                ),
            )

    def disable_stay_awake(self) -> SkillResult:
        with self._state_lock:
            if self._state_thread is None or not self._state_thread.is_alive():
                self._stay_awake_active = False
                return SkillResult(ok=True, message="Stay Awake already inactive.")
            ok = self._dispatch_state_cmd("disable")
            self._stay_awake_active = False
            return SkillResult(
                ok=ok,
                verified=ok,
                message="Stay Awake disabled (normal Windows sleep restored).",
            )

    def enable_input_activity(self, duration_min: int | None = None) -> SkillResult:
        mins = self._default_duration_min if duration_min is None else int(duration_min)
        if mins <= 0:
            return SkillResult(ok=False, verified=False, message="Duration must be positive.")
        if mins > self._max_duration_min:
            mins = self._max_duration_min

        return self._start_input_activity_seconds(mins * 60.0, label=f"{mins} min", mins=mins)

    def _start_input_activity_seconds(
        self, duration_sec: float, label: str, mins: int
    ) -> SkillResult:
        with self._input_lock:
            if self._input_active:
                self._disable_input_activity_locked()

            self._monitor.start()
            self._input_stop_event.clear()
            self._input_expires_at = self._clock() + duration_sec
            self._input_active = True
            self._input_thread = threading.Thread(
                target=self._input_activity_loop,
                name="keep-awake-input-activity",
                daemon=True,
            )
            self._input_thread.start()

        return SkillResult(
            ok=True,
            verified=True,
            message=(
                f"Input-Activity mode enabled for {label} "
                f"(pauses automatically on physical mouse/keyboard input)."
            ),
            details={"duration_min": mins},
        )

    def _monitor_is_healthy(self) -> bool:
        fn = getattr(self._monitor, "is_healthy", None)
        if fn is None:
            return True
        return bool(fn())

    def _try_restart_monitor(self) -> bool:
        """Attempt one clean monitor restart on transient stall (never nudges during recovery)."""
        try:
            self._monitor.stop()
            if self._input_stop_event.is_set():
                return False
            self._monitor.start()
            return self._monitor_is_healthy()
        except Exception:
            return False

    def _input_activity_loop(self) -> None:
        expired_naturally = False
        failure_reason: str | None = None
        restarts_used = 0
        max_restarts = 1
        next_nudge_check = self._clock() + self._interval_sec
        try:
            while True:
                expires_at = self._input_expires_at
                if expires_at is None:
                    break
                now = self._clock()
                remaining = expires_at - now
                if remaining <= 0.0:
                    expired_naturally = True
                    break

                if not self._monitor_is_healthy():
                    if restarts_used < max_restarts and not self._input_stop_event.is_set():
                        restarts_used += 1
                        if self._try_restart_monitor():
                            next_nudge_check = self._clock() + self._interval_sec
                            continue
                    failure_reason = (
                        getattr(self._monitor, "dead_reason", None)
                        or "input monitor died or heartbeat timed out"
                    )
                    break

                until_check = max(0.0, next_nudge_check - now)
                wait_sec = min(0.25, until_check, remaining)
                if self._input_stop_event.wait(timeout=wait_sec):
                    break

                now = self._clock()
                expires_at = self._input_expires_at
                if expires_at is None or now >= expires_at:
                    expired_naturally = True
                    break

                if not self._monitor_is_healthy():
                    if restarts_used < max_restarts and not self._input_stop_event.is_set():
                        restarts_used += 1
                        if self._try_restart_monitor():
                            next_nudge_check = self._clock() + self._interval_sec
                            continue
                    failure_reason = (
                        getattr(self._monitor, "dead_reason", None)
                        or "input monitor died or heartbeat timed out"
                    )
                    break

                if now >= next_nudge_check:
                    next_nudge_check = now + self._interval_sec
                    idle_sec = self._monitor.seconds_since_physical_input()
                    if (
                        self._monitor_is_healthy()
                        and idle_sec >= self._pause_after_physical_sec
                    ):
                        if self._backend.send_zero_drift_mouse_nudge():
                            self._nudges_sent += 1
        finally:
            self._monitor.stop()
            self._input_active = False
            self._input_expires_at = None

        if failure_reason is not None and self._on_input_activity_failed is not None:
            try:
                self._on_input_activity_failed(failure_reason)
            except Exception:
                pass
        elif expired_naturally and self._on_input_activity_expired is not None:
            try:
                self._on_input_activity_expired()
            except Exception:
                pass

    def _disable_input_activity_locked(self) -> None:
        self._input_stop_event.set()
        thread = self._input_thread
        if thread is not None and thread is not threading.current_thread():
            thread.join(timeout=2.0)
        self._monitor.stop()
        self._input_active = False
        self._input_expires_at = None
        self._input_thread = None

    def disable_input_activity(self) -> SkillResult:
        with self._input_lock:
            self._disable_input_activity_locked()
        return SkillResult(ok=True, verified=True, message="Input-Activity mode disabled.")

    def emergency_restore_nowait(self, state_restore_timeout_sec: float = 0.05) -> None:
        self._input_stop_event.set()
        self._input_active = False
        self._input_expires_at = None
        try:
            self._monitor.request_stop_nowait()
        except Exception:
            pass

        self._stay_awake_active = False
        state_thread = self._state_thread
        if state_thread is not None and state_thread.is_alive():
            done = threading.Event()
            result_box: list[bool] = []
            try:
                self._state_queue.put_nowait(("disable", done, result_box))
                done.wait(timeout=max(0.0, state_restore_timeout_sec))
            except Exception:
                pass

    def stop(self) -> None:
        self.disable_input_activity()
        with self._state_lock:
            if self._state_thread is not None and self._state_thread.is_alive():
                self._dispatch_state_cmd("shutdown")
                self._state_thread.join(timeout=2.0)
            self._stay_awake_active = False

    def status(self) -> dict[str, Any]:
        expires_at = self._input_expires_at
        active = self._input_active
        remaining_sec = 0
        if active and expires_at is not None:
            remaining_sec = max(0, int(expires_at - self._clock()))
        return {
            "stay_awake_active": self._stay_awake_active,
            "input_activity_active": active,
            "input_activity_remaining_sec": remaining_sec,
            "nudges_sent": self._nudges_sent,
            "physical_events_seen": self._monitor.physical_event_count,
            "synthetic_events_seen": self._monitor.synthetic_event_count,
        }
