from __future__ import annotations

from pathlib import Path

import ctypes
import sys
import threading
import time
from typing import Any, Protocol

WH_KEYBOARD_LL = 13
WH_MOUSE_LL = 14
WM_QUIT = 0x0012
PM_NOREMOVE = 0x0000

LLMHF_INJECTED = 0x00000001
LLMHF_LOWER_IL_INJECTED = 0x00000002
LLKHF_INJECTED = 0x00000010
LLKHF_LOWER_IL_INJECTED = 0x00000002


class PhysicalInputMonitor(Protocol):
    def start(self) -> None: ...
    def stop(self) -> None: ...
    def request_stop_nowait(self) -> None: ...
    def seconds_since_physical_input(self) -> float: ...
    def is_healthy(self) -> bool: ...
    @property
    def physical_event_count(self) -> int: ...
    @property
    def synthetic_event_count(self) -> int: ...


class Win32PhysicalInputMonitor:
    """Monitors genuine physical mouse & keyboard activity using WH_MOUSE_LL + WH_KEYBOARD_LL."""

    def __init__(
        self,
        monitor_keyboard: bool = True,
        startup_timeout_sec: float = 3.0,
    ) -> None:
        self._monitor_keyboard = monitor_keyboard
        self._startup_timeout_sec = float(startup_timeout_sec)
        self._last_physical_ts: float = time.monotonic()
        self._physical_count: int = 0
        self._synthetic_count: int = 0
        self._thread: threading.Thread | None = None
        self._tid: int | None = None
        self._ready = threading.Event()
        self._error: Exception | None = None
        self._lifecycle_lock = threading.Lock()
        self._running = False
        self._generation = 0

    @property
    def physical_event_count(self) -> int:
        return self._physical_count

    @property
    def synthetic_event_count(self) -> int:
        return self._synthetic_count

    def seconds_since_physical_input(self) -> float:
        return max(0.0, time.monotonic() - self._last_physical_ts)

    def is_healthy(self) -> bool:
        if not self._running:
            return False
        if sys.platform == 'win32' and self._thread is not None:
            return self._thread.is_alive()
        return True

    def _activate_state_if_generation(self, gen: int, tid: int) -> bool:
        with self._lifecycle_lock:
            if self._generation != gen:
                return False
            self._tid = tid
            self._running = True
            return True

    def _clear_state_if_generation(self, gen: int) -> None:
        with self._lifecycle_lock:
            if self._generation == gen:
                self._tid = None
                self._running = False

    def start(self) -> None:
        with self._lifecycle_lock:
            if self._running:
                return
            self._generation += 1
            gen = self._generation
            self._last_physical_ts = time.monotonic()
            if sys.platform != "win32":
                self._running = True
                return

            self._ready.clear()
            self._error = None
            self._tid = None
            self._thread = threading.Thread(
                target=self._run_message_loop,
                args=(gen,),
                name=f"win32-input-hook-{gen}",
                daemon=True,
            )
            self._thread.start()

        signaled = self._ready.wait(timeout=self._startup_timeout_sec)
        with self._lifecycle_lock:
            if not signaled:
                if self._generation == gen:
                    self._generation += 1
                    self._running = False
                    self._tid = None
                raise TimeoutError(
                    f"Win32PhysicalInputMonitor did not initialize within {self._startup_timeout_sec}s"
                )
            if self._error is not None:
                if self._generation == gen:
                    self._running = False
                    self._tid = None
                raise self._error

    def _run_message_loop(self, gen: int) -> None:
        from ctypes import wintypes

        LRESULT = ctypes.c_ssize_t
        ULONG_PTR = ctypes.c_size_t

        class MSLLHOOKSTRUCT(ctypes.Structure):
            _fields_ = [
                ("pt", wintypes.POINT),
                ("mouseData", wintypes.DWORD),
                ("flags", wintypes.DWORD),
                ("time", wintypes.DWORD),
                ("dwExtraInfo", ULONG_PTR),
            ]

        class KBDLLHOOKSTRUCT(ctypes.Structure):
            _fields_ = [
                ("vkCode", wintypes.DWORD),
                ("scanCode", wintypes.DWORD),
                ("flags", wintypes.DWORD),
                ("time", wintypes.DWORD),
                ("dwExtraInfo", ULONG_PTR),
            ]

        HOOKPROC = ctypes.WINFUNCTYPE(LRESULT, ctypes.c_int, wintypes.WPARAM, wintypes.LPARAM)

        user32 = ctypes.WinDLL("user32", use_last_error=True)
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

        user32.SetWindowsHookExW.argtypes = [
            ctypes.c_int,
            HOOKPROC,
            wintypes.HINSTANCE,
            wintypes.DWORD,
        ]
        user32.SetWindowsHookExW.restype = wintypes.HHOOK
        user32.CallNextHookEx.argtypes = [
            wintypes.HHOOK,
            ctypes.c_int,
            wintypes.WPARAM,
            wintypes.LPARAM,
        ]
        user32.CallNextHookEx.restype = LRESULT
        user32.UnhookWindowsHookEx.argtypes = [wintypes.HHOOK]
        user32.UnhookWindowsHookEx.restype = wintypes.BOOL
        user32.PeekMessageW.argtypes = [
            ctypes.POINTER(wintypes.MSG),
            wintypes.HWND,
            wintypes.UINT,
            wintypes.UINT,
            wintypes.UINT,
        ]
        user32.PeekMessageW.restype = wintypes.BOOL
        user32.GetMessageW.argtypes = [
            ctypes.POINTER(wintypes.MSG),
            wintypes.HWND,
            wintypes.UINT,
            wintypes.UINT,
        ]
        user32.GetMessageW.restype = wintypes.BOOL
        kernel32.GetCurrentThreadId.argtypes = []
        kernel32.GetCurrentThreadId.restype = wintypes.DWORD

        msg = wintypes.MSG()
        user32.PeekMessageW(ctypes.byref(msg), None, 0, 0, PM_NOREMOVE)
        tid = int(kernel32.GetCurrentThreadId())

        mouse_injected_mask = LLMHF_INJECTED | LLMHF_LOWER_IL_INJECTED
        kbd_injected_mask = LLKHF_INJECTED | LLKHF_LOWER_IL_INJECTED

        def mouse_cb(nCode: int, wParam: int, lParam: int) -> int:
            if nCode >= 0:
                info = ctypes.cast(lParam, ctypes.POINTER(MSLLHOOKSTRUCT)).contents
                if info.flags & mouse_injected_mask:
                    self._synthetic_count += 1
                else:
                    self._physical_count += 1
                    self._last_physical_ts = time.monotonic()
            return int(user32.CallNextHookEx(None, nCode, wParam, lParam))

        def kbd_cb(nCode: int, wParam: int, lParam: int) -> int:
            if nCode >= 0:
                info = ctypes.cast(lParam, ctypes.POINTER(KBDLLHOOKSTRUCT)).contents
                if info.flags & kbd_injected_mask:
                    self._synthetic_count += 1
                else:
                    self._physical_count += 1
                    self._last_physical_ts = time.monotonic()
            return int(user32.CallNextHookEx(None, nCode, wParam, lParam))

        mouse_proc = HOOKPROC(mouse_cb)
        kbd_proc = HOOKPROC(kbd_cb)

        h_mouse = user32.SetWindowsHookExW(WH_MOUSE_LL, mouse_proc, None, 0)
        if not h_mouse:
            with self._lifecycle_lock:
                if self._generation == gen:
                    self._error = ctypes.WinError(ctypes.get_last_error())
                    self._tid = None
            self._ready.set()
            return

        h_kbd = None
        if self._monitor_keyboard:
            h_kbd = user32.SetWindowsHookExW(WH_KEYBOARD_LL, kbd_proc, None, 0)
            if not h_kbd:
                user32.UnhookWindowsHookEx(h_mouse)
                with self._lifecycle_lock:
                    if self._generation == gen:
                        self._error = ctypes.WinError(ctypes.get_last_error())
                        self._tid = None
                self._ready.set()
                return

        if not self._activate_state_if_generation(gen, tid):
            user32.UnhookWindowsHookEx(h_mouse)
            if h_kbd:
                user32.UnhookWindowsHookEx(h_kbd)
            self._ready.set()
            return

        self._ready.set()
        try:
            while user32.GetMessageW(ctypes.byref(msg), None, 0, 0) > 0:
                pass
        finally:
            user32.UnhookWindowsHookEx(h_mouse)
            if h_kbd:
                user32.UnhookWindowsHookEx(h_kbd)
            self._clear_state_if_generation(gen)

    def request_stop_nowait(self) -> None:
        tid = self._tid
        self._running = False
        if sys.platform == "win32" and tid is not None:
            from ctypes import wintypes

            user32 = ctypes.WinDLL("user32", use_last_error=True)
            user32.PostThreadMessageW.argtypes = [
                wintypes.DWORD,
                wintypes.UINT,
                wintypes.WPARAM,
                wintypes.LPARAM,
            ]
            user32.PostThreadMessageW.restype = wintypes.BOOL
            user32.PostThreadMessageW(tid, WM_QUIT, 0, 0)

    def stop(self) -> None:
        with self._lifecycle_lock:
            if not self._running:
                return
            self._running = False
            self._generation += 1
            tid = self._tid
            self._tid = None
            thread = self._thread
        if sys.platform == "win32" and tid is not None:
            from ctypes import wintypes

            user32 = ctypes.WinDLL("user32", use_last_error=True)
            user32.PostThreadMessageW.argtypes = [
                wintypes.DWORD,
                wintypes.UINT,
                wintypes.WPARAM,
                wintypes.LPARAM,
            ]
            user32.PostThreadMessageW.restype = wintypes.BOOL
            user32.PostThreadMessageW(tid, WM_QUIT, 0, 0)
            if thread is not None and thread is not threading.current_thread():
                thread.join(timeout=2.0)


class SubprocessPhysicalInputMonitor:
    """Process-isolated PhysicalInputMonitor backed by `python -m skills.hook_worker`.

    Safety guarantees (Phase 2 v2 / B4):
    - Tracks `_last_heartbeat_ts` updated on `ready` and every `stats` frame.
    - `is_healthy()` returns False immediately if the child exits OR heartbeat exceeds
      `heartbeat_timeout_sec` (default 2.0 s).
    - While unhealthy, `seconds_since_physical_input()` fails closed and returns `0.0`
      so callers NEVER mistake a dead hook worker for an idle user.
    - Launches with `cwd=PROJECT_ROOT` and logs child stderr to `<data_dir>/hook_worker.log`.
    """

    def __init__(
        self,
        startup_timeout_sec: float = 4.0,
        heartbeat_timeout_sec: float = 2.0,
        python_executable: str | None = None,
        stderr_log_path: str | Path | None = None,
        worker_cmd: list[str] | None = None,
    ) -> None:
        from pathlib import Path
        from core.paths import PROJECT_ROOT, resolve_project_path

        self._startup_timeout_sec = float(startup_timeout_sec)
        self._heartbeat_timeout_sec = max(0.5, float(heartbeat_timeout_sec))
        self._python_exe = python_executable or sys.executable
        self._cwd = str(PROJECT_ROOT)
        self._stderr_log_path = (
            Path(stderr_log_path)
            if stderr_log_path is not None
            else resolve_project_path("data/hook_worker.log")
        )
        self._worker_cmd = worker_cmd
        self._proc: Any = None
        self._stderr_fh: Any = None
        self._reader: threading.Thread | None = None
        self._ready = threading.Event()
        self._error: str | None = None
        self._lock = threading.Lock()
        self._running = False
        self._dead_reason: str | None = None
        self._physical_count = 0
        self._synthetic_count = 0
        self._last_physical_ts = time.monotonic()
        self._last_heartbeat_ts = 0.0

    @property
    def physical_event_count(self) -> int:
        return self._physical_count

    @property
    def synthetic_event_count(self) -> int:
        return self._synthetic_count

    @property
    def dead_reason(self) -> str | None:
        return self._dead_reason

    def is_healthy(self) -> bool:
        if not self._running:
            return False
        proc = self._proc
        if proc is None or proc.poll() is not None:
            self._running = False
            self._dead_reason = self._dead_reason or "hook worker process exited unexpectedly"
            return False
        if (time.monotonic() - self._last_heartbeat_ts) > self._heartbeat_timeout_sec:
            self._running = False
            self._dead_reason = (
                f"hook worker heartbeat timed out (>{self._heartbeat_timeout_sec:.1f}s)"
            )
            return False
        return True

    def seconds_since_physical_input(self) -> float:
        # Fail closed: if monitor is dead/stale, pretend input just happened (never nudge blind)
        if not self.is_healthy():
            return 0.0
        return max(0.0, time.monotonic() - self._last_physical_ts)

    def start(self) -> None:
        import json
        import subprocess

        with self._lock:
            if self._running and self.is_healthy():
                return
            self._ready.clear()
            self._error = None
            self._dead_reason = None
            now = time.monotonic()
            self._last_physical_ts = now
            self._last_heartbeat_ts = now

            cmd = self._worker_cmd or [self._python_exe, "-m", "skills.hook_worker"]
            creationflags = (
                getattr(subprocess, "CREATE_NO_WINDOW", 0) if sys.platform == "win32" else 0
            )
            try:
                self._stderr_log_path.parent.mkdir(parents=True, exist_ok=True)
                self._stderr_fh = self._stderr_log_path.open("a", encoding="utf-8")
            except OSError:
                self._stderr_fh = None

            self._proc = subprocess.Popen(
                cmd,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=self._stderr_fh if self._stderr_fh is not None else subprocess.DEVNULL,
                cwd=self._cwd,
                text=True,
                bufsize=1,
                creationflags=creationflags,
            )
            self._running = True
            self._reader = threading.Thread(
                target=self._read_loop,
                args=(self._proc, json),
                name="hook-worker-reader",
                daemon=True,
            )
            self._reader.start()

        if not self._ready.wait(timeout=self._startup_timeout_sec):
            self.stop()
            raise TimeoutError(
                f"SubprocessPhysicalInputMonitor did not become ready within {self._startup_timeout_sec}s"
            )
        if self._error is not None:
            err = self._error
            self.stop()
            raise RuntimeError(f"Hook worker failed: {err}")
        if not self.is_healthy():
            reason = self._dead_reason or "exited during startup"
            self.stop()
            raise RuntimeError(f"Hook worker failed: {reason}")

    def _read_loop(self, proc: Any, json_mod: Any) -> None:
        assert proc.stdout is not None
        try:
            for raw in proc.stdout:
                line = raw.strip()
                if not line:
                    continue
                try:
                    msg = json_mod.loads(line)
                except ValueError:
                    continue
                ev = msg.get("event")
                now = time.monotonic()
                if ev == "ready":
                    self._last_heartbeat_ts = now
                    self._ready.set()
                elif ev == "error":
                    self._error = str(msg.get("message", "unknown error"))
                    self._running = False
                    self._dead_reason = self._error
                    self._ready.set()
                    break
                elif ev == "stats":
                    self._last_heartbeat_ts = now
                    self._physical_count = int(msg.get("physical", self._physical_count))
                    self._synthetic_count = int(msg.get("synthetic", self._synthetic_count))
                    idle_ms = max(0, int(msg.get("idle_ms", 0)))
                    self._last_physical_ts = now - (idle_ms / 1000.0)
        except OSError:
            pass
        finally:
            if self._running:
                self._running = False
                self._dead_reason = self._dead_reason or "hook worker stdout pipe closed"
            self._ready.set()

    def request_stop_nowait(self) -> None:
        self._running = False
        proc = self._proc
        if proc is not None and proc.poll() is None:
            try:
                proc.terminate()
            except OSError:
                pass

    def stop(self) -> None:
        with self._lock:
            self._running = False
            proc = self._proc
            self._proc = None
            reader = self._reader
            self._reader = None
            stderr_fh = self._stderr_fh
            self._stderr_fh = None

        if proc is not None:
            if proc.poll() is None:
                try:
                    if proc.stdin is not None and not proc.stdin.closed:
                        proc.stdin.write("STOP\n")
                        proc.stdin.flush()
                        proc.stdin.close()
                except OSError:
                    pass
                try:
                    proc.wait(timeout=1.5)
                except Exception:
                    try:
                        proc.terminate()
                        proc.wait(timeout=1.0)
                    except Exception:
                        pass
        if reader is not None and reader is not threading.current_thread():
            reader.join(timeout=1.0)
        if stderr_fh is not None:
            try:
                stderr_fh.close()
            except OSError:
                pass
