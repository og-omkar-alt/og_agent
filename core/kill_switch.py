from __future__ import annotations

import ctypes
import sys
import threading
from typing import Callable

MOD_ALT = 0x0001
MOD_CONTROL = 0x0002
MOD_SHIFT = 0x0004
MOD_WIN = 0x0008
MOD_NOREPEAT = 0x4000

WM_HOTKEY = 0x0312
WM_QUIT = 0x0012
PM_NOREMOVE = 0x0000
HOTKEY_ID = 1

_MOD_MAP = {
    "alt": MOD_ALT,
    "ctrl": MOD_CONTROL,
    "control": MOD_CONTROL,
    "shift": MOD_SHIFT,
    "win": MOD_WIN,
}


def _parse_modifiers(modifiers: list[str]) -> int:
    mask = MOD_NOREPEAT
    for m in modifiers:
        key = m.strip().lower()
        if key not in _MOD_MAP:
            raise ValueError(f"Unsupported hotkey modifier: {m}")
        mask |= _MOD_MAP[key]
    return mask


def _parse_vk(key: str) -> int:
    k = key.strip().upper()
    if len(k) == 1 and ("A" <= k <= "Z" or "0" <= k <= "9"):
        return ord(k)
    raise ValueError(f"Unsupported hotkey key (use single A-Z or 0-9): {key}")


class GlobalKillSwitch:
    """Global standard-user Win32 RegisterHotKey listener on a dedicated message thread."""

    def __init__(
        self,
        modifiers: list[str],
        key: str,
        on_trigger: Callable[[], None],
        startup_timeout_sec: float = 3.0,
    ) -> None:
        self._mod_mask = _parse_modifiers(modifiers)
        self._vk = _parse_vk(key)
        self._on_trigger = on_trigger
        self._startup_timeout_sec = float(startup_timeout_sec)
        self._thread: threading.Thread | None = None
        self._tid: int | None = None
        self._ready = threading.Event()
        self._error: Exception | None = None
        self._lifecycle_lock = threading.Lock()
        self._running = False
        self._generation = 0

    @property
    def is_running(self) -> bool:
        return self._running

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
            if sys.platform != "win32":
                self._running = True
                return

            self._ready.clear()
            self._error = None
            self._tid = None
            self._thread = threading.Thread(
                target=self._run_loop, args=(gen,), name=f"kill-switch-hotkey-{gen}", daemon=True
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
                    f"GlobalKillSwitch thread did not initialize within {self._startup_timeout_sec}s"
                )
            if self._error is not None:
                if self._generation == gen:
                    self._running = False
                    self._tid = None
                raise self._error

    def _run_loop(self, gen: int) -> None:
        from ctypes import wintypes

        user32 = ctypes.WinDLL("user32", use_last_error=True)
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

        user32.RegisterHotKey.argtypes = [
            wintypes.HWND,
            ctypes.c_int,
            wintypes.UINT,
            wintypes.UINT,
        ]
        user32.RegisterHotKey.restype = wintypes.BOOL
        user32.UnregisterHotKey.argtypes = [wintypes.HWND, ctypes.c_int]
        user32.UnregisterHotKey.restype = wintypes.BOOL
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

        if not user32.RegisterHotKey(None, HOTKEY_ID, self._mod_mask, self._vk):
            err = ctypes.get_last_error()
            with self._lifecycle_lock:
                if self._generation == gen:
                    self._error = OSError(
                        f"RegisterHotKey failed (WinError {err}). Hotkey may already be in use."
                    )
                    self._tid = None
            self._ready.set()
            return

        if not self._activate_state_if_generation(gen, tid):
            user32.UnregisterHotKey(None, HOTKEY_ID)
            self._ready.set()
            return

        self._ready.set()
        triggered = False
        try:
            while user32.GetMessageW(ctypes.byref(msg), None, 0, 0) > 0:
                if msg.message == WM_HOTKEY and msg.wParam == HOTKEY_ID:
                    triggered = True
                    break
        finally:
            user32.UnregisterHotKey(None, HOTKEY_ID)
            self._clear_state_if_generation(gen)

        if triggered:
            self._on_trigger()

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
