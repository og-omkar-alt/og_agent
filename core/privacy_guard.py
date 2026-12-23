from __future__ import annotations

import ctypes
from dataclasses import dataclass
import os
import re
import sys
from typing import Callable

from core.config_loader import PolicyConfig


@dataclass(frozen=True)
class ForegroundContext:
    process_name: str
    window_title: str
    no_foreground_window: bool = False
    process_unknown: bool = False


@dataclass(frozen=True)
class BlindSpotResult:
    is_blocked: bool
    matched_rule: str | None = None


def _win32_get_foreground_context() -> ForegroundContext:
    """Read active Windows foreground process name and window title without admin privileges."""
    if sys.platform != "win32":
        return ForegroundContext(process_name="", window_title="", process_unknown=True)

    from ctypes import wintypes

    user32 = ctypes.WinDLL("user32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

    user32.GetForegroundWindow.argtypes = []
    user32.GetForegroundWindow.restype = wintypes.HWND
    user32.GetWindowTextLengthW.argtypes = [wintypes.HWND]
    user32.GetWindowTextLengthW.restype = ctypes.c_int
    user32.GetWindowTextW.argtypes = [wintypes.HWND, wintypes.LPWSTR, ctypes.c_int]
    user32.GetWindowTextW.restype = ctypes.c_int
    user32.GetWindowThreadProcessId.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.DWORD)]
    user32.GetWindowThreadProcessId.restype = wintypes.DWORD

    kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    kernel32.OpenProcess.restype = wintypes.HANDLE
    kernel32.QueryFullProcessImageNameW.argtypes = [
        wintypes.HANDLE,
        wintypes.DWORD,
        wintypes.LPWSTR,
        ctypes.POINTER(wintypes.DWORD),
    ]
    kernel32.QueryFullProcessImageNameW.restype = wintypes.BOOL
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel32.CloseHandle.restype = wintypes.BOOL

    hwnd = user32.GetForegroundWindow()
    if not hwnd:
        return ForegroundContext(
            process_name="",
            window_title="",
            no_foreground_window=True,
            process_unknown=True,
        )

    length = user32.GetWindowTextLengthW(hwnd)
    title = ""
    if length > 0:
        buf = ctypes.create_unicode_buffer(length + 1)
        user32.GetWindowTextW(hwnd, buf, length + 1)
        title = buf.value

    pid = wintypes.DWORD(0)
    user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
    proc_name = ""
    process_unknown = True
    PROCESS_QUERY_LIMITED_INFORMATION = 0x1000

    if pid.value != 0:
        hproc = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid.value)
        if hproc:
            try:
                size = wintypes.DWORD(4096)
                path_buf = ctypes.create_unicode_buffer(size.value)
                if kernel32.QueryFullProcessImageNameW(hproc, 0, path_buf, ctypes.byref(size)):
                    proc_name = os.path.basename(path_buf.value).lower()
                    process_unknown = not bool(proc_name)
            finally:
                kernel32.CloseHandle(hproc)

    return ForegroundContext(
        process_name=proc_name,
        window_title=title,
        no_foreground_window=False,
        process_unknown=process_unknown,
    )


class PrivacyGuard:
    """Pre-perception exclusion filter enforcing hard-coded Privacy Blind Spots (fail-closed)."""

    def __init__(
        self,
        policy: PolicyConfig,
        context_provider: Callable[[], ForegroundContext] | None = None,
    ) -> None:
        self._blocked_processes = {p.lower() for p in policy.blind_spot_processes}
        self._blocked_title_regexes = [
            re.compile(pattern) for pattern in policy.blind_spot_title_patterns
        ]
        self._context_provider = context_provider or _win32_get_foreground_context

    def check(self, context: ForegroundContext | None = None) -> BlindSpotResult:
        ctx = context if context is not None else self._context_provider()

        if ctx.no_foreground_window:
            return BlindSpotResult(
                is_blocked=True, matched_rule="window:no_foreground_secure_desktop"
            )

        proc = ctx.process_name.strip().lower()
        if ctx.process_unknown or not proc:
            return BlindSpotResult(is_blocked=True, matched_rule="process:unknown_or_protected")

        if proc in self._blocked_processes:
            return BlindSpotResult(is_blocked=True, matched_rule=f"process:{proc}")

        title = ctx.window_title or ""
        for regex in self._blocked_title_regexes:
            if regex.search(title):
                return BlindSpotResult(is_blocked=True, matched_rule=f"title:{regex.pattern}")

        return BlindSpotResult(is_blocked=False, matched_rule=None)
