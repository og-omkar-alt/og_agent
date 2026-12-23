"""Standalone lightweight helper process for Win32 WH_MOUSE_LL / WH_KEYBOARD_LL.

Isolates low-level Windows input hooks from the main Python process so CPU-heavy
Phase 2 OCR or SQLite indexing cannot contend with the GIL or trigger Windows'
LowLevelHooksTimeout (~300 ms).

Protocol (line-delimited JSON on stdout; stdin EOF or `STOP\n` terminates cleanly):
- Emits `{"event":"ready"}` once hooks are installed.
- Emits `{"event":"stats","physical":N,"synthetic":M,"idle_ms":K}` every ~500 ms.
- If the parent process exits abruptly (e.g., Ctrl+Alt+K `os._exit(0)`), the stdin
  pipe closes, the watcher thread posts WM_QUIT, and hooks unhook cleanly.
"""
from __future__ import annotations

import json
import sys
import threading

from skills.mouse_hook import Win32PhysicalInputMonitor


def _emit(payload: dict[str, object]) -> bool:
    if sys.stdout is None or getattr(sys.stdout, "closed", False):
        return False
    try:
        sys.stdout.write(json.dumps(payload) + "\n")
        sys.stdout.flush()
        return True
    except OSError:
        return False


def main() -> int:
    # Under pythonw.exe launched without pipes, stdin/stdout can be None -> fail loudly & cleanly
    if sys.stdin is None or sys.stdout is None:
        return 2

    monitor = Win32PhysicalInputMonitor(monitor_keyboard=True)
    stop_event = threading.Event()

    def _watch_stdin() -> None:
        try:
            for line in sys.stdin:
                if line.strip().upper() == "STOP":
                    break
        except (OSError, ValueError):
            pass
        finally:
            stop_event.set()
            monitor.request_stop_nowait()

    watcher = threading.Thread(target=_watch_stdin, name="hook-worker-stdin", daemon=True)
    watcher.start()

    try:
        monitor.start()
    except Exception as exc:
        _emit({"event": "error", "message": str(exc)})
        return 1

    if not _emit({"event": "ready"}):
        monitor.stop()
        return 1

    try:
        while not stop_event.is_set():
            ok = _emit(
                {
                    "event": "stats",
                    "physical": monitor.physical_event_count,
                    "synthetic": monitor.synthetic_event_count,
                    "idle_ms": int(monitor.seconds_since_physical_input() * 1000),
                }
            )
            if not ok:
                break
            stop_event.wait(timeout=0.5)
    finally:
        monitor.stop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
