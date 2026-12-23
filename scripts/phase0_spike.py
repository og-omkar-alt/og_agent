"""Phase 0 Standalone Machine Verification Spike (Windows 10/11)."""
from __future__ import annotations

import os
from pathlib import Path
import shutil
import sqlite3
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from skills.keep_awake import Win32OSBackend
from skills.mouse_hook import Win32PhysicalInputMonitor


def check_sqlite() -> None:
    print("\n[1/4] SQLite FTS5 & SQLCipher Check")
    try:
        with sqlite3.connect(":memory:") as conn:
            conn.execute("CREATE VIRTUAL TABLE t USING fts5(x)")
        print(f"  Built-in sqlite3 ({sqlite3.sqlite_version}) + FTS5: PASS")
    except Exception as exc:
        print(f"  Built-in sqlite3 + FTS5: FAIL ({exc})")

    try:
        import sqlcipher3  # type: ignore

        with sqlcipher3.connect(":memory:") as conn:
            conn.execute("PRAGMA key='spike-test';")
            conn.execute("CREATE VIRTUAL TABLE t USING fts5(x)")
        print("  sqlcipher3 + FTS5: PASS")
    except Exception as exc:
        print(f"  sqlcipher3 + FTS5: NOT AVAILABLE ({exc}) -> Use sqlite3 + BitLocker fallback")


def check_mouse_hook() -> None:
    print("\n[2/4] WH_MOUSE_LL Dedicated Thread + LLMHF_INJECTED Check")
    if sys.platform != "win32":
        print("  SKIPPED (non-Windows host)")
        return

    monitor = Win32PhysicalInputMonitor(monitor_keyboard=True)
    backend = Win32OSBackend()
    monitor.start()
    print("  Move your mouse gently for 4 seconds while 4 synthetic zero-drift nudges fire...")
    try:
        for i in range(4):
            backend.send_zero_drift_mouse_nudge()
            time.sleep(1.0)
            print(
                f"  t={i + 1}s | synthetic={monitor.synthetic_event_count} | "
                f"physical={monitor.physical_event_count}"
            )
    finally:
        monitor.stop()
    print("  Clean unhook: PASS")


def check_antigravity_paths() -> None:
    print("\n[3/4] Antigravity Config Path Check")
    home = Path.home()
    cli_cfg = home / ".gemini" / "antigravity-cli" / "settings.json"
    print(f"  {cli_cfg}: {'EXISTS' if cli_cfg.exists() else 'NOT FOUND'}")
    gemini_dir = home / ".gemini"
    if gemini_dir.exists():
        entries = [p.name for p in gemini_dir.iterdir()]
        print(f"  Contents of ~/.gemini: {entries}")


def check_ollama() -> None:
    print("\n[4/4] Ollama Availability Check")
    ollama_bin = shutil.which("ollama")
    if not ollama_bin:
        print("  ollama binary: NOT FOUND (required only for Phase 4)")
        return
    res = subprocess.run([ollama_bin, "--version"], capture_output=True, text=True, check=False)
    print(f"  ollama: {res.stdout.strip() or res.stderr.strip()}")
    tags = subprocess.run([ollama_bin, "list"], capture_output=True, text=True, check=False)
    if tags.stdout.strip():
        print("  Installed models:")
        for line in tags.stdout.strip().splitlines()[:8]:
            print(f"    {line}")


def main() -> None:
    print(f"Phase 0 Verification Spike | Python {sys.version.split()[0]} | OS={os.name}/{sys.platform}")
    check_sqlite()
    check_mouse_hook()
    check_antigravity_paths()
    check_ollama()
    print("\nPhase 0 spike complete.")


if __name__ == "__main__":
    main()
