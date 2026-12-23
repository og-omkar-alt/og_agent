from __future__ import annotations

from dataclasses import asdict, dataclass, field
import json
import os
from pathlib import Path
import tempfile
import threading
from typing import Any

from core.paths import resolve_project_path

VALID_DURATIONS_MIN = (15, 30, 60, 120, 240)


@dataclass
class FinderSourcePrefs:
    """Source toggles staged for Phase 2 offline Local Finder."""

    whatsapp: bool = False
    downloads: bool = True
    local_files: bool = False


@dataclass
class OtherWorkPrefs:
    """Modular automation preferences (Phase 3)."""

    ide_permission_supervisor: bool = False
    custom_workflows: bool = False


@dataclass
class UIState:
    master_enabled: bool = True
    input_activity_duration_min: int = 60
    finder_sources: FinderSourcePrefs = field(default_factory=FinderSourcePrefs)
    other_work: OtherWorkPrefs = field(default_factory=OtherWorkPrefs)


def _clamp_duration(value: Any, default: int = 60) -> int:
    try:
        num = int(value)
    except (TypeError, ValueError):
        return default
    return max(1, min(num, 240))


class UIStateStore:
    """Thread-safe, atomic JSON persistence for modular toggle preferences.

    Writes candidate state to disk BEFORE committing in-memory self._state so a
    failed disk write never leaves RAM out of sync with disk.
    """

    def __init__(self, path: str | Path = "data/ui_state.json") -> None:
        self.path = resolve_project_path(path)
        self._lock = threading.Lock()
        self._state = self._load_unlocked()

    def _load_unlocked(self) -> UIState:
        if not self.path.exists():
            return UIState()
        try:
            raw = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError, ValueError):
            return UIState()
        if not isinstance(raw, dict):
            return UIState()

        fs_raw = raw.get("finder_sources", {}) if isinstance(raw.get("finder_sources"), dict) else {}
        ow_raw = raw.get("other_work", {}) if isinstance(raw.get("other_work"), dict) else {}

        return UIState(
            master_enabled=bool(raw.get("master_enabled", True)),
            input_activity_duration_min=_clamp_duration(raw.get("input_activity_duration_min", 60)),
            finder_sources=FinderSourcePrefs(
                whatsapp=bool(fs_raw.get("whatsapp", False)),
                downloads=bool(fs_raw.get("downloads", True)),
                local_files=bool(fs_raw.get("local_files", False)),
            ),
            other_work=OtherWorkPrefs(
                ide_permission_supervisor=bool(ow_raw.get("ide_permission_supervisor", False)),
                custom_workflows=bool(ow_raw.get("custom_workflows", False)),
            ),
        )

    def _write_candidate_unlocked(self, candidate: UIState) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        payload = json.dumps(asdict(candidate), indent=2) + "\n"
        fd, tmp_name = tempfile.mkstemp(
            dir=str(self.path.parent),
            prefix=".ui_state_",
            suffix=".tmp",
        )
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(payload)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp_name, self.path)
        except OSError:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
            raise

    def _clone(self, state: UIState) -> UIState:
        return UIState(
            master_enabled=state.master_enabled,
            input_activity_duration_min=state.input_activity_duration_min,
            finder_sources=FinderSourcePrefs(**asdict(state.finder_sources)),
            other_work=OtherWorkPrefs(**asdict(state.other_work)),
        )

    def get(self) -> UIState:
        with self._lock:
            return self._clone(self._state)

    def set_master_enabled(self, enabled: bool) -> UIState:
        with self._lock:
            cand = self._clone(self._state)
            cand.master_enabled = bool(enabled)
            self._write_candidate_unlocked(cand)
            self._state = cand
            return self._clone(self._state)

    def set_input_activity_duration(self, minutes: int) -> UIState:
        with self._lock:
            cand = self._clone(self._state)
            cand.input_activity_duration_min = _clamp_duration(minutes)
            self._write_candidate_unlocked(cand)
            self._state = cand
            return self._clone(self._state)

    def set_finder_source(self, source: str, enabled: bool) -> UIState:
        if source not in {"whatsapp", "downloads", "local_files"}:
            raise ValueError(f"Unknown finder source: {source}")
        with self._lock:
            cand = self._clone(self._state)
            setattr(cand.finder_sources, source, bool(enabled))
            self._write_candidate_unlocked(cand)
            self._state = cand
            return self._clone(self._state)

    def set_other_work(self, key: str, enabled: bool) -> UIState:
        if key not in {"ide_permission_supervisor", "custom_workflows"}:
            raise ValueError(f"Unknown other_work key: {key}")
        with self._lock:
            cand = self._clone(self._state)
            setattr(cand.other_work, key, bool(enabled))
            self._write_candidate_unlocked(cand)
            self._state = cand
            return self._clone(self._state)
