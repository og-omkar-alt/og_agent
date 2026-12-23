from __future__ import annotations

from pathlib import Path

# Canonical repository/installation root (parent of `core/`)
PROJECT_ROOT: Path = Path(__file__).resolve().parents[1]


def resolve_project_path(raw: str | Path, base: Path | None = None) -> Path:
    """Resolve relative paths against PROJECT_ROOT instead of the process CWD.

    Special SQLite `:memory:` is returned untouched.
    """
    text = str(raw)
    if text == ":memory:":
        return Path(text)
    p = Path(text).expanduser()
    if p.is_absolute():
        return p.resolve()
    anchor = base if base is not None else PROJECT_ROOT
    return (anchor / p).resolve()
