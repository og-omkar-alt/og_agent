from pathlib import Path

from core.ui_state import UIStateStore


def test_ui_state_atomic_persistence_and_defaults(tmp_path: Path) -> None:
    state_file = tmp_path / "ui_state.json"
    store = UIStateStore(state_file)
    initial = store.get()
    assert initial.master_enabled is True
    assert initial.finder_sources.downloads is True
    assert initial.finder_sources.whatsapp is False

    store.set_master_enabled(False)
    store.set_input_activity_duration(120)
    store.set_finder_source("whatsapp", True)
    store.set_other_work("ide_permission_supervisor", True)

    reloaded = UIStateStore(state_file).get()
    assert reloaded.master_enabled is False
    assert reloaded.input_activity_duration_min == 120
    assert reloaded.finder_sources.whatsapp is True
    assert reloaded.other_work.ide_permission_supervisor is True


def test_ui_state_recovers_from_corrupt_json(tmp_path: Path) -> None:
    state_file = tmp_path / "ui_state.json"
    state_file.write_text("{broken json!!!", encoding="utf-8")
    st = UIStateStore(state_file).get()
    assert st.master_enabled is True
    assert st.input_activity_duration_min == 60
