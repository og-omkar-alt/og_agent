from pathlib import Path
import sqlite3
import threading
import time
import zipfile

from core.config_loader import LocalFinderSettings
from core.controller import AgentController, UISnapshot
from core.daemon import AgentDaemon
from core.file_index import LocalFileIndex, sanitize_fts5_query
from core.pii_scrubber import (
    is_valid_aadhaar,
    is_valid_vid,
    scrub_for_index,
    verhoeff_compute_check_digit,
)
from core.ui_state import UIStateStore
from skills.local_finder import LocalFinderSkill
from skills.mouse_hook import SubprocessPhysicalInputMonitor


def _make_valid_aadhaar(prefix11: str = "23456789012") -> str:
    return prefix11 + verhoeff_compute_check_digit(prefix11)


def _make_valid_vid(prefix15: str = "912345678901234") -> str:
    return prefix15 + verhoeff_compute_check_digit(prefix15)


def _write_minimal_docx(path: Path, text: str) -> None:
    xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
        f"<w:body><w:p><w:r><w:t>{text}</w:t></w:r></w:p></w:body></w:document>"
    )
    with zipfile.ZipFile(path, "w") as zf:
        zf.writestr("word/document.xml", xml)


def test_verhoeff_aadhaar_and_vid_validation() -> None:
    valid_a = _make_valid_aadhaar("23456789012")
    assert is_valid_aadhaar(valid_a) is True
    assert is_valid_aadhaar(f"{valid_a[:4]} {valid_a[4:8]} {valid_a[8:]}") is True
    # Flip last digit -> invalid checksum
    bad_last = str((int(valid_a[-1]) + 1) % 10)
    assert is_valid_aadhaar(valid_a[:-1] + bad_last) is False
    # Leading 0 or 1 rejected even if Verhoeff valid
    assert is_valid_aadhaar("12345678901" + verhoeff_compute_check_digit("12345678901")) is False
    assert is_valid_aadhaar("000000000000") is False

    valid_v = _make_valid_vid("912345678901234")
    assert is_valid_vid(valid_v) is True
    assert is_valid_vid(valid_v[:-1] + str((int(valid_v[-1]) + 1) % 10)) is False


def test_pointer_only_gov_id_never_writes_digits_or_body_to_sqlite(tmp_path: Path) -> None:
    aadhaar = _make_valid_aadhaar("45678912345")
    pan = "ABCDE1234F"
    raw_ocr = (
        f"Government of India Unique Identification Authority\n"
        f"Name: Test User\nDOB: 12/12/2006\nAddress: Secret Street 42\n"
        f"Aadhaar: {aadhaar[:4]} {aadhaar[4:8]} {aadhaar[8:]}\nPAN: {pan}"
    )

    # Create fake WhatsApp image + regular ticket txt
    wa_dir = tmp_path / "whatsapp"
    dl_dir = tmp_path / "downloads"
    wa_dir.mkdir()
    dl_dir.mkdir()

    img_file = wa_dir / "IMG-20261220-WA0001.jpg"
    img_file.write_bytes(b"fake-jpg-bytes")

    ticket_file = dl_dir / "train_ticket.txt"
    ticket_file.write_text(
        f"IRCTC E-Ticket PNR 4123456789 Rameswaram to Mangalore\nEmergency ref: {aadhaar}",
        encoding="utf-8",
    )

    notes_file = dl_dir / "study_notes.docx"
    _write_minimal_docx(notes_file, "PostgreSQL zero-downtime migration expand and contract")

    db_path = tmp_path / "file_index.db"
    idx = LocalFileIndex(db_path)
    finder = LocalFinderSkill(
        index=idx,
        settings=LocalFinderSettings(ocr_enabled=True, ocr_pause_on_battery=False, ocr_sleep_sec=0.0),
        source_roots_provider=lambda: {"whatsapp": [wa_dir], "downloads": [dl_dir], "local_files": []},
        ocr_fn=lambda p: raw_ocr if p.name.startswith("IMG-") else "",
        cpu_percent_fn=lambda: 10.0,
    )
    try:
        summary = finder.index_sources(["whatsapp", "downloads"])
        assert summary.indexed == 3
        assert summary.ocr_processed == 1
        assert summary.sensitive_pointer_only == 2  # both IMG and ticket contained valid Aadhaar

        # 1. Search by semantic tag finds the unnamed WhatsApp image!
        hits = finder.search("aadhaar", enabled_sources=["whatsapp", "downloads"])
        assert len(hits) >= 1
        assert any(h.filename == "IMG-20261220-WA0001.jpg" and h.is_sensitive for h in hits)

        # 2. Search DOCX content works
        docx_hits = finder.search("PostgreSQL migration", enabled_sources=["downloads"])
        assert len(docx_hits) == 1
        assert docx_hits[0].filename == "study_notes.docx"

        # 3. HARD SECURITY INVARIANT: Raw SQLite inspection confirms ZERO Aadhaar/PAN/DOB/address leaked
        with sqlite3.connect(str(db_path)) as conn:
            fts_rows = conn.execute("SELECT filename, doc_tags, body FROM files_fts").fetchall()
            all_text = " ".join(f"{r[0]} {r[1]} {r[2]}" for r in fts_rows)
            assert aadhaar not in all_text
            assert aadhaar[:4] not in all_text
            assert pan not in all_text
            assert "Secret Street 42" not in all_text
            assert "12/12/2006" not in all_text
    finally:
        finder.stop()


def test_fts5_query_sanitizer_handles_special_chars_and_operators(tmp_path: Path) -> None:
    idx = LocalFileIndex(tmp_path / "fts_safe.db")
    try:
        for weird in [
            'C++ "unclosed quote',
            "foo-bar OR NOT NEAR(a,b)",
            "*** ??? ::: ;;;",
            "test.pdf (copy) [1]",
        ]:
            # Must never raise sqlite3.OperationalError
            res = idx.search(weird)
            assert isinstance(res, list)
        assert sanitize_fts5_query("   ") == ""
    finally:
        idx.close()


def test_ocr_throttle_pauses_on_battery_or_high_cpu(tmp_path: Path) -> None:
    dl = tmp_path / "dl"
    dl.mkdir()
    (dl / "scan.png").write_bytes(b"img")

    ocr_called = 0

    def _fake_ocr(_p: Path) -> str:
        nonlocal ocr_called
        ocr_called += 1
        return "Invoice GSTIN 29ABCDE1234F1Z5"

    idx = LocalFileIndex(tmp_path / "throttle.db")
    finder = LocalFinderSkill(
        index=idx,
        settings=LocalFinderSettings(
            ocr_enabled=True, ocr_pause_on_battery=True, ocr_max_cpu_percent=60.0, ocr_sleep_sec=0.0
        ),
        source_roots_provider=lambda: {"downloads": [dl], "local_files": [], "whatsapp": []},
        ocr_fn=_fake_ocr,
        is_on_battery_fn=lambda: True,
        cpu_percent_fn=lambda: 15.0,
    )
    try:
        summary = finder.index_sources(["downloads"])
        assert ocr_called == 0
        assert summary.ocr_deferred == 1
    finally:
        finder.stop()


def test_subprocess_hook_monitor_lifecycle_and_clean_exit(tmp_path: Path) -> None:
    mon = SubprocessPhysicalInputMonitor(
        startup_timeout_sec=4.0,
        stderr_log_path=tmp_path / "hook_worker.log",
    )
    mon.start()
    try:
        time.sleep(0.2)
        assert mon.physical_event_count >= 0
        assert mon.synthetic_event_count >= 0
        assert mon.seconds_since_physical_input() >= 0.0
    finally:
        mon.stop()
    assert mon._proc is None


def test_controller_finder_index_and_search_flow(tmp_path: Path) -> None:
    dl = tmp_path / "downloads"
    dl.mkdir()
    (dl / "flight_ticket.txt").write_text("IndiGo Boarding Pass Bengaluru to Delhi", encoding="utf-8")

    settings_file = tmp_path / "settings.yaml"
    settings_file.write_text(
        f"""agent:
  phase: "2"
  data_dir: "{(tmp_path / 'data').as_posix()}"
  audit_db: "{(tmp_path / 'data' / 'audit.db').as_posix()}"
  file_index_db: "{(tmp_path / 'data' / 'file_index.db').as_posix()}"
  ui_state_file: "{(tmp_path / 'data' / 'ui_state.json').as_posix()}"
  kill_switch_log: "{(tmp_path / 'data' / 'kill_switch.log').as_posix()}"
kill_switch:
  modifiers:
    - "ctrl"
    - "alt"
  key: "k"
  hard_exit_timeout_sec: 0.15
local_finder:
  ocr_enabled: false
  custom_roots:
    downloads:
      - "{dl.as_posix()}"
""",
        encoding="utf-8",
    )
    daemon = AgentDaemon(settings_path=settings_file, policies_path="config/policies.yaml")
    ctrl = AgentController(daemon, UIStateStore(tmp_path / "data" / "ui_state.json"))
    ctrl.start()
    try:
        done = threading.Event()
        snaps: list[UISnapshot] = []

        def on_done(snap: UISnapshot) -> None:
            snaps.append(snap)
            done.set()

        ctrl.submit("finder_index", {}, done_cb=on_done)
        assert done.wait(timeout=3.0) is True
        assert snaps[-1].indexed_total == 1

        done.clear()
        ctrl.submit("finder_search", {"query": "boarding pass"}, done_cb=on_done)
        assert done.wait(timeout=3.0) is True
        assert len(snaps[-1].search_results) == 1
        assert snaps[-1].search_results[0].filename == "flight_ticket.txt"
    finally:
        ctrl.stop()
        daemon.shutdown()
