import os
from pathlib import Path
import sqlite3
import sys
import threading
import time
import zipfile

from core.config_loader import LocalFinderSettings
from core.controller import AgentController, UISnapshot
from core.daemon import AgentDaemon
from core.file_index import LocalFileIndex
from core.pii_scrubber import (
    ALL_COMPILED_PATTERNS,
    SCRUB_VERSION,
    scrub_for_index,
    verhoeff_compute_check_digit,
)
from core.ui_state import UIStateStore
from skills.keep_awake import KeepAwakeSkill
from skills.local_finder import LocalFinderSkill, is_secret_filename
from skills.mouse_hook import SubprocessPhysicalInputMonitor


def _synth_aadhaar_parts(prefix11: str = "23456789012") -> tuple[str, str, str]:
    full = prefix11 + verhoeff_compute_check_digit(prefix11)
    return full[:4], full[4:8], full[8:]


def test_b1_no_backspace_or_control_chars_in_any_pattern_or_source() -> None:
    pii_src = Path("core/pii_scrubber.py").read_bytes()
    assert b"\x08" not in pii_src, "Found literal 0x08 backspace byte in core/pii_scrubber.py!"
    for pat in ALL_COMPILED_PATTERNS:
        for ch in pat.pattern:
            assert ord(ch) >= 32 or ch in "\t\n\r", f"Control char {ord(ch):#x} in pattern: {pat.pattern!r}"


def test_b1_pan_only_doc_is_pointer_only_and_tagged(tmp_path: Path) -> None:
    dl = tmp_path / "dl"
    dl.mkdir()
    pan = "ABCDE1234F"
    (dl / "pan_card.txt").write_text(
        f"INCOME TAX DEPARTMENT\nPermanent Account Number\n{pan}\nDOB: 01/02/2000",
        encoding="utf-8",
    )
    db = tmp_path / "idx.db"
    idx = LocalFileIndex(db)
    finder = LocalFinderSkill(
        index=idx,
        settings=LocalFinderSettings(ocr_enabled=False),
        source_roots_provider=lambda: {"downloads": [dl], "local_files": [], "whatsapp": []},
    )
    try:
        summary = finder.index_sources(["downloads"])
        assert summary.indexed == 1
        assert summary.sensitive_pointer_only == 1

        # Searching PAN digits returns empty
        assert finder.search(pan, enabled_sources=["downloads"]) == []
        # Searching semantic tag returns pointer
        hits = finder.search("pan", enabled_sources=["downloads"])
        assert len(hits) == 1
        assert hits[0].is_sensitive is True
        assert "pan" in hits[0].doc_tags

        with sqlite3.connect(str(db)) as conn:
            blob = " ".join(
                str(r) for r in conn.execute("SELECT filename, doc_tags, body FROM files_fts").fetchall()
            )
            assert pan not in blob
            assert "01/02/2000" not in blob
    finally:
        finder.stop()


def test_b2_ocr_variants_all_scrubbed_to_pointer_only() -> None:
    a, b, c = _synth_aadhaar_parts("45678912345")
    # Corrupted last digit (fails Verhoeff intentionally!)
    c_bad = c[:-1] + str((int(c[-1]) + 1) % 10)
    # Devanagari digits helper
    dev_map = str.maketrans("0123456789", "०१२३४५६७८९")
    dev_num = f"{a} {b} {c}".translate(dev_map)
    # O for 0 and I for 1 confusables inside a 12-digit run
    confusable = f"{a} {b} {c}".replace("0", "O").replace("1", "I")

    variants = [
        f"Double space: {a}  {b}  {c} DOB 1990 Secret Lane",
        f"Dots: {a}.{b}.{c} Address XYZ",
        f"Devanagari: {dev_num} Name ABC",
        f"ZWSP: {a}\u200b{b}\u200b{c} DOB 1999",
        f"Confusable: {confusable} Address QWE",
        f"One-digit OCR error: {a} {b} {c_bad} DOB 1990",
    ]
    for sample in variants:
        res = scrub_for_index(sample, filename="IMG-001.jpg", is_ocr=True)
        assert res.is_sensitive_doc is True, f"Missed OCR variant: {sample!r}"
        assert res.indexed_body == "", f"Body not emptied for OCR variant: {sample!r}"
        assert "DOB" not in res.indexed_body
        assert "Address" not in res.indexed_body

    # Benign numeric text (PNR / date) must NOT be falsely marked as gov-ID
    benign = scrub_for_index("IRCTC PNR 4123456789 date 2026-12-21 Bengaluru", filename="ticket.txt")
    assert benign.is_sensitive_doc is False
    assert "ticket" in benign.doc_tags


def test_b3_slow_index_never_blocks_master_off(tmp_path: Path) -> None:
    dl = tmp_path / "dl"
    dl.mkdir()
    for i in range(10):
        (dl / f"note_{i}.txt").write_text(f"Study note {i}", encoding="utf-8")

    settings_file = tmp_path / "settings.yaml"
    settings_file.write_text(
        f"""agent:
  phase: "2"
  data_dir: "{(tmp_path / 'data').as_posix()}"
  audit_db: "{(tmp_path / 'data' / 'audit.db').as_posix()}"
  file_index_db: "{(tmp_path / 'data' / 'file_index.db').as_posix()}"
  ui_state_file: "{(tmp_path / 'data' / 'ui_state.json').as_posix()}"
  kill_switch_log: "{(tmp_path / 'data' / 'kill_switch.log').as_posix()}"
local_finder:
  ocr_enabled: false
  custom_roots:
    downloads:
      - "{dl.as_posix()}"
""",
        encoding="utf-8",
    )
    daemon = AgentDaemon(settings_path=settings_file, policies_path="config/policies.yaml")

    class DummyBackend:
        def set_execution_state(self, _flags: int) -> bool:
            return True
        def send_zero_drift_mouse_nudge(self) -> bool:
            return True

    daemon.keep_awake._backend = DummyBackend()

    # Simulate slow 2.5s indexing that respects _stop_event
    def _slow_index(_sources: list[str]):
        daemon.local_finder._is_indexing = True
        try:
            daemon.local_finder._stop_event.wait(timeout=2.5)
            from skills.local_finder import IndexSummary
            return IndexSummary(0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
        finally:
            daemon.local_finder._is_indexing = False

    daemon.local_finder.index_sources = _slow_index  # type: ignore[method-assign]

    ctrl = AgentController(daemon, UIStateStore(tmp_path / "data" / "ui_state.json"))
    ctrl.start()
    try:
        awake_done = threading.Event()
        ctrl.submit("set_stay_awake", {"enabled": True}, done_cb=lambda _s: awake_done.set())
        assert awake_done.wait(timeout=1.5) is True
        assert daemon.keep_awake.status()["stay_awake_active"] is True

        # Start slow index in background
        ctrl.submit("finder_index", {})
        time.sleep(0.1)

        # Master OFF must release Stay Awake in well under 0.5s (NOT wait 2.5s!)
        t0 = time.perf_counter()
        off_done = threading.Event()
        ctrl.submit("set_master", {"enabled": False}, done_cb=lambda _s: off_done.set())
        assert off_done.wait(timeout=0.8) is True
        elapsed = time.perf_counter() - t0
        assert elapsed < 0.6, f"Master OFF blocked for {elapsed:.2f}s behind slow index!"
        assert daemon.keep_awake.status()["stay_awake_active"] is False
        assert daemon.local_finder._stop_event.is_set() is True
    finally:
        ctrl.stop()
        daemon.shutdown()


def test_b4_dead_hook_subprocess_aborts_input_activity_and_never_nudges(tmp_path: Path) -> None:
    # Child script that emits `ready`, emits zero stats, and exits immediately
    dying_cmd = [
        sys.executable,
        "-c",
        'import sys,json; sys.stdout.write(json.dumps({"event":"ready"})+"\\n"); sys.stdout.flush()',
    ]
    mon = SubprocessPhysicalInputMonitor(
        startup_timeout_sec=3.0,
        heartbeat_timeout_sec=0.6,
        stderr_log_path=tmp_path / "hook_worker.log",
        worker_cmd=dying_cmd,
    )

    nudges = 0

    class CountingBackend:
        def set_execution_state(self, _flags: int) -> bool:
            return True
        def send_zero_drift_mouse_nudge(self) -> bool:
            nonlocal nudges
            nudges += 1
            return True

    aborted_reason: list[str] = []
    aborted_ev = threading.Event()
    skill = KeepAwakeSkill(
        backend=CountingBackend(),
        input_monitor=mon,
        interval_sec=0.1,
        pause_after_physical_sec=0.0,
        on_input_activity_failed=lambda r: (aborted_reason.append(r), aborted_ev.set()),
    )
    try:
        try:
            skill.enable_input_activity(duration_min=1)
        except RuntimeError:
            # Child exited fast enough to be caught right at startup — also fail-closed!
            assert nudges == 0
            return
        # Otherwise heartbeat/EOF detector must abort promptly with ZERO nudges
        assert aborted_ev.wait(timeout=2.0) is True
        assert nudges == 0
        assert len(aborted_reason) == 1
        assert skill.status()["input_activity_active"] is False
        assert mon.seconds_since_physical_input() == 0.0
    finally:
        skill.stop()


def test_b5_battery_deferred_reindexes_on_ac_and_scrub_version_upgrade(tmp_path: Path) -> None:
    dl = tmp_path / "dl"
    dl.mkdir()
    img = dl / "receipt.png"
    img.write_bytes(b"img-bytes")
    note = dl / "old_note.txt"
    note.write_text("Old body needing re-scrub", encoding="utf-8")

    on_battery = True
    ocr_calls = 0

    def _ocr(_p: Path) -> tuple[str, str]:
        nonlocal ocr_calls
        ocr_calls += 1
        return "Tax Invoice GSTIN 29ABCDE1234F1Z5", "ok"

    db = tmp_path / "idx.db"
    idx = LocalFileIndex(db)
    finder = LocalFinderSkill(
        index=idx,
        settings=LocalFinderSettings(ocr_enabled=True, ocr_pause_on_battery=True, ocr_sleep_sec=0.0),
        source_roots_provider=lambda: {"downloads": [dl], "local_files": [], "whatsapp": []},
        ocr_fn=_ocr,
        is_on_battery_fn=lambda: on_battery,
        cpu_percent_fn=lambda: 10.0,
    )
    try:
        # 1. First pass on battery: OCR deferred
        s1 = finder.index_sources(["downloads"])
        assert s1.ocr_deferred == 1
        assert ocr_calls == 0

        # 2. Switch to AC: image MUST re-index automatically despite same size/mtime!
        on_battery = False
        s2 = finder.index_sources(["downloads"])
        assert ocr_calls == 1
        assert s2.ocr_processed == 1

        # 3. Force scrub_version=1 on note row -> next index MUST re-scrub it
        with sqlite3.connect(str(db)) as conn:
            conn.execute("UPDATE indexed_files SET scrub_version = 1 WHERE filename = 'old_note.txt'")
            conn.commit()
        s3 = finder.index_sources(["downloads"])
        assert s3.indexed == 1
        assert s3.skipped_unchanged == 1
        with sqlite3.connect(str(db)) as conn:
            ver = conn.execute(
                "SELECT scrub_version FROM indexed_files WHERE filename = 'old_note.txt'"
            ).fetchone()[0]
            assert int(ver) == SCRUB_VERSION
    finally:
        finder.stop()


def test_edges_secrets_kannada_utf16_docx_xxe_and_unc_reveal(tmp_path: Path) -> None:
    dl = tmp_path / "dl"
    dl.mkdir()

    # Secret files skipped
    (dl / "passwords.csv").write_text("site,pass\nexample,hunter2", encoding="utf-8")
    (dl / "bitwarden_export.json").write_text('{"password":"secret"}', encoding="utf-8")
    (dl / ".env").write_text("API_KEY=sk_1234567890", encoding="utf-8")
    (dl / "db_credentials.txt").write_text("password=topsecret", encoding="utf-8")
    assert is_secret_filename(dl / "passwords.csv") is True
    assert is_secret_filename(dl / ".env") is True
    assert is_secret_filename(dl / "db_credentials.txt") is True

    # Non-secret file containing inline secret gets body redacted
    (dl / "notes.txt").write_text("My debug token=supersecretvalue99 and hello world", encoding="utf-8")

    # Kannada UTF-8 file (combining vowel marks!)
    (dl / "ಟಿಕೆಟ್_2026.txt").write_text("ರವಿ ಅವರ ರೈಲು ಟಿಕೆಟ್ ಬೆಂಗಳೂರು", encoding="utf-8")

    # UTF-16LE BOM file
    (dl / "utf16_memo.txt").write_bytes("Windows PowerShell Memo ALPHA".encode("utf-16"))

    # DOCX containing malicious DOCTYPE -> rejected cleanly
    xxe_docx = dl / "bad.docx"
    with zipfile.ZipFile(xxe_docx, "w") as zf:
        zf.writestr("word/document.xml", '<!DOCTYPE foo [<!ENTITY xxe "boom">]><w:t>&xxe;</w:t>')

    idx = LocalFileIndex(tmp_path / "edge.db")
    finder = LocalFinderSkill(
        index=idx,
        settings=LocalFinderSettings(ocr_enabled=False),
        source_roots_provider=lambda: {"downloads": [dl], "local_files": [], "whatsapp": []},
    )
    try:
        s = finder.index_sources(["downloads"])
        assert s.skipped_secret_file == 3
        assert finder.search("hunter2") == []
        assert finder.search("sk_1234567890") == []
        assert finder.search("topsecret") == []
        assert finder.search("supersecretvalue99") == []
        assert len(finder.search("ಟಿಕೆಟ್")) == 1
        assert len(finder.search("ರವಿ")) == 1
        assert len(finder.search("ALPHA")) == 1

        # UNC path and unindexed path blocked in reveal_in_explorer
        assert finder.reveal_in_explorer(r"\\evil-server\share\x.txt").ok is False
        assert finder.reveal_in_explorer(str(dl / "passwords.csv")).ok is False
    finally:
        finder.stop()
