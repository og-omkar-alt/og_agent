import os
from pathlib import Path
import sqlite3
import threading
import time
from types import SimpleNamespace
import zipfile

from core.config_loader import LocalFinderSettings
from core.file_index import LocalFileIndex, MAX_EXTRACT_ERROR_RETRIES
from core.pii_scrubber import (
    ALL_COMPILED_PATTERNS,
    SCRUB_VERSION,
    scrub_for_index,
    verhoeff_compute_check_digit,
)
from skills.keep_awake import KeepAwakeSkill
from skills.local_finder import (
    IO_REPARSE_TAG_MOUNT_POINT,
    IO_REPARSE_TAG_SYMLINK,
    LocalFinderSkill,
    is_symlink_or_reparse_point,
)


def _synth_valid_parts(prefix11: str = "23456789012") -> tuple[str, str, str]:
    full = prefix11 + verhoeff_compute_check_digit(prefix11)
    return full[:4], full[4:8], full[8:]


def test_b1_multiline_splits_lf_crlf_444_and_84_never_leak(tmp_path: Path) -> None:
    a, b, c = _synth_valid_parts("34567890123")
    c_bad = c[:-1] + str((int(c[-1]) + 1) % 10)
    c_conf = c.replace("0", "O").replace("1", "I")

    cases = [
        # Plain text / PDF valid multi-line splits (LF & CRLF)
        (f"Card\n{a}\n{b}\n{c}\nDOB 01/01/2000", False),
        (f"Card\r\n{a}\r\n{b}\r\n{c}\r\nAddress 99", False),
        (f"Card\n{a}{b}\n{c}\nName Test", False),
        # OCR multi-line splits including 1-digit OCR error and confusable across line break
        (f"Box1\n{a}\n{b}\n{c_bad}\nDOB 1998", True),
        (f"Box1\r\n{a}{b}\r\n{c_bad}\r\nAddr", True),
        (f"Box1\n{a}{b}\n{c_conf}\nAddr", True),
        (f"Card\r\r\n{a}\r\r\n{b}\r\r\n{c}\r\r\nDOB 01/01/2000", False),
        (f"Box1\r\r\n{a}{b}\r\r\n{c_bad}\r\r\nAddr", True),
        (f"Card\r{a}\r{b}\r{c}\rDOB 01/01/2000", False),
    ]
    for sample, is_ocr in cases:
        res = scrub_for_index(sample, filename="IMG-999.jpg", is_ocr=is_ocr)
        assert res.is_sensitive_doc is True, f"Multi-line split leaked: {sample!r}"
        assert res.indexed_body == ""
        assert "aadhaar" in res.doc_tags

    # End-to-end SQLite check for multi-line file
    dl = tmp_path / "dl"
    dl.mkdir()
    (dl / "split.txt").write_text(
        f"Header\r\n{a}\r\n{b}\r\n{c}\r\nSecret DOB", encoding="utf-8", newline=""
    )
    (dl / "split_crcrlf.txt").write_bytes(
        f"Header\r\r\n{a}\r\r\n{b}\r\r\n{c}\r\r\nSecret DOB".encode("utf-8")
    )
    db = tmp_path / "ml.db"
    idx = LocalFileIndex(db)
    finder = LocalFinderSkill(
        index=idx,
        settings=LocalFinderSettings(ocr_enabled=False),
        source_roots_provider=lambda: {"downloads": [dl], "local_files": [], "whatsapp": []},
    )
    try:
        s = finder.index_sources(["downloads"])
        assert s.sensitive_pointer_only == 2
        with sqlite3.connect(str(db)) as conn:
            blob = " ".join(str(r) for r in conn.execute("SELECT filename, doc_tags, body FROM files_fts").fetchall())
            assert a not in blob
            assert b not in blob
            assert "Secret DOB" not in blob
    finally:
        finder.stop()


def test_edge1_non_ocr_utr_phone_and_timestamps_not_mislabeled_aadhaar_and_card_pointer_only() -> None:
    # Build a guaranteed checksum-invalid 12-digit UTR / phone number
    prefix = "91987654321"
    valid_check = int(verhoeff_compute_check_digit(prefix))
    invalid_12 = prefix + str((valid_check + 1) % 10)

    receipt = scrub_for_index(
        f"Swiggy Order Summary\nUPI UTR {invalid_12}\nTime: 2026-12-21 17:34\nAmount Rs 420",
        filename="swiggy_receipt.txt",
        is_ocr=False,
    )
    assert receipt.is_sensitive_doc is False
    assert "aadhaar" not in receipt.doc_tags
    assert "id_like_number" in receipt.doc_tags
    assert invalid_12 not in receipt.indexed_body
    assert "Swiggy Order Summary" in receipt.indexed_body
    assert "2026-12-21 17:34" in receipt.indexed_body

    # 16-digit payment card MUST be pointer-only so holder name & expiry never land in FTS
    card_doc = scrub_for_index(
        "Cardholder: Jane Doe\nNumber: 4111 1111 1111 1111\nExpiry: 08/29",
        filename="wallet.txt",
        is_ocr=False,
    )
    assert card_doc.is_sensitive_doc is True
    assert "payment_card" in card_doc.doc_tags
    assert card_doc.indexed_body == ""


def test_edge2_keyword_free_pan_with_any_4th_letter_is_pointer_only() -> None:
    res = scrub_for_index(
        "Reference ABCDE1234F submitted on Monday",
        filename="misc_note.txt",
        is_ocr=False,
    )
    assert res.is_sensitive_doc is True
    assert "pan" in res.doc_tags
    assert res.indexed_body == ""


def test_edge4_reparse_tag_allows_onedrive_and_blocks_junction_and_symlink(tmp_path: Path, monkeypatch=None) -> None:
    sample = tmp_path / "doc.txt"
    sample.write_text("hello", encoding="utf-8")

    orig_lstat = os.lstat
    try:
        # OneDrive cloud placeholder tag (0x9000001A) -> MUST NOT be skipped
        os.lstat = lambda _p: SimpleNamespace(st_file_attributes=0x0400, st_reparse_tag=0x9000001A)  # type: ignore[assignment]
        assert is_symlink_or_reparse_point(sample) is False

        # NTFS Junction (0xA0000003) -> MUST be skipped
        os.lstat = lambda _p: SimpleNamespace(st_file_attributes=0x0400, st_reparse_tag=IO_REPARSE_TAG_MOUNT_POINT)  # type: ignore[assignment]
        assert is_symlink_or_reparse_point(sample) is True

        # NTFS Symlink (0xA000000C) -> MUST be skipped
        os.lstat = lambda _p: SimpleNamespace(st_file_attributes=0x0400, st_reparse_tag=IO_REPARSE_TAG_SYMLINK)  # type: ignore[assignment]
        assert is_symlink_or_reparse_point(sample) is True
    finally:
        os.lstat = orig_lstat


def test_edge5_keep_awake_restarts_monitor_once_on_transient_stall() -> None:
    class FlakyMonitor:
        def __init__(self) -> None:
            self.starts = 0
            self.stops = 0
            self.healthy = True
            self.dead_reason = "transient heartbeat stall"

        def start(self) -> None:
            self.starts += 1
            self.healthy = True

        def stop(self) -> None:
            self.stops += 1

        def request_stop_nowait(self) -> None:
            self.healthy = False

        def is_healthy(self) -> bool:
            return self.healthy

        def seconds_since_physical_input(self) -> float:
            return 0.0

        @property
        def physical_event_count(self) -> int:
            return 0

        @property
        def synthetic_event_count(self) -> int:
            return 0

    class DummyBackend:
        def set_execution_state(self, _flags: int) -> bool:
            return True
        def send_zero_drift_mouse_nudge(self) -> bool:
            return True

    mon = FlakyMonitor()
    failed = threading.Event()
    skill = KeepAwakeSkill(
        backend=DummyBackend(),
        input_monitor=mon,
        interval_sec=10.0,
        pause_after_physical_sec=60.0,
        on_input_activity_failed=lambda _r: failed.set(),
    )
    try:
        skill.enable_input_activity(duration_min=1)
        assert mon.starts == 1
        # Simulate one transient stall -> should restart automatically and stay active
        mon.healthy = False
        time.sleep(0.35)
        assert mon.starts == 2
        assert failed.is_set() is False
        assert skill.status()["input_activity_active"] is True

        # Second stall -> exceeds max_restarts=1 -> aborts cleanly
        mon.healthy = False
        assert failed.wait(timeout=1.5) is True
        assert skill.status()["input_activity_active"] is False
    finally:
        skill.stop()


def test_edge6_corrupt_file_error_retries_are_capped(tmp_path: Path) -> None:
    dl = tmp_path / "dl"
    dl.mkdir()
    bad_docx = dl / "corrupt.docx"
    bad_docx.write_bytes(b"not-a-valid-zip-file")

    idx = LocalFileIndex(tmp_path / "errcap.db")
    finder = LocalFinderSkill(
        index=idx,
        settings=LocalFinderSettings(ocr_enabled=False),
        source_roots_provider=lambda: {"downloads": [dl], "local_files": [], "whatsapp": []},
    )
    try:
        for attempt in range(MAX_EXTRACT_ERROR_RETRIES):
            s = finder.index_sources(["downloads"])
            assert s.indexed == 1, f"Expected retry on attempt {attempt + 1}"

        # After MAX_EXTRACT_ERROR_RETRIES consecutive failures, skip on subsequent runs
        s_capped = finder.index_sources(["downloads"])
        assert s_capped.indexed == 0
        assert s_capped.skipped_unchanged == 1
    finally:
        finder.stop()
