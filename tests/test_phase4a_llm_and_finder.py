from datetime import datetime, timedelta
import os
from pathlib import Path
import threading
import time
import zipfile

from core.config_loader import (
    LLMRouterSettings,
    LocalFinderSettings,
    WorkflowSettings,
    load_policies,
)
from core.controller import AgentController
from core.daemon import AgentDaemon
from core.file_index import LocalFileIndex
from core.llm_router import (
    LocalLLMRouter,
    RoutedIntent,
    VRAMStatus,
    parse_deterministic_file_query,
    parse_routed_intent,
    validate_loopback_endpoint,
)
from core.models import ConfirmOutcome, PolicyDecision
from core.policy_engine import PolicyEngine
from core.privacy_guard import ForegroundContext, PrivacyGuard
from core.storage import AuditStore
from core.ui_state import UIStateStore
from core.workflows import WorkflowEngine
from skills.keep_awake import KeepAwakeSkill
from skills.local_finder import LocalFinderSkill, discover_default_source_roots
from skills.permission_supervisor import PermissionSupervisorSkill, Win32UIABackend


def _write_minimal_xlsx(path: Path, shared_strings: list[str], rows: list[list[tuple[str, str]]]) -> None:
    ss_items = "".join(f"<si><t>{s}</t></si>" for s in shared_strings)
    ss_xml = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        f'<sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">{ss_items}</sst>'
    )
    row_xml_parts = []
    for r_idx, row in enumerate(rows, 1):
        cells = []
        for c_idx, (ctype, val) in enumerate(row):
            col = chr(ord("A") + c_idx)
            if ctype == "s":
                cells.append(f'<c r="{col}{r_idx}" t="s"><v>{val}</v></c>')
            elif ctype == "inlineStr":
                cells.append(f'<c r="{col}{r_idx}" t="inlineStr"><is><t>{val}</t></is></c>')
            else:
                cells.append(f'<c r="{col}{r_idx}"><v>{val}</v></c>')
        row_xml_parts.append(f'<row r="{r_idx}">{"".join(cells)}</row>')
    sheet_xml = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
        f'<sheetData>{"".join(row_xml_parts)}</sheetData></worksheet>'
    )
    with zipfile.ZipFile(path, "w") as zf:
        zf.writestr("xl/sharedStrings.xml", ss_xml)
        zf.writestr("xl/worksheets/sheet1.xml", sheet_xml)


def test_xlsx_extraction_xxe_safety_and_yesterday_dbms_search(tmp_path: Path) -> None:
    dl = tmp_path / "downloads"
    dl.mkdir()

    now_local = datetime(2026, 12, 22, 11, 45, 0).astimezone()
    yesterday_ts = (now_local - timedelta(days=1)).timestamp()
    old_ts = (now_local - timedelta(days=10)).timestamp()

    dbms_xlsx = dl / "lab_marks_2026.xlsx"
    _write_minimal_xlsx(
        dbms_xlsx,
        shared_strings=["Course", "DBMS MariaDB Triggers", "Student"],
        rows=[
            [("s", "0"), ("s", "1")],
            [("inlineStr", "Cursor Program 5"), ("n", "95")],
        ],
    )
    os.utime(dbms_xlsx, (yesterday_ts, yesterday_ts))

    old_xlsx = dl / "old_dbms.xlsx"
    _write_minimal_xlsx(old_xlsx, shared_strings=["DBMS Old Notes"], rows=[[("s", "0")]])
    os.utime(old_xlsx, (old_ts, old_ts))

    y_txt = dl / "dbms_notes.txt"
    y_txt.write_text("DBMS normalization BCNF notes", encoding="utf-8")
    os.utime(y_txt, (yesterday_ts, yesterday_ts))

    bad_xlsx = dl / "xxe.xlsx"
    with zipfile.ZipFile(bad_xlsx, "w") as zf:
        zf.writestr(
            "xl/sharedStrings.xml",
            '<!DOCTYPE foo [<!ENTITY xxe "secret">]><sst><si><t>&xxe;</t></si></sst>',
        )
        zf.writestr("xl/worksheets/sheet1.xml", "<worksheet><sheetData/></worksheet>")

    idx = LocalFileIndex(tmp_path / "idx.db")
    finder = LocalFinderSkill(
        index=idx,
        settings=LocalFinderSettings(ocr_enabled=False),
        source_roots_provider=lambda: {"downloads": [dl], "local_files": [], "whatsapp": []},
    )
    try:
        summary = finder.index_sources(["downloads"])
        assert summary.indexed == 4

        hits = finder.search(
            query="dbms",
            enabled_sources=["downloads"],
            ext=".xlsx",
            date_filter="yesterday",
            now_dt=now_local,
        )
        assert len(hits) == 1
        assert hits[0].filename == "lab_marks_2026.xlsx"
        assert "DBMS" in hits[0].snippet

        browse_hits = finder.search(
            query="",
            enabled_sources=["downloads"],
            ext=".xlsx",
            date_filter="yesterday",
            now_dt=now_local,
        )
        assert len(browse_hits) == 1
        assert browse_hits[0].filename == "lab_marks_2026.xlsx"

        assert finder.search("secret", enabled_sources=["downloads"]) == []
    finally:
        finder.stop()


def test_onedrive_default_roots_discovery(tmp_path: Path) -> None:
    fake_od = tmp_path / "OneDrive"
    (fake_od / "Desktop").mkdir(parents=True)
    (fake_od / "Documents").mkdir(parents=True)
    orig = os.environ.get("OneDrive")
    try:
        os.environ["OneDrive"] = str(fake_od)
        roots = discover_default_source_roots()
        resolved = set(roots["local_files"])
        assert (fake_od / "Desktop").resolve() in resolved
        assert (fake_od / "Documents").resolve() in resolved
    finally:
        if orig is None:
            os.environ.pop("OneDrive", None)
        else:
            os.environ["OneDrive"] = orig


def test_loopback_validation_and_strict_json_parsing() -> None:
    assert validate_loopback_endpoint("http://127.0.0.1:11434/") == "http://127.0.0.1:11434"
    assert validate_loopback_endpoint("http://localhost:11434") == "http://localhost:11434"

    for bad_url in [
        "https://api.openai.com",
        "http://192.168.1.50:11434",
        "http://example.com:11434",
        "https://127.0.0.1:11434",
        "http://evil.com@127.0.0.1:11434",
    ]:
        try:
            validate_loopback_endpoint(bad_url)
            raise AssertionError(f"Expected ValueError for non-loopback endpoint: {bad_url}")
        except ValueError:
            pass

    raw = (
        "<think>User wants yesterday's DBMS excel.</think>\n"
        '```json\n{"intent":"local_finder.search","query":"dbms","ext":"xlsx",'
        '"date_filter":"yesterday","sources":["downloads"],"limit":5}\n```'
    )
    parsed = parse_routed_intent(raw)
    assert parsed.intent == "local_finder.search"
    assert parsed.params["query"] == "dbms"
    assert parsed.params["ext"] == ".xlsx"
    assert parsed.params["date_filter"] == "yesterday"
    assert parsed.params["sources"] == ["downloads"]

    for evil_json in [
        '{"intent":"shell.exec","command":"calc.exe"}',
        '{"intent":"permission_supervisor.disable_shadow","shadow":false}',
        '{"intent":"workflow.run","workflow_id":"../../etc/passwd"}',
    ]:
        try:
            parse_routed_intent(evil_json)
            raise AssertionError(f"Expected rejection for: {evil_json}")
        except ValueError:
            pass

    det = parse_deterministic_file_query("find the excel downloaded yesterday related to dbms")
    assert det.params["query"] == "dbms"
    assert det.params["ext"] == ".xlsx"
    assert det.params["date_filter"] == "yesterday"
    assert det.params["sources"] == ["downloads"]


def test_vram_gate_taint_firewall_ask_gate_and_sensitive_summary_exclusion(tmp_path: Path) -> None:
    dl = tmp_path / "downloads"
    dl.mkdir()
    now_local = datetime(2026, 12, 22, 11, 45, 0).astimezone()
    y_ts = (now_local - timedelta(days=1)).timestamp()

    dbms_xlsx = dl / "dbms_lab.xlsx"
    _write_minimal_xlsx(dbms_xlsx, shared_strings=["DBMS Lab 5 Cursor"], rows=[[("s", "0")]])
    os.utime(dbms_xlsx, (y_ts, y_ts))

    pan_doc = dl / "pan_card.txt"
    pan_doc.write_text("INCOME TAX DEPARTMENT Permanent Account Number ABCDE1234F", encoding="utf-8")

    cfg = load_policies("config/policies.yaml")
    store = AuditStore(tmp_path / "audit.db")
    privacy = PrivacyGuard(
        cfg,
        context_provider=lambda: ForegroundContext(process_name="code.exe", window_title="VS Code"),
    )
    policy = PolicyEngine(
        policy=cfg,
        audit_store=store,
        privacy_guard=privacy,
        confirm_callback=lambda _r, _s: ConfirmOutcome(False, PolicyDecision.DENY_USER, "Denied in test"),
    )

    class DummyBackend:
        def set_execution_state(self, _f: int) -> bool:
            return True
        def send_zero_drift_mouse_nudge(self) -> bool:
            return True

    ka = KeepAwakeSkill(backend=DummyBackend())
    idx = LocalFileIndex(tmp_path / "idx.db")
    finder = LocalFinderSkill(
        index=idx,
        settings=LocalFinderSettings(ocr_enabled=False),
        source_roots_provider=lambda: {"downloads": [dl], "local_files": [], "whatsapp": []},
    )
    finder.index_sources(["downloads"])
    sup = PermissionSupervisorSkill(policy=policy, privacy=privacy, audit=store)
    wf = WorkflowEngine(
        policy=policy,
        keep_awake=ka,
        local_finder=finder,
        settings=WorkflowSettings(dir=str(tmp_path / "wfs")),
    )

    try:
        llm_calls = {"n": 0}

        def _counting_chat(**_kwargs) -> str:
            llm_calls["n"] += 1
            return '{"intent":"local_finder.search","query":"dbms","ext":".xlsx","date_filter":"yesterday","sources":["downloads"]}'

        busy_router = LocalLLMRouter(
            settings=LLMRouterSettings(min_free_vram_mb=3200),
            policy=policy,
            keep_awake=ka,
            local_finder=finder,
            permission_supervisor=sup,
            workflows=wf,
            vram_probe_fn=lambda: VRAMStatus(True, free_mb=1200, total_mb=6144, source="mock"),
            ollama_chat_fn=_counting_chat,
            now_fn=lambda: now_local,
        )
        res_busy = busy_router.ask("find excel downloaded yesterday for dbms")
        assert res_busy.ok is False
        assert "VRAM gate blocked" in res_busy.message
        assert llm_calls["n"] == 0

        ok_router = LocalLLMRouter(
            settings=LLMRouterSettings(min_free_vram_mb=3200),
            policy=policy,
            keep_awake=ka,
            local_finder=finder,
            permission_supervisor=sup,
            workflows=wf,
            vram_probe_fn=lambda: VRAMStatus(True, free_mb=5100, total_mb=6144, source="mock"),
            ollama_chat_fn=_counting_chat,
            now_fn=lambda: now_local,
        )
        res_ok = ok_router.ask("find the excel downloaded yesterday related to dbms")
        assert res_ok.ok is True
        assert res_ok.used_llm is True
        assert len(res_ok.search_hits) == 1
        assert res_ok.search_hits[0].filename == "dbms_lab.xlsx"

        ask_res = ok_router.execute_intent(
            RoutedIntent("keep_awake.input_activity", {"enabled": True, "duration_min": 30}),
            used_llm=True,
        )
        assert ask_res.ok is False
        assert ask_res.decision == PolicyDecision.DENY_USER.value
        assert ka.status()["input_activity_active"] is False

        tainted_res = ok_router.execute_intent(
            RoutedIntent("keep_awake.stay_awake", {"enabled": True}),
            used_llm=True,
            consumed_untrusted_data=True,
        )
        assert tainted_res.ok is False
        assert tainted_res.decision == PolicyDecision.DENY_TAINTED.value
        assert ka.status()["stay_awake_active"] is False

        seen_prompts: list[str] = []

        def _cap_chat(**kwargs) -> str:
            seen_prompts.append(kwargs["user_prompt"])
            return "Found dbms_lab.xlsx matching DBMS."

        ok_router._ollama_chat = _cap_chat
        pan_hits = finder.search("pan", enabled_sources=["downloads"])
        assert len(pan_hits) == 1 and pan_hits[0].is_sensitive is True
        sum_ok_pan, _ = ok_router.summarize_search_hits("summarize my pan", pan_hits)
        assert sum_ok_pan is False
        assert len(seen_prompts) == 0

        sum_ok_mixed, summary_txt = ok_router.summarize_search_hits(
            "which file has dbms", [*pan_hits, *res_ok.search_hits]
        )
        assert sum_ok_mixed is True
        assert "dbms_lab.xlsx" in seen_prompts[0]
        assert "pan_card.txt" not in seen_prompts[0]
        assert "ABCDE1234F" not in seen_prompts[0]
        assert "dbms_lab.xlsx" in summary_txt
    finally:
        finder.stop()
        ka.stop()
        store.close()


def test_slow_llm_ask_never_blocks_master_off(tmp_path: Path) -> None:
    settings_file = tmp_path / "settings.yaml"
    settings_file.write_text(
        f"""agent:
  phase: "4A"
  data_dir: "{(tmp_path / 'data').as_posix()}"
  audit_db: "{(tmp_path / 'data' / 'audit.db').as_posix()}"
  file_index_db: "{(tmp_path / 'data' / 'file_index.db').as_posix()}"
  ui_state_file: "{(tmp_path / 'data' / 'ui_state.json').as_posix()}"
  kill_switch_log: "{(tmp_path / 'data' / 'kill_switch.log').as_posix()}"
workflows:
  dir: "{(tmp_path / 'wfs').as_posix()}"
""",
        encoding="utf-8",
    )
    daemon = AgentDaemon(settings_path=settings_file, policies_path="config/policies.yaml")

    class DummyBackend:
        def set_execution_state(self, _f: int) -> bool:
            return True
        def send_zero_drift_mouse_nudge(self) -> bool:
            return True

    daemon.keep_awake._backend = DummyBackend()
    daemon.llm_router._vram_probe = lambda: VRAMStatus(True, 5000, 6144, "mock")

    release_llm = threading.Event()

    def _slow_ollama(**_kwargs) -> str:
        release_llm.wait(timeout=2.5)
        return '{"intent":"status"}'

    daemon.llm_router._ollama_chat = _slow_ollama
    ctrl = AgentController(daemon, UIStateStore(tmp_path / "data" / "ui_state.json"))
    ctrl.start()
    try:
        done = threading.Event()
        ctrl.submit("set_stay_awake", {"enabled": True}, done_cb=lambda _s: done.set())
        assert done.wait(timeout=1.5) is True
        assert daemon.keep_awake.status()["stay_awake_active"] is True

        ctrl.submit("llm_ask", {"prompt": "show status"})
        time.sleep(0.1)

        t0 = time.perf_counter()
        off_done = threading.Event()
        ctrl.submit("set_master", {"enabled": False}, done_cb=lambda _s: off_done.set())
        assert off_done.wait(timeout=0.8) is True
        elapsed = time.perf_counter() - t0
        assert elapsed < 0.5, f"Master OFF blocked for {elapsed:.2f}s behind slow Ollama call!"
        assert daemon.keep_awake.status()["stay_awake_active"] is False
    finally:
        release_llm.set()
        ctrl.stop()
        daemon.shutdown()


def test_fast_uia_backend_safe_initialization() -> None:
    b = Win32UIABackend()
    if os.name != "nt":
        assert b.is_available is False
        assert b.inspect_foreground_prompt(frozenset({"antigravity ide.exe"})) is None


def _forge_zip_declared_size(zip_path: Path, declared_size: int = 1024) -> None:
    """Forge both local file header and central directory uncompressed-size fields."""
    data = bytearray(zip_path.read_bytes())
    pos = 0
    while True:
        idx = data.find(b"PK\x03\x04", pos)
        if idx == -1:
            break
        data[idx + 22 : idx + 26] = int(declared_size).to_bytes(4, "little")
        pos = idx + 4
    pos = 0
    while True:
        idx = data.find(b"PK\x01\x02", pos)
        if idx == -1:
            break
        data[idx + 24 : idx + 28] = int(declared_size).to_bytes(4, "little")
        pos = idx + 4
    zip_path.write_bytes(bytes(data))


def _write_streaming_bomb_zip(zip_path: Path, entry_name: str, total_mb: int = 24, extra_entries: dict[str, str] | None = None) -> None:
    chunk = b"A" * (1024 * 1024)
    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        with zf.open(entry_name, "w") as out:
            for _ in range(total_mb):
                out.write(chunk)
        for k, v in (extra_entries or {}).items():
            zf.writestr(k, v)
    _forge_zip_declared_size(zip_path, declared_size=1024)


def test_b1_forged_header_zip_bomb_bounded_streaming_xlsx_and_docx(tmp_path: Path) -> None:
    from skills.local_finder import _extract_docx_text, _extract_xlsx_text

    # 24 MB hidden deflate stream claiming 1 KB in zip headers (12x larger than 2 MB cap)
    bomb_xlsx = tmp_path / "bomb.xlsx"
    _write_streaming_bomb_zip(
        bomb_xlsx,
        "xl/sharedStrings.xml",
        total_mb=24,
        extra_entries={"xl/worksheets/sheet1.xml": "<worksheet><sheetData/></worksheet>"},
    )
    t0 = time.perf_counter()
    txt, status = _extract_xlsx_text(bomb_xlsx)
    elapsed_xlsx = time.perf_counter() - t0
    assert txt == "" and status == "error"
    assert elapsed_xlsx < 0.25, f"Forged-header xlsx zip bomb took {elapsed_xlsx:.3f}s!"

    bomb_docx = tmp_path / "bomb.docx"
    _write_streaming_bomb_zip(bomb_docx, "word/document.xml", total_mb=24)
    t1 = time.perf_counter()
    d_txt, d_status = _extract_docx_text(bomb_docx)
    elapsed_docx = time.perf_counter() - t1
    assert d_txt == "" and d_status == "error"
    assert elapsed_docx < 0.25, f"Forged-header docx zip bomb took {elapsed_docx:.3f}s!"


def test_cli_summarize_reachable_and_excludes_pointer_only_ids(tmp_path: Path) -> None:
    dl = tmp_path / "downloads"
    dl.mkdir()
    (dl / "pan_only.txt").write_text("INCOME TAX DEPARTMENT ABCDE1234F", encoding="utf-8")
    (dl / "dbms_notes.txt").write_text("DBMS BCNF normalization lecture summary", encoding="utf-8")

    settings_file = tmp_path / "settings.yaml"
    settings_file.write_text(
        f"""agent:
  phase: "4A"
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
workflows:
  dir: "{(tmp_path / 'wfs').as_posix()}"
""",
        encoding="utf-8",
    )
    daemon = AgentDaemon(settings_path=settings_file, policies_path="config/policies.yaml")
    daemon.privacy._context_provider = lambda: ForegroundContext(
        process_name="code.exe", window_title="VS Code"
    )
    daemon.llm_router._vram_probe = lambda: VRAMStatus(True, 5000, 6144, "mock")
    daemon.llm_router._ollama_chat = lambda **_k: "dbms_notes.txt covers BCNF normalization."
    try:
        daemon.handle_command("index downloads")
        pan_out = daemon.handle_command("summarize pan")
        assert "[SUMMARY_BLOCKED]" in pan_out
        dbms_out = daemon.handle_command("summarize dbms")
        assert "[SUMMARY]" in dbms_out
        assert "BCNF" in dbms_out
    finally:
        daemon.shutdown()
