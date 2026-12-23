from pathlib import Path
import time

from core.models import AuditRecord
from core.storage import AuditStore


def test_audit_store_logs_and_queries(tmp_path: Path) -> None:
    db_file = tmp_path / "audit.db"
    store = AuditStore(db_file)
    try:
        row_id = store.log(
            AuditRecord(
                timestamp=AuditRecord.now_iso(),
                origin="user_direct",
                skill="keep_awake",
                action="stay_awake",
                tier_used=0,
                effect="os_state",
                risk_tier="safe",
                decision="ALLOW",
                reason="Allowed by safe risk tier",
                target_summary="Enable SetThreadExecutionState",
                llm_tainted=False,
                latency_ms=1,
            )
        )
        assert row_id == 1
        recent = store.recent(limit=5)
        assert len(recent) == 1
        assert recent[0]["skill"] == "keep_awake"
        assert recent[0]["decision"] == "ALLOW"
        assert recent[0]["llm_tainted"] == 0
    finally:
        store.close()


def test_audit_store_log_nowait_respects_lock_contention(tmp_path: Path) -> None:
    store = AuditStore(tmp_path / "contended.db")
    try:
        store._lock.acquire()
        try:
            row_id = store.log_nowait(
                AuditRecord(
                    timestamp=AuditRecord.now_iso(),
                    origin="user_direct",
                    skill="kill_switch",
                    action="emergency_stop",
                    tier_used=0,
                    effect="os_state",
                    risk_tier="safe",
                    decision="ALLOW",
                    reason="contended",
                    target_summary="",
                    llm_tainted=False,
                ),
                timeout_sec=0.01,
            )
            assert row_id == -1
        finally:
            store._lock.release()
    finally:
        store.close()


def test_audit_store_log_nowait_is_bounded_on_slow_sql_commit(tmp_path: Path) -> None:
    class SlowCommitStore(AuditStore):
        def _commit(self) -> None:
            time.sleep(0.35)
            super()._commit()

    store = SlowCommitStore(tmp_path / "slow.db")
    try:
        t0 = time.perf_counter()
        row_id = store.log_nowait(
            AuditRecord(
                timestamp=AuditRecord.now_iso(),
                origin="user_direct",
                skill="kill_switch",
                action="emergency_stop",
                tier_used=0,
                effect="os_state",
                risk_tier="safe",
                decision="ALLOW",
                reason="slow-commit-test",
                target_summary="",
                llm_tainted=False,
            ),
            timeout_sec=0.04,
        )
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        assert row_id == -1
        assert elapsed_ms < 150.0, f"log_nowait blocked for {elapsed_ms:.1f}ms despite 40ms budget"
    finally:
        time.sleep(0.40)
        store.close()


def test_fts5_probe_runs() -> None:
    assert isinstance(AuditStore.check_fts5_available(), bool)
