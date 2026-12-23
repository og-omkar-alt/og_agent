from pathlib import Path
import sys
import time

from core.config_loader import PolicyConfig, load_policies
from core.models import (
    ActionOrigin,
    ActionRequest,
    EffectType,
    ExecutionTier,
    PolicyDecision,
)
from core.policy_engine import PolicyEngine, redact_audit_summary
from core.privacy_guard import ForegroundContext, PrivacyGuard
from core.storage import AuditStore


def _make_engine(
    tmp_path: Path,
    trusted_roots: list[str] | None = None,
    confirm_result: bool | None = False,
    fg_context: ForegroundContext | None = None,
    global_shadow: bool = False,
    confirm_timeout_sec: float = 30.0,
) -> tuple[PolicyEngine, AuditStore]:
    cfg: PolicyConfig = load_policies("config/policies.yaml")
    if trusted_roots is not None:
        cfg.trusted_workspace_roots = trusted_roots
    store = AuditStore(tmp_path / "policy_test.db")
    ctx = fg_context or ForegroundContext(process_name="code.exe", window_title="workspace")
    guard = PrivacyGuard(cfg, context_provider=lambda: ctx)
    cb = None if confirm_result is None else (lambda _req, _reason: confirm_result)
    engine = PolicyEngine(
        policy=cfg,
        audit_store=store,
        privacy_guard=guard,
        confirm_callback=cb,
        global_shadow_mode=global_shadow,
        confirm_timeout_sec=confirm_timeout_sec,
    )
    return engine, store


def test_b1_allowlist_blocks_arbitrary_pytest_and_git_flags(tmp_path: Path) -> None:
    trusted = tmp_path / "trusted_repo"
    trusted.mkdir()
    engine, store = _make_engine(tmp_path, trusted_roots=[str(trusted)], confirm_result=False)
    try:
        for cmd in [
            "pytest -p evilplugin",
            "pytest -c evil.ini",
            "pytest -o cache_dir",
            "pytest --co",
            "python -m pytest --pyargs os",
            "git -c core.pager=calc status",
            "git log --output=x",
        ]:
            res = engine.evaluate(
                ActionRequest(
                    skill="permission_supervisor",
                    action="approve_cmd",
                    tier=ExecutionTier.TIER_1_UIA_DOM,
                    effect=EffectType.SHELL_EXEC,
                    origin=ActionOrigin.DETERMINISTIC_RULE,
                    command=cmd,
                    working_dir=str(trusted),
                )
            )
            assert res.allowed is False
            assert res.decision == PolicyDecision.DENY_USER

        for cmd in [
            "pytest",
            "pytest -v -q tests/test_policy_engine.py",
            "python -m pytest -x tests/",
            "npm test",
            "git status --short",
            "git log --oneline -n 5",
        ]:
            res = engine.evaluate(
                ActionRequest(
                    skill="permission_supervisor",
                    action="approve_cmd",
                    tier=ExecutionTier.TIER_1_UIA_DOM,
                    effect=EffectType.SHELL_EXEC,
                    origin=ActionOrigin.DETERMINISTIC_RULE,
                    command=cmd,
                    working_dir=str(trusted),
                )
            )
            assert res.allowed is True
            assert res.decision == PolicyDecision.ALLOW
    finally:
        store.close()


def test_b2_invalid_or_broad_trusted_roots_fail_loudly(tmp_path: Path) -> None:
    home = Path.home().resolve()
    for roots in [
        [""],
        ["   "],
        ["~"],
        [str(home)],
        [str(home.parent)],
        [str(tmp_path / "does_not_exist")],
        [str(Path(tmp_path.anchor))],
    ]:
        try:
            _make_engine(tmp_path, trusted_roots=roots)
            raise AssertionError(f"Expected ValueError for {roots!r}")
        except ValueError:
            pass


def test_b3_confirm_headless_and_timeout_distinguished(tmp_path: Path) -> None:
    engine, store = _make_engine(tmp_path, confirm_result=None, confirm_timeout_sec=0.08)
    orig_stdin = sys.stdin
    try:
        sys.stdin = None
        res = engine.evaluate(
            ActionRequest(
                skill="demo",
                action="dialog_approve",
                tier=ExecutionTier.TIER_1_UIA_DOM,
                effect=EffectType.UI_INPUT,
                target_summary="Headless ASK test",
            )
        )
        assert res.allowed is False
        assert res.decision == PolicyDecision.DENY_USER
        assert "stdin" in res.reason.lower()

        class HangingPipe:
            closed = False
            def isatty(self) -> bool:
                return False
            def readline(self) -> str:
                time.sleep(2.0)
                return ""

        sys.stdin = HangingPipe()  # type: ignore[assignment]
        t0 = time.perf_counter()
        res_timeout = engine.evaluate(
            ActionRequest(
                skill="demo",
                action="dialog_approve",
                tier=ExecutionTier.TIER_1_UIA_DOM,
                effect=EffectType.UI_INPUT,
                target_summary="Timeout ASK test",
            )
        )
        assert res_timeout.allowed is False
        assert res_timeout.decision == PolicyDecision.DENY_TIMEOUT
        assert (time.perf_counter() - t0) < 0.5
    finally:
        sys.stdin = orig_stdin
        store.close()


def test_privacy_guard_cannot_be_bypassed_by_omitting_flag(tmp_path: Path) -> None:
    engine, store = _make_engine(
        tmp_path,
        fg_context=ForegroundContext(process_name="bitwarden.exe", window_title="Bitwarden"),
    )
    try:
        res = engine.evaluate(
            ActionRequest(
                skill="unregistered_ocr",
                action="scan",
                tier=ExecutionTier.TIER_2_LOCAL_PERCEPTION,
                effect=EffectType.READ_ONLY_LOCAL,
                requires_perception=False,
            )
        )
        assert res.allowed is False
        assert res.decision == PolicyDecision.DENY_PRIVACY_BLIND_SPOT
    finally:
        store.close()


def test_secret_redaction_extended_redos_safe_and_no_false_positives() -> None:
    must_redact = [
        ("curl -u alice:s3cr3tpass https://example.com", "s3cr3tpass"),
        ('curl --user "me:p w" https://example.com', "p w"),
        ('setx API_KEY "abc def ghi"', "abc def ghi"),
        ("pytest --api-key supersecret123 tests/", "supersecret123"),
        ("git clone https://bob:my_pat_999@github.com/org/repo.git", "my_pat_999"),
        ("mysql -u root -phunter2 mydb", "hunter2"),
        ("sshpass -p s3cret ssh user@host", "s3cret"),
        ("docker login -u alice -p dckr_pw_99 registry.io", "dckr_pw_99"),
        ("aws_secret_access_key wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", "wJalrXUtnFEMI"),
        ("AKIAIOSFODNN7EXAMPLE", "AKIAIOSFODNN7EXAMPLE"),
        ("curl -H 'Cookie: session=abc123; csrf=xyz'", "abc123"),
        ("echo //registry.npmjs.org/:_authToken=npm_secret_xyz", "npm_secret_xyz"),
    ]
    for raw, leaked in must_redact:
        redacted = redact_audit_summary(raw)
        assert leaked not in redacted, f"Secret leaked in: {redacted}"

    quoted_auth = redact_audit_summary('curl -H "Authorization: Bearer jwt_secret_xyz"')
    assert quoted_auth == 'curl -H "Authorization: Bearer [REDACTED]"'
    assert redact_audit_summary("echo token ring") == "echo token ring"
    assert redact_audit_summary("mysql -u root mydb") == "mysql -u root mydb"

    # ReDoS probe on 360 KB pathological inputs
    t0 = time.perf_counter()
    redact_audit_summary("mysql " + "a " * 90000 + "-phunter2")
    redact_audit_summary("docker login " + "x" * 180000 + " -p secret")
    redact_audit_summary("Cookie: " + "a=b;" * 90000)
    assert (time.perf_counter() - t0) < 0.2


def test_llm_taint_blocks_non_readonly_and_allows_readonly(tmp_path: Path) -> None:
    engine, store = _make_engine(tmp_path, confirm_result=True)
    try:
        res_blocked = engine.evaluate(
            ActionRequest(
                skill="demo",
                action="dialog_approve",
                tier=ExecutionTier.TIER_3_LOCAL_LLM,
                effect=EffectType.UI_INPUT,
                origin=ActionOrigin.LLM_PLANNER,
                consumed_untrusted_data=True,
                target_summary="Prompt-injected click attempt",
            )
        )
        assert res_blocked.decision == PolicyDecision.DENY_TAINTED

        res_allowed = engine.evaluate(
            ActionRequest(
                skill="local_finder",
                action="search",
                tier=ExecutionTier.TIER_3_LOCAL_LLM,
                effect=EffectType.READ_ONLY_LOCAL,
                origin=ActionOrigin.LLM_PLANNER,
                consumed_untrusted_data=True,
                target_summary="Read-only search",
            )
        )
        assert res_allowed.decision == PolicyDecision.ALLOW
    finally:
        store.close()


def test_deterministic_rule_not_blocked_by_llm_taint(tmp_path: Path) -> None:
    trusted = tmp_path / "trusted_repo"
    trusted.mkdir()
    engine, store = _make_engine(tmp_path, trusted_roots=[str(trusted)], confirm_result=False)
    try:
        res = engine.evaluate(
            ActionRequest(
                skill="permission_supervisor",
                action="approve_cmd",
                tier=ExecutionTier.TIER_1_UIA_DOM,
                effect=EffectType.SHELL_EXEC,
                origin=ActionOrigin.DETERMINISTIC_RULE,
                consumed_untrusted_data=True,
                command="pytest -v tests/",
                working_dir=str(trusted),
            )
        )
        assert res.decision == PolicyDecision.ALLOW
    finally:
        store.close()


def test_repo_scoped_allowlist_blocks_prefix_traversal_arg_escape_and_chaining(tmp_path: Path) -> None:
    trusted = tmp_path / "trusted_repo"
    evil_prefix = tmp_path / "trusted_repo_evil"
    trusted.mkdir()
    evil_prefix.mkdir()
    engine, store = _make_engine(tmp_path, trusted_roots=[str(trusted)], confirm_result=False)
    try:
        for cmd, wdir, expected in [
            ("pytest", str(evil_prefix), PolicyDecision.DENY_USER),
            ("pytest", str(trusted / ".." / "trusted_repo_evil"), PolicyDecision.DENY_USER),
            ("pytest ../trusted_repo_evil/test.py", str(trusted), PolicyDecision.DENY_USER),
            ("pytest C:\\evil\\test.py", str(trusted), PolicyDecision.DENY_USER),
            ("pytest && rm -rf /", str(trusted), PolicyDecision.DENY_POLICY),
            ("", str(trusted), PolicyDecision.DENY_POLICY),
        ]:
            res = engine.evaluate(
                ActionRequest(
                    skill="permission_supervisor",
                    action="approve_cmd",
                    tier=ExecutionTier.TIER_1_UIA_DOM,
                    effect=EffectType.SHELL_EXEC,
                    origin=ActionOrigin.DETERMINISTIC_RULE,
                    command=cmd,
                    working_dir=wdir,
                )
            )
            assert res.decision == expected
    finally:
        store.close()
