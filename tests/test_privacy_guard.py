from core.config_loader import load_policies
from core.privacy_guard import ForegroundContext, PrivacyGuard


def test_blocks_password_manager_process() -> None:
    guard = PrivacyGuard(load_policies("config/policies.yaml"))
    res = guard.check(ForegroundContext(process_name="Bitwarden.exe", window_title="Vault"))
    assert res.is_blocked is True
    assert res.matched_rule == "process:bitwarden.exe"


def test_fails_closed_on_secure_desktop_and_unknown_process() -> None:
    guard = PrivacyGuard(load_policies("config/policies.yaml"))
    assert guard.check(
        ForegroundContext(process_name="", window_title="", no_foreground_window=True)
    ).is_blocked is True
    assert guard.check(
        ForegroundContext(process_name="", window_title="Some Window", process_unknown=True)
    ).is_blocked is True
    assert guard.check(
        ForegroundContext(process_name="", window_title="Some Window")
    ).is_blocked is True


def test_blocks_incognito_and_banking_titles() -> None:
    guard = PrivacyGuard(load_policies("config/policies.yaml"))
    assert guard.check(
        ForegroundContext(process_name="chrome.exe", window_title="New Tab - Incognito")
    ).is_blocked is True
    assert guard.check(
        ForegroundContext(process_name="msedge.exe", window_title="HDFC NetBanking Login")
    ).is_blocked is True


def test_allows_regular_ide_window() -> None:
    guard = PrivacyGuard(load_policies("config/policies.yaml"))
    res = guard.check(
        ForegroundContext(process_name="code.exe", window_title="daemon.py - local-os-agent")
    )
    assert res.is_blocked is False
    assert res.matched_rule is None
