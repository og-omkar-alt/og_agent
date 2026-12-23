from __future__ import annotations

from dataclasses import dataclass
from email import message_from_bytes
from email.header import decode_header
import imaplib
import os
import re
from typing import Any, Callable

from core.config_loader import ConnectedSkillsSettings
from core.pii_scrubber import scrub_for_index
from core.policy_engine import redact_audit_summary

ALLOWED_IMAP_HOSTS = frozenset(
    {
        "imap.gmail.com",
        "outlook.office365.com",
        "imap.mail.yahoo.com",
    }
)

_SAFE_QUERY_TOKEN_RE = re.compile(r"[A-Za-z0-9_.@+-]{2,40}")
_HTML_TAG_RE = re.compile(r"<[^>]+>")
_WS_RE = re.compile(r"\s+")


@dataclass(frozen=True)
class MailMessage:
    uid: str
    subject: str
    sender: str
    date: str
    snippet: str
    is_sensitive: bool = False
    url: str = ""
    account: str = ""


def validate_imap_host(host: str) -> str:
    cleaned = (host or "").strip().lower()
    if cleaned not in ALLOWED_IMAP_HOSTS:
        raise ValueError(
            f"Blocked non-allowlisted IMAP host '{cleaned}' (allowed: {sorted(ALLOWED_IMAP_HOSTS)})"
        )
    return cleaned


def _decode_mime_header(raw_val: str | None, max_len: int = 160) -> str:
    if not raw_val:
        return ""
    parts: list[str] = []
    for chunk, charset in decode_header(raw_val):
        if isinstance(chunk, bytes):
            enc = charset or "utf-8"
            try:
                parts.append(chunk.decode(enc, errors="replace"))
            except LookupError:
                parts.append(chunk.decode("utf-8", errors="replace"))
        else:
            parts.append(str(chunk))
    return _WS_RE.sub(" ", "".join(parts)).strip()[:max_len]


def _extract_plain_snippet(raw_body: bytes, max_len: int = 280) -> str:
    if not raw_body:
        return ""
    text = raw_body.decode("utf-8", errors="replace")
    text = _HTML_TAG_RE.sub(" ", text)
    text = _WS_RE.sub(" ", text).strip()
    return text[:max_len]


def _sanitize_imap_search_tokens(query: str) -> list[str]:
    return _SAFE_QUERY_TOKEN_RE.findall(query or "")[:6]


def _default_password_lookup(email_addr: str, env_var: str) -> str:
    if email_addr:
        try:
            import keyring  # type: ignore

            val = keyring.get_password("local_os_agent_mail", email_addr)
            if val:
                return str(val).strip()
        except Exception:
            pass
    if env_var:
        return os.environ.get(env_var, "").strip()
    return ""


class ReadOnlyMailSkill:
    """Strictly read-only IMAP4_SSL mail search (EXAMINE mode only; zero delete/send/modify)."""

    name = "mail"

    def __init__(
        self,
        settings: ConnectedSkillsSettings | None = None,
        imap_factory: Callable[[str, int, float], Any] | None = None,
        password_provider: Callable[[str, str], str] = _default_password_lookup,
    ) -> None:
        self._settings = settings or ConnectedSkillsSettings()
        self._imap_factory = imap_factory or (
            lambda host, port, timeout: imaplib.IMAP4_SSL(host, port, timeout=timeout)
        )
        self._password_provider = password_provider

    def _resolve_credentials(self) -> tuple[str, str]:
        addr = (
            self._settings.mail_address.strip()
            or os.environ.get("LOCAL_OS_AGENT_MAIL_ADDRESS", "").strip()
        )
        pw = self._password_provider(addr, self._settings.mail_password_env)
        return addr, pw

    @property
    def is_configured(self) -> bool:
        addr, pw = self._resolve_credentials()
        return bool(self._settings.mail_enabled and addr and pw)

    def search(self, query: str, limit: int = 5) -> tuple[bool, list[MailMessage], str]:
        if not self._settings.mail_enabled:
            return False, [], "Read-only mail skill is disabled in config/settings.yaml."

        try:
            host = validate_imap_host(self._settings.mail_imap_host)
        except ValueError as exc:
            return False, [], str(exc)

        addr, pw = self._resolve_credentials()
        if not addr or not pw:
            return (
                False,
                [],
                (
                    "Mail credentials not configured. Set LOCAL_OS_AGENT_MAIL_ADDRESS and "
                    f"{self._settings.mail_password_env} (Gmail App Password, read-only IMAP)."
                ),
            )

        tokens = _sanitize_imap_search_tokens(query)
        if not tokens:
            return False, [], "Provide at least one search keyword for mail."

        capped = max(1, min(int(limit), 10))
        client = None
        try:
            client = self._imap_factory(host, self._settings.mail_imap_port, self._settings.mail_timeout_sec)
            client.login(addr, pw)
            sel_status, _ = client.select(self._settings.mail_mailbox, readonly=True)
            if sel_status != "OK":
                return False, [], f"Failed to open mailbox '{self._settings.mail_mailbox}' read-only."

            criteria: list[str] = []
            for tok in tokens:
                criteria.extend(["TEXT", f'"{tok}"'])
            srch_status, data = client.search(None, *criteria)
            if srch_status != "OK" or not data or not data[0]:
                return True, [], f"No emails matched '{query}'."

            raw_uids = data[0].split()
            target_uids = list(reversed(raw_uids))[:capped]

            messages: list[MailMessage] = []
            for uid_b in target_uids:
                uid_str = uid_b.decode("ascii", errors="ignore")
                f_status, f_data = client.fetch(
                    uid_b,
                    "(BODY.PEEK[HEADER.FIELDS (FROM SUBJECT DATE)] BODY.PEEK[TEXT]<0.2048>)",
                )
                if f_status != "OK" or not f_data:
                    continue

                header_bytes = b""
                body_bytes = b""
                for part in f_data:
                    if isinstance(part, tuple) and len(part) >= 2:
                        desc = part[0].decode("latin-1", errors="ignore").upper()
                        payload = part[1] if isinstance(part[1], (bytes, bytearray)) else b""
                        if "HEADER" in desc:
                            header_bytes += bytes(payload)
                        elif "TEXT" in desc:
                            body_bytes += bytes(payload)

                msg_obj = message_from_bytes(header_bytes)
                subject = _decode_mime_header(msg_obj.get("Subject"), max_len=140) or "(No subject)"
                sender = _decode_mime_header(msg_obj.get("From"), max_len=100) or "Unknown sender"
                date_str = _decode_mime_header(msg_obj.get("Date"), max_len=60)

                raw_snip = _extract_plain_snippet(body_bytes, max_len=280)
                combined_for_pii = f"{subject}\n{raw_snip}"
                scrubbed = scrub_for_index(combined_for_pii, is_ocr=False)

                if scrubbed.is_sensitive_doc:
                    safe_subject = redact_audit_summary(subject)
                    safe_snip = "[Sensitive PII redacted from email preview]"
                    is_sens = True
                else:
                    safe_subject = redact_audit_summary(subject)
                    safe_snip = redact_audit_summary(scrubbed.indexed_body)[:260]
                    is_sens = False

                messages.append(
                    MailMessage(
                        uid=uid_str,
                        subject=safe_subject,
                        sender=redact_audit_summary(sender),
                        date=date_str,
                        snippet=safe_snip,
                        is_sensitive=is_sens,
                    )
                )

            return True, messages, f"Found {len(messages)} email(s) matching '{query}'."
        except Exception as exc:
            safe_err = redact_audit_summary(str(exc))
            return False, [], f"Read-only mail search failed: {safe_err}"
        finally:
            if client is not None:
                try:
                    client.logout()
                except Exception:
                    pass

    def status(self) -> dict[str, Any]:
        addr, _ = self._resolve_credentials()
        masked_addr = ""
        if "@" in addr:
            local, _, dom = addr.partition("@")
            masked_addr = f"{local[:2]}***@{dom}"
        return {
            "enabled": self._settings.mail_enabled,
            "configured": self.is_configured,
            "host": self._settings.mail_imap_host,
            "account": masked_addr or "not configured",
            "mode": "read_only_examine",
        }
