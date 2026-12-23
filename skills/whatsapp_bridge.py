from __future__ import annotations

from dataclasses import dataclass
import os
from pathlib import Path
import re
import sys
from typing import Any, Callable
from urllib.parse import quote
import webbrowser

import yaml

from core.config_loader import ConnectedSkillsSettings

_PHONE_DIGITS_RE = re.compile(r"^\d{7,15}$")
_CTRL_CHARS_RE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]+")
MAX_CONTACTS_FILE_BYTES = 64 * 1024
MAX_MESSAGE_CHARS = 1000


@dataclass(frozen=True)
class ContactEntry:
    alias: str
    display_name: str
    phone_e164: str

    @property
    def masked_phone(self) -> str:
        if len(self.phone_e164) <= 4:
            return "****"
        return f"+{'*' * (len(self.phone_e164) - 4)}{self.phone_e164[-4:]}"


def normalize_phone_e164(raw: str) -> str:
    cleaned = re.sub(r"[\s\-()+]", "", str(raw or "").strip())
    if not _PHONE_DIGITS_RE.match(cleaned):
        raise ValueError("Invalid phone number (expected 7–15 E.164 digits).")
    return cleaned


def load_contacts_file(path: str | Path) -> dict[str, ContactEntry]:
    """Load local trusted contacts YAML (rejects symlinks and oversized files)."""
    p = Path(path)
    if not p.exists():
        return {}
    if p.is_symlink():
        raise ValueError(f"Refused symlinked contacts file: {p}")
    if p.stat().st_size > MAX_CONTACTS_FILE_BYTES:
        raise ValueError(f"Contacts file exceeds {MAX_CONTACTS_FILE_BYTES} bytes cap.")

    with p.open("r", encoding="utf-8") as fh:
        raw = yaml.safe_load(fh)
    if not isinstance(raw, dict):
        return {}
    entries = raw.get("contacts")
    if not isinstance(entries, dict):
        return {}

    contacts: dict[str, ContactEntry] = {}
    for raw_alias, info in entries.items():
        alias = str(raw_alias).strip().lower()
        if not alias or not isinstance(info, dict):
            continue
        phone = normalize_phone_e164(str(info.get("phone", "")))
        display_name = str(info.get("display_name") or alias.title()).strip()[:80]
        contacts[alias] = ContactEntry(
            alias=alias,
            display_name=display_name,
            phone_e164=phone,
        )
    return contacts


def verify_recipient_in_user_prompt(contact: ContactEntry, user_prompt: str) -> bool:
    """Strict Parameter Binding: confirm the resolved recipient literally appears in the trusted prompt."""
    prompt_low = (user_prompt or "").lower()
    if not prompt_low:
        return False
    candidates = {contact.alias.lower(), contact.display_name.lower()}
    for cand in candidates:
        cand = cand.strip()
        if len(cand) < 2:
            continue
        if re.search(rf"(?<!\w){re.escape(cand)}(?!\w)", prompt_low):
            return True
    return False


def build_whatsapp_draft_uri(phone_e164: str, message: str) -> str:
    """Build a strictly validated `whatsapp://send?phone=...&text=...` draft URI."""
    digits = normalize_phone_e164(phone_e164)
    clean_msg = _CTRL_CHARS_RE.sub(" ", str(message or "")).strip()[:MAX_MESSAGE_CHARS]
    if not clean_msg:
        raise ValueError("WhatsApp draft message cannot be empty.")
    return f"whatsapp://send?phone={digits}&text={quote(clean_msg, safe='')}"


def _default_launch_uri(uri: str) -> bool:
    if not uri.startswith("whatsapp://send?phone="):
        raise ValueError("Blocked non-WhatsApp URI launch.")
    if sys.platform == "win32" and hasattr(os, "startfile"):
        os.startfile(uri)  # type: ignore[attr-defined]
        return True
    return bool(webbrowser.open(uri))


class WhatsAppBridgeSkill:
    """Draft-only WhatsApp Desktop bridge gated behind local contacts.yaml & mandatory ASK."""

    name = "whatsapp"

    def __init__(
        self,
        settings: ConnectedSkillsSettings | None = None,
        launch_uri_fn: Callable[[str], bool] = _default_launch_uri,
    ) -> None:
        self._settings = settings or ConnectedSkillsSettings()
        self._launch_uri_fn = launch_uri_fn

    @property
    def contacts_path(self) -> Path:
        return Path(self._settings.whatsapp_contacts_file)

    def list_contacts(self) -> list[ContactEntry]:
        try:
            return list(load_contacts_file(self.contacts_path).values())
        except Exception:
            return []

    def resolve_contact(self, recipient_query: str) -> ContactEntry | None:
        q = str(recipient_query or "").strip().lower()
        if not q:
            return None
        contacts = load_contacts_file(self.contacts_path)
        if q in contacts:
            return contacts[q]
        for entry in contacts.values():
            if entry.display_name.lower() == q:
                return entry
        return None

    def open_draft(self, contact: ContactEntry, message: str) -> tuple[bool, str]:
        """Open WhatsApp Desktop with pre-filled text (draft-only: user presses Enter manually)."""
        if not self._settings.whatsapp_enabled:
            return False, "WhatsApp bridge is disabled in config/settings.yaml."
        try:
            uri = build_whatsapp_draft_uri(contact.phone_e164, message)
            ok = bool(self._launch_uri_fn(uri))
            if ok:
                return (
                    True,
                    f"Opened WhatsApp draft for {contact.display_name} ({contact.masked_phone}). Press Enter in WhatsApp to send.",
                )
            return False, "OS failed to launch WhatsApp draft URI."
        except Exception as exc:
            return False, f"WhatsApp draft failed: {exc}"

    def status(self) -> dict[str, Any]:
        contacts = self.list_contacts()
        return {
            "enabled": self._settings.whatsapp_enabled,
            "draft_only": self._settings.whatsapp_draft_only,
            "contacts_count": len(contacts),
            "contacts_file": str(self.contacts_path),
        }
