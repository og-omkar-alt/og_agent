# Local Desktop Automation Agent — Locked Spec v1.2 (Phase 5)

- **Platform:** Windows 10/11, standard user privilege only (never Administrator).
- **Verified Host Environment:** Python 3.11.9 (win32), sqlite3 3.45.1 + FTS5, Ollama (`qwen3:4b` live-verified), RTX 4050 6 GB VRAM, native C++ UIA (`21–40 ms` warm polls).

## Phase Progress
- **Phases 1A–4B (PASS + Windows Verified, 72/72 tests):** PolicyEngine, PrivacyGuard, SQLite WAL audit, `Ctrl+Alt+K` kill switch, Stay Awake + subprocess `WH_MOUSE_LL`, PII scrubber (`SCRUB_VERSION=4`), pointer-only IDs, bounded streaming `.xlsx`/`.docx` zip extraction, thread-local native C++ UIA Supervisor, YAML workflows, on-demand `qwen3:4b` Ollama router, YouTube search, Read-Only IMAP, ASK-gated WhatsApp deep-link drafts, Taint Firewall.
- **Phase 5 (THIS ZIP — Zero-Setup Logged-In Browser Bridge):**
  - **Chrome MV3 Extension (`extensions/browser_bridge/`):**
    - `host_permissions` strictly scoped to `https://web.whatsapp.com/*` and `https://mail.google.com/*` only.
    - `permissions` minimal: `["nativeMessaging", "tabs"]`.
    - `whatsapp_content.js`: **Strictly draft-only** (`whatsapp.search_chats` + `whatsapp.fill_draft` with active chat header TOCTOU check; zero Send button click or Enter dispatch code exists).
    - `gmail_content.js`: **Strictly read-only** (`gmail.search` only; zero compose/reply/send/delete).
    - `background.js`: Strict 4-command allowlist (`ping`, `whatsapp.search_chats`, `whatsapp.fill_draft`, `gmail.search`) + incognito tab hard-block (`blind_spot: true`).
  - **Native Messaging Host (`core/native_host.py`, `scripts/register_native_host.py`):**
    - `allowed_origins` strictly locked to ONE exact 32-char `[a-p]{32}` extension ID.
    - Bounded 256 KB 4-byte length-prefix framing + authenticated loopback-only (`127.0.0.1`) relay with 256-bit random per-session token (`hmac.compare_digest`).
  - **PolicyEngine + Contact Binding + Disambiguation + DOM Privacy Guard (`skills/browser_bridge.py`):**
    - Zero PolicyEngine shortcuts: `web_whatsapp.search_chats` and `web_gmail.search` use `EffectType.READ_ONLY_WEB` (`web.whatsapp.com`, `mail.google.com`); `web_whatsapp.fill_draft` uses `EffectType.EXTERNAL_SEND` (hard `ASK` floor + LLM Taint Firewall `DENY_TAINTED`).
    - Strict Contact Binding (`verify_alias_in_user_prompt` + deterministic DOM filtering) + human disambiguation picker (`DisambiguateChatDialog` showing real chat name + scrubbed last message snippet) — LLM never picks among candidates.
    - DOM-level Privacy Blind Spot filter redacts banking OTPs, PINs, auth codes, password resets, Aadhaar/PAN/cards before UI/LLM exposure and blocks LLM mail queries fishing for OTPs/PINs.
