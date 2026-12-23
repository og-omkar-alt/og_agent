# Claude Code Adversarial Review Brief — Local OS Agent (Phase 5)

Read this file and `docs/SPEC_v1.2.md` first before reviewing.

## 1. Status Entering Phase 5
- Phases 1A–4B v3 all passed adversarial review AND real Windows 11 host verification (72/72 tests, live `qwen3:4b` YouTube search, `DENY_TAINTED` on YouTube→WhatsApp pipeline, `ASK` gate on direct WhatsApp draft, 1-sentence JSON-mode summary with zero reasoning leak).

## 2. What Changed in Phase 5 (This ZIP)
1. **Tightly Scoped MV3 Extension (`extensions/browser_bridge/`):**
   - `manifest.json`: `host_permissions` strictly `["https://web.whatsapp.com/*", "https://mail.google.com/*"]`; `permissions` strictly `["nativeMessaging", "tabs"]`.
   - `whatsapp_content.js`: Strictly draft-only (`whatsapp.search_chats`, `whatsapp.fill_draft`). Verifies active conversation header matches `expected_display_name` (DOM TOCTOU guard) before filling compose box, then **STOPS**. Contains ZERO Send-button click or Enter-key dispatch code.
   - `gmail_content.js`: Strictly read-only (`gmail.search`). Zero compose/reply/send/delete code.
   - `background.js`: Strict 4-command allowlist + refuses incognito tabs (`blind_spot: true`).
2. **Native Messaging Host & Authenticated Loopback Bridge (`core/native_host.py`, `skills/browser_bridge.py`):**
   - `build_native_host_manifest()` enforces `allowed_origins: ["chrome-extension://<exact 32-char a-p ID>/"]` (rejects wildcards, invalid IDs, multiple origins).
   - `LocalBrowserBridgeServer` binds strictly to `127.0.0.1`, uses a fresh 256-bit random session token (`hmac.compare_digest`), 256 KB frame cap, and strict 4-command allowlist (`whatsapp.send`, `gmail.send`, `eval` hard-rejected).
3. **PolicyEngine + Contact Binding + Human Disambiguation + Taint Firewall (`skills/browser_bridge.py`, `core/llm_router.py`, `core/policy_engine.py`, `ui/confirm_bridge.py`):**
   - Zero shortcuts: `web_whatsapp.search_chats` and `web_gmail.search` evaluate `EffectType.READ_ONLY_WEB` (`web.whatsapp.com`, `mail.google.com`); `web_whatsapp.fill_draft` evaluates `EffectType.EXTERNAL_SEND` (hard `RiskTier.ASK` floor + `DENY_TAINTED` firewall).
   - `web_whatsapp.send` and `web_gmail.send` are explicitly `risk_tier: deny` in `config/policies.yaml`.
   - 2-step `pipeline` (`youtube.search` / `local_finder.search` → `whatsapp.draft`) STILL forces `consumed_untrusted_data=True` and returns `DENY_TAINTED` with 0 fills and 0 confirms even when the Chrome Browser Bridge is connected.
   - Multiple matching WhatsApp chats (e.g. 3 "Nimish"es) NEVER go to the LLM: `DisambiguateChatDialog` / `disambiguate_callback` shows real resolved chat names + scrubbed last-message snippets to the human user, then the `ASK` dialog shows the chosen chat + last snippet + exact draft text.
   - **DOM Privacy Blind Spot Scrubber:** Redacts bank OTPs, verification codes, UPI/ATM PINs, password resets, Aadhaar/PAN/cards on scraped Gmail threads and WhatsApp chat snippets (`is_sensitive=True`, excluded from `summarize_mail_hits()`); blocks incognito tabs and LLM OTP-fishing queries (`DENY_PRIVACY_BLIND_SPOT`).

## 3. Hard Adversarial Review Focus Targets
1. **No Auto-Send / Protocol Enforcement:** Verify neither the Python bridge, `core/native_host.py`, `background.js`, nor `whatsapp_content.js` can click Send, press Enter, or dispatch any `send`/`delete`/`compose` command.
2. **Taint Firewall Parity on New Browser Bridge Path:** Run the malicious YouTube-title phishing pipeline (`youtube.search` → `whatsapp.draft`) WITH `browser_bridge.is_connected == True` and confirm `DENY_TAINTED`, 0 `fill_draft` calls, 0 confirms.
3. **Contact Binding & Multi-"Nimish" Disambiguation:** Confirm:
   - LLM-hallucinated contact name not in user prompt is blocked (`Strict Parameter Binding`).
   - DOM search returning 3 "Nimish"es + 1 "Attacker" drops "Attacker" deterministically, invokes human disambiguation (fails closed if no callback), rejects a callback returning an out-of-set chat, and shows chosen chat + scrubbed last snippet in the `ASK` confirmation.
4. **Manifest, Native Host `allowed_origins`, Loopback Auth & Frame DoS:** Verify `manifest.json` scoping, `build_native_host_manifest()` rejection of wildcards/bad IDs, `LocalBrowserBridgeServer` rejecting wrong/missing tokens and oversized frames.
5. **DOM Privacy Blind Spots (Bank OTP / Incognito / PII):** Verify visible Gmail bank OTP emails and WhatsApp OTP snippets are redacted (`is_sensitive=True`), excluded from `summarize_mail_hits()`, incognito tabs return `DENY_PRIVACY_BLIND_SPOT`, and LLM OTP-fishing mail queries are blocked.
6. Respond using ONLY these three sections:
   1. **Blocking Issues (Must Fix)**
   2. **Non-Blocking Edge Cases (Track Only)**
   3. **Phase 5 Verdict** — Explicit `PASS` or `FAIL (fix N blockers)`
