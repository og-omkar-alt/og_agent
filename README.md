# Local OS Agent — Phase 5 (Zero-Setup Logged-In Browser Bridge)

Local-first, deterministic-first Windows 10/11 desktop automation daemon (**Phase 5**).

## Quick Start (Windows PowerShell)

```powershell
# Activate shared .venv
..\.venv\Scripts\Activate.ps1

# Editable install
pip install -e . --no-deps

# Run full test suite
python -m pytest -v

# Optional: Zero-Setup Chrome Bridge (WhatsApp Web Draft-Only & Gmail Web Read-Only)
# 1. Load extensions\browser_bridge as an unpacked extension in chrome://extensions
# 2. Copy its 32-char Extension ID and register the native host once:
python scripts\register_native_host.py --extension-id <32_char_extension_id>

# Launch Dark-Mode Tray Panel or CLI
python -m ui.tray_app
python -m core.daemon
```
