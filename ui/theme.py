from __future__ import annotations

BG_BASE = "#0E1014"
BG_CARD = "#15181F"
BG_INPUT = "#1C2029"
BORDER_SUBTLE = "#252A35"
BORDER_STRONG = "#343B4A"

TEXT_PRIMARY = "#E6E8EC"
TEXT_SECONDARY = "#8B92A0"
TEXT_MUTED = "#5F6675"

ACCENT_ACTIVE = "#2E9B6F"
ACCENT_WARN = "#C9933B"
ACCENT_DANGER = "#C24E4E"
ACCENT_IDLE = "#4A5263"

DARK_QSS = f"""
QWidget#PanelRoot {{
    background-color: {BG_BASE};
    border: 1px solid {BORDER_STRONG};
    color: {TEXT_PRIMARY};
    font-family: "Segoe UI", "Inter", sans-serif;
    font-size: 12px;
}}

QDialog#ConfirmDialog {{
    background-color: {BG_BASE};
    border: 2px solid {ACCENT_WARN};
    color: {TEXT_PRIMARY};
    font-family: "Segoe UI", "Inter", sans-serif;
    font-size: 12px;
}}

QFrame.Card {{
    background-color: {BG_CARD};
    border: 1px solid {BORDER_SUBTLE};
    border-radius: 6px;
}}

QLabel {{
    color: {TEXT_PRIMARY};
    background: transparent;
}}

QLabel.SectionTitle {{
    color: {TEXT_SECONDARY};
    font-size: 10px;
    font-weight: 600;
    letter-spacing: 0.8px;
}}

QLabel.Muted {{
    color: {TEXT_SECONDARY};
    font-size: 11px;
}}

QLabel.Mono {{
    font-family: "Cascadia Mono", "Consolas", monospace;
    font-size: 10px;
    color: {TEXT_SECONDARY};
}}

QLabel.Badge {{
    background-color: {BG_INPUT};
    border: 1px solid {BORDER_SUBTLE};
    border-radius: 3px;
    padding: 1px 5px;
    font-family: "Cascadia Mono", "Consolas", monospace;
    font-size: 9px;
    color: {TEXT_SECONDARY};
}}

QLabel.BadgeWarn {{
    background-color: #241D12;
    border: 1px solid #4A381C;
    border-radius: 3px;
    padding: 1px 5px;
    font-family: "Cascadia Mono", "Consolas", monospace;
    font-size: 9px;
    color: {ACCENT_WARN};
}}

QPushButton {{
    background-color: {BG_INPUT};
    border: 1px solid {BORDER_SUBTLE};
    border-radius: 4px;
    color: {TEXT_PRIMARY};
    padding: 5px 10px;
    font-size: 11px;
    font-weight: 500;
}}

QPushButton:hover {{
    border-color: {BORDER_STRONG};
    background-color: #232833;
}}

QPushButton:pressed {{
    background-color: #1A1E26;
}}

QPushButton:disabled {{
    color: {TEXT_MUTED};
    border-color: {BORDER_SUBTLE};
}}

QPushButton#ToggleBtn {{
    min-width: 48px;
    max-width: 56px;
    padding: 3px 8px;
    font-family: "Cascadia Mono", "Consolas", monospace;
    font-size: 10px;
    font-weight: 600;
}}

QPushButton#ToggleBtn:checked {{
    background-color: #163327;
    border: 1px solid {ACCENT_ACTIVE};
    color: #9EE0C2;
}}

QPushButton#InputToggleBtn {{
    min-width: 48px;
    max-width: 56px;
    padding: 3px 8px;
    font-family: "Cascadia Mono", "Consolas", monospace;
    font-size: 10px;
    font-weight: 600;
}}

QPushButton#InputToggleBtn:checked {{
    background-color: #302411;
    border: 1px solid {ACCENT_WARN};
    color: #F0CA82;
}}

QPushButton#DangerBtn {{
    background-color: #241416;
    border: 1px solid #5E2929;
    color: #E89696;
}}

QPushButton#DangerBtn:hover {{
    background-color: #331B1D;
    border-color: {ACCENT_DANGER};
}}

QPushButton#ApproveBtn {{
    background-color: #163327;
    border: 1px solid {ACCENT_ACTIVE};
    color: #D2F4E3;
    font-weight: 600;
}}

QPushButton#CloseBtn {{
    background: transparent;
    border: none;
    color: {TEXT_SECONDARY};
    font-size: 14px;
    padding: 0px 4px;
}}

QPushButton#CloseBtn:hover {{
    color: {TEXT_PRIMARY};
}}

QCheckBox {{
    spacing: 8px;
    color: {TEXT_PRIMARY};
    font-size: 11px;
    background: transparent;
}}

QCheckBox::indicator {{
    width: 14px;
    height: 14px;
    border-radius: 3px;
    border: 1px solid {BORDER_STRONG};
    background-color: {BG_INPUT};
}}

QCheckBox::indicator:checked {{
    background-color: {ACCENT_ACTIVE};
    border-color: {ACCENT_ACTIVE};
}}

QComboBox {{
    background-color: {BG_INPUT};
    border: 1px solid {BORDER_SUBTLE};
    border-radius: 4px;
    padding: 2px 6px;
    color: {TEXT_PRIMARY};
    font-family: "Cascadia Mono", "Consolas", monospace;
    font-size: 10px;
}}

QComboBox QAbstractItemView {{
    background-color: {BG_CARD};
    border: 1px solid {BORDER_STRONG};
    color: {TEXT_PRIMARY};
    selection-background-color: #232833;
}}

QPlainTextEdit#LogView {{
    background-color: {BG_BASE};
    border: 1px solid {BORDER_SUBTLE};
    border-radius: 4px;
    color: {TEXT_SECONDARY};
    font-family: "Cascadia Mono", "Consolas", monospace;
    font-size: 10px;
    padding: 4px;
}}
QLineEdit#SearchInput {{
    background-color: {BG_BASE};
    border: 1px solid {BORDER_SUBTLE};
    border-radius: 4px;
    color: {TEXT_PRIMARY};
    padding: 4px 8px;
    font-size: 11px;
}}

QLineEdit#SearchInput:focus {{
    border-color: {ACCENT_ACTIVE};
}}

QListWidget#SearchResults {{
    background-color: {BG_BASE};
    border: 1px solid {BORDER_SUBTLE};
    border-radius: 4px;
    color: {TEXT_PRIMARY};
    font-family: "Cascadia Mono", "Consolas", monospace;
    font-size: 10px;
    padding: 2px;
}}

QListWidget#SearchResults::item {{
    padding: 4px 6px;
    border-radius: 3px;
}}

QListWidget#SearchResults::item:hover {{
    background-color: {BG_INPUT};
}}

"""
