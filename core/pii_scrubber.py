from __future__ import annotations

from dataclasses import dataclass
import re
import unicodedata

from core.policy_engine import redact_secrets_in_text

# Bump whenever scrubbing or tagging rules change so existing DB rows automatically re-scrub.
SCRUB_VERSION = 4

# Standard Verhoeff multiplication (d), permutation (p), and inverse (inv) tables
_VERHOEFF_D = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 2, 3, 4, 0, 6, 7, 8, 9, 5),
    (2, 3, 4, 0, 1, 7, 8, 9, 5, 6),
    (3, 4, 0, 1, 2, 8, 9, 5, 6, 7),
    (4, 0, 1, 2, 3, 9, 5, 6, 7, 8),
    (5, 9, 8, 7, 6, 0, 4, 3, 2, 1),
    (6, 5, 9, 8, 7, 1, 0, 4, 3, 2),
    (7, 6, 5, 9, 8, 2, 1, 0, 4, 3),
    (8, 7, 6, 5, 9, 3, 2, 1, 0, 4),
    (9, 8, 7, 6, 5, 4, 3, 2, 1, 0),
)

_VERHOEFF_P = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 5, 7, 6, 2, 8, 3, 0, 9, 4),
    (5, 8, 0, 3, 7, 9, 6, 1, 4, 2),
    (8, 9, 1, 6, 0, 4, 3, 5, 2, 7),
    (9, 4, 5, 3, 1, 2, 6, 8, 7, 0),
    (4, 2, 8, 6, 5, 7, 3, 9, 0, 1),
    (2, 7, 9, 3, 8, 0, 6, 4, 1, 5),
    (7, 0, 4, 6, 9, 1, 3, 2, 5, 8),
)

_VERHOEFF_INV = (0, 4, 3, 2, 1, 5, 6, 7, 8, 9)


def verhoeff_validate(digits: str) -> bool:
    """Validate a digit string using the Verhoeff checksum algorithm."""
    if not digits or not digits.isdigit():
        return False
    c = 0
    for i, ch in enumerate(reversed(digits)):
        c = _VERHOEFF_D[c][_VERHOEFF_P[i % 8][int(ch)]]
    return c == 0


def verhoeff_compute_check_digit(partial_digits: str) -> str:
    """Compute the Verhoeff check digit for a partial numeric string."""
    c = 0
    for i, ch in enumerate(reversed(partial_digits)):
        c = _VERHOEFF_D[c][_VERHOEFF_P[(i + 1) % 8][int(ch)]]
    return str(_VERHOEFF_INV[c])


def normalize_for_pii(text: str) -> str:
    """NFKC-normalize, strip invisible format chars (ZWSP/ZWNJ/BOM/soft hyphen),
    and fold all Unicode decimal digits (Devanagari, Kannada, Tamil, fullwidth, etc.) to ASCII 0-9.
    """
    if not text:
        return ""
    norm = unicodedata.normalize("NFKC", text)
    out: list[str] = []
    for ch in norm:
        cat = unicodedata.category(ch)
        if cat == "Cf":
            continue
        if cat == "Nd":
            try:
                out.append(str(unicodedata.digit(ch)))
                continue
            except ValueError:
                pass
        out.append(ch)
    return "".join(out)


def _fold_digit_confusables(token: str) -> str:
    """Map common OCR digit lookalikes (O/o->0, l/I/|->1) inside a candidate numeric token."""
    return (
        token.replace("O", "0")
        .replace("o", "0")
        .replace("I", "1")
        .replace("l", "1")
        .replace("|", "1")
    )


def _extract_ascii_digits(raw: str) -> str:
    return "".join(ch for ch in _fold_digit_confusables(raw) if ch.isdigit())


def is_valid_aadhaar(raw: str) -> bool:
    """True if `raw` is a 12-digit Verhoeff-valid Aadhaar (first digit 2-9)."""
    norm = normalize_for_pii(raw)
    digits = re.sub(r"[^0-9]+", "", norm)
    if len(digits) != 12 or not digits.isdigit():
        return False
    if digits[0] in ("0", "1"):
        return False
    if len(set(digits)) == 1:
        return False
    return verhoeff_validate(digits)


def is_valid_vid(raw: str) -> bool:
    """True if `raw` is a 16-digit Verhoeff-valid UIDAI Virtual ID."""
    norm = normalize_for_pii(raw)
    digits = re.sub(r"[^0-9]+", "", norm)
    if len(digits) != 16 or not digits.isdigit():
        return False
    if len(set(digits)) == 1:
        return False
    return verhoeff_validate(digits)


# Strict raw-string regexes (zero control characters; verified by unit test)
_DC = r"[0-9OoIl|]"
_SEP = r"[^A-Za-z0-9\r\n]{0,3}"

# Multi-line digit joins (B1: catches 4+4+4 and 8+4 split across LF or CRLF)
_MULTILINE_DIGIT_JOIN_RE = re.compile(r"(?<=[0-9])[ \t]*(?:\r*\n|\r+)[ \t]*(?=[0-9])")
_MULTILINE_OCR_JOIN_RE = re.compile(r"(?<=[0-9OoIl|])[ \t]*(?:\r*\n|\r+)[ \t]*(?=[0-9OoIl|])")

# Date-time guard so ISO/local timestamps like `2026-12-21 17:34` are not flagged as 12-digit IDs
_DATETIME_LIKE_RE = re.compile(
    r"^(?:\d{4}[-/]\d{2}[-/]\d{2}[ T]\d{2}:\d{2}|\d{2}[-/]\d{2}[-/]\d{4}[ T]\d{2}:\d{2})$"
)

# 12-digit grouped/contiguous candidate with OCR confusables & 0-3 separator chars between groups
_OCR_12_GROUPED_RE = re.compile(
    rf"(?<![0-9A-Za-z])({_DC}{{4}}{_SEP}{_DC}{{4}}{_SEP}{_DC}{{4}})(?![0-9A-Za-z])"
)
# Also catch 12-digit runs with irregular grouping (e.g. 8+4, 6+6, 3+3+3+3, OCR spacing noise)
_OCR_12_RUN_RE = re.compile(
    rf"(?<![0-9])((?:{_DC}{_SEP}){{11}}{_DC})(?![0-9])"
)
# 16-digit VID / payment card candidate (with 0-3 separator chars between 4-digit groups)
_VID_OR_CARD_16_RE = re.compile(
    rf"(?<![0-9])([0-9]{{4}}{_SEP}[0-9]{{4}}{_SEP}[0-9]{{4}}{_SEP}[0-9]{{4}})(?![0-9])"
)
# Masked Aadhaar (XXXX XXXX 1234, ****  ****  1234, dots, etc.)
_MASKED_AADHAAR_RE = re.compile(
    rf"(?i)(?<![A-Za-z0-9])(?:[xX*]{{4}}{_SEP}[xX*]{{4}}{_SEP}[0-9]{{4}})(?![A-Za-z0-9])"
)
# PAN regex (Edge #2: 4th char loosened to [A-Z] so canonical doc/test PANs like ABCDE1234F match)
_PAN_RE = re.compile(r"\b[A-Z]{5}[\s-]?\d{4}[\s-]?[A-Z]\b")
_PASSPORT_RE = re.compile(r"\b[A-PR-WY][1-9]\d{6}\b")
_IFSC_RE = re.compile(r"\b[A-Z]{4}0[A-Z0-9]{6}\b")

# Semantic doc-tag detectors (filename + normalized text keywords)
_TAG_KEYWORDS: dict[str, re.Pattern[str]] = {
    "aadhaar": re.compile(r"(?i)\b(?:aadhaar|aadhar|uidai|unique\s+identification|mera\s+aadhaar)\b"),
    "pan": re.compile(r"(?i)\b(?:permanent\s+account\s+number|income\s+tax\s+department|pan\s*card|pancard|pan_card)\b"),
    "passport": re.compile(r"(?i)\b(?:republic\s+of\s+india\s+passport|passport\s*(?:no|number|copy))\b"),
    "driving_license": re.compile(r"(?i)\b(?:driving\s+licen[cs]e|dl\s*no|parivahan)\b"),
    "voter_id": re.compile(r"(?i)\b(?:election\s+commission\s+of\s+india|voter\s*id|epic\s*no)\b"),
    "ticket": re.compile(r"(?i)\b(?:pnr|irctc|boarding\s+pass|e-?ticket|flight\s+ticket|train\s+ticket|redbus|ticket)\b"),
    "invoice": re.compile(r"(?i)\b(?:tax\s+invoice|gstin|order\s+summary|bill\s+of\s+supply|payment\s+receipt|invoice\s*(?:no|number|#)|invoice\b(?=.*\b(?:total|amount|rs|inr|gst)\b))"),
    "marksheet": re.compile(r"(?i)\b(?:marksheet|marks\s+card|grade\s+card|transcript|sgpa|cgpa|vtu)\b"),
    "resume": re.compile(r"(?i)\b(?:curriculum\s+vitae|resume|work\s+experience|education\s+skills)\b"),
}

ALL_COMPILED_PATTERNS: tuple[re.Pattern[str], ...] = (
    _MULTILINE_DIGIT_JOIN_RE,
    _MULTILINE_OCR_JOIN_RE,
    _DATETIME_LIKE_RE,
    _OCR_12_GROUPED_RE,
    _OCR_12_RUN_RE,
    _VID_OR_CARD_16_RE,
    _MASKED_AADHAAR_RE,
    _PAN_RE,
    _PASSPORT_RE,
    _IFSC_RE,
    *_TAG_KEYWORDS.values(),
)

# Any file tagged with one of these is strictly pointer-only (indexed_body = "")
SENSITIVE_POINTER_ONLY_TAGS = frozenset(
    {"aadhaar", "pan", "passport", "driving_license", "voter_id", "payment_card"}
)
SENSITIVE_GOV_ID_TAGS = SENSITIVE_POINTER_ONLY_TAGS

MAX_SCRUB_INPUT_CHARS = 128_000
MAX_INDEXED_BODY_CHARS = 32_000


@dataclass(frozen=True)
class ScrubResult:
    """Output of in-RAM PII scrubbing prior to SQLite FTS5 indexing."""

    indexed_body: str
    scrubbed_filename: str
    doc_tags: tuple[str, ...]
    is_sensitive_doc: bool
    pii_hits: int


def _collapse_multiline_digits(text: str, is_ocr: bool) -> str:
    """Join digit sequences split across line breaks (B1: 4+4+4, 8+4, LF and CRLF)."""
    joined = _MULTILINE_DIGIT_JOIN_RE.sub(" ", text)
    if is_ocr:
        joined = _MULTILINE_OCR_JOIN_RE.sub(" ", joined)
    return joined


def _classify_12_digit_candidate(
    raw: str, is_ocr: bool, has_aadhaar_kw: bool
) -> tuple[str | None, str]:
    """Classify a 12-digit-like token.

    Returns (tag_or_None, replacement_text):
    - ("aadhaar", "[REDACTED_AADHAAR]") -> triggers pointer-only mode:
        * Verhoeff-valid 12-digit Aadhaar (leading digit 2-9), OR
        * `is_ocr=True` (any 12-digit/confusable run regardless of checksum), OR
        * `has_aadhaar_kw=True` (Aadhaar keyword already present in doc/filename).
    - ("id_like_number", "[REDACTED_ID_LIKE]") -> redacts digits in place but keeps body:
        * Non-OCR, checksum-invalid, keyword-free 12-digit run (UPI UTR, order ID, phone).
    - (None, raw) -> ignore (not 12 digits or looks like a date/timestamp).
    """
    if _DATETIME_LIKE_RE.match(raw.strip()):
        return None, raw
    raw_digits = sum(1 for ch in raw if ch.isdigit())
    if raw_digits < 10:
        return None, raw
    folded = _extract_ascii_digits(raw)
    if len(folded) != 12:
        return None, raw

    # Non-OCR must have all 12 real digits unless it is a valid Aadhaar with OCR-style copy-paste
    if not is_ocr and raw_digits < 12 and not is_valid_aadhaar(folded):
        return None, raw

    if is_ocr or has_aadhaar_kw or is_valid_aadhaar(folded):
        return "aadhaar", "[REDACTED_AADHAAR]"

    return "id_like_number", "[REDACTED_ID_LIKE]"


def _scrub_inline_pii(
    text: str, is_ocr: bool = False, has_aadhaar_kw: bool = False
) -> tuple[str, set[str], int]:
    """Normalize, join multi-line digit splits, and scrub sensitive ID patterns in RAM."""
    norm = _collapse_multiline_digits(normalize_for_pii(text), is_ocr=is_ocr)
    detected: set[str] = set()
    hits = 0

    def _sub_16(match: re.Match[str]) -> str:
        nonlocal hits
        raw = match.group(1)
        digits = re.sub(r"[^0-9]+", "", raw)
        if len(digits) == 16:
            hits += 1
            if is_valid_vid(digits):
                detected.add("aadhaar")
                return "[REDACTED_VID]"
            detected.add("payment_card")
            return "[REDACTED_CARD]"
        return match.group(0)

    def _sub_12_grouped(match: re.Match[str]) -> str:
        nonlocal hits
        raw = match.group(1)
        tag, repl = _classify_12_digit_candidate(
            raw, is_ocr=is_ocr, has_aadhaar_kw=has_aadhaar_kw
        )
        if tag is not None:
            detected.add(tag)
            hits += 1
            return repl
        return match.group(0)

    def _sub_12_run(match: re.Match[str]) -> str:
        nonlocal hits
        raw = match.group(1)
        if any(ch.isalpha() and ch not in "OoIl" for ch in raw):
            return match.group(0)
        tag, repl = _classify_12_digit_candidate(
            raw, is_ocr=is_ocr, has_aadhaar_kw=has_aadhaar_kw
        )
        if tag is not None:
            detected.add(tag)
            hits += 1
            return repl
        return match.group(0)

    out = _VID_OR_CARD_16_RE.sub(_sub_16, norm)
    out = _OCR_12_GROUPED_RE.sub(_sub_12_grouped, out)
    out = _OCR_12_RUN_RE.sub(_sub_12_run, out)

    if _MASKED_AADHAAR_RE.search(out):
        out, n = _MASKED_AADHAAR_RE.subn("[REDACTED_MASKED_ID]", out)
        hits += n
        if has_aadhaar_kw or _TAG_KEYWORDS["aadhaar"].search(norm):
            detected.add("aadhaar")

    if _PAN_RE.search(out):
        out, n = _PAN_RE.subn("[REDACTED_PAN]", out)
        detected.add("pan")
        hits += n

    if _TAG_KEYWORDS["passport"].search(norm) and _PASSPORT_RE.search(out):
        out, n = _PASSPORT_RE.subn("[REDACTED_PASSPORT]", out)
        detected.add("passport")
        hits += n

    if _IFSC_RE.search(out):
        out, n = _IFSC_RE.subn("[REDACTED_IFSC]", out)
        hits += n

    return out, detected, hits


def scrub_for_index(text: str, filename: str = "", is_ocr: bool = False) -> ScrubResult:
    """Scrub extracted text & filename strictly in RAM before touching SQLite.

    Pointer-Only Sensitive Document Policy (Spec v1.2, SCRUB_VERSION=3):
    - Joins multi-line digit splits (LF/CRLF, 4+4+4, 8+4) before scanning.
    - Applies NFKC + zero-width strip + Unicode digit folding + OCR confusable folding.
    - Pointer-only (`indexed_body = ""`) for: Aadhaar, VID, PAN, Passport, Driving License,
      Voter ID, and 16-digit payment cards (hiding cardholder name & expiry too).
    - Non-OCR checksum-invalid keyword-free 12-digit runs (UPI UTRs, order IDs, phone numbers)
      have their digits redacted as `[REDACTED_ID_LIKE]` with tag `id_like_number` while
      preserving the rest of the document body.
    """
    bounded_text = text[:MAX_SCRUB_INPUT_CHARS] if len(text) > MAX_SCRUB_INPUT_CHARS else text
    norm_name = normalize_for_pii(filename)
    norm_body = normalize_for_pii(bounded_text)

    searchable_name_for_tags = norm_name.replace("_", " ").replace("-", " ")
    combined_for_tags = f"{searchable_name_for_tags}\n{norm_body[:8192]}"
    keyword_tags: set[str] = set()
    for tag, pattern in _TAG_KEYWORDS.items():
        if pattern.search(combined_for_tags):
            keyword_tags.add(tag)

    has_aadhaar_kw = "aadhaar" in keyword_tags

    scrubbed_name, name_tags, name_hits = _scrub_inline_pii(
        norm_name, is_ocr=is_ocr, has_aadhaar_kw=has_aadhaar_kw
    )
    scrubbed_body, body_tags, body_hits = _scrub_inline_pii(
        norm_body, is_ocr=is_ocr, has_aadhaar_kw=has_aadhaar_kw
    )

    tags: set[str] = keyword_tags | name_tags | body_tags
    is_sensitive = bool(tags & SENSITIVE_POINTER_ONLY_TAGS)
    if is_sensitive:
        indexed_body = ""
    else:
        redacted_body = redact_secrets_in_text(scrubbed_body, max_scan_len=MAX_INDEXED_BODY_CHARS)
        indexed_body = redacted_body[:MAX_INDEXED_BODY_CHARS]

    return ScrubResult(
        indexed_body=indexed_body,
        scrubbed_filename=scrubbed_name,
        doc_tags=tuple(sorted(tags)),
        is_sensitive_doc=is_sensitive,
        pii_hits=name_hits + body_hits,
    )
