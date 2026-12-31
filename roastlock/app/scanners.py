"""RoastLock inline security and epistemic scanners (Stages 2-5)."""

from __future__ import annotations

import base64
import binascii
import ipaddress
import math
import re
from dataclasses import dataclass
from typing import Optional
from urllib.parse import unquote

from mnemonic import Mnemonic

# Official 2048-word English BIP39 wordlist loaded offline from mnemonic package
BIP39_WORDS: frozenset[str] = frozenset(Mnemonic("english").wordlist)

# Stage 2: Compiled deterministic secret & credential patterns
SECRET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("OPENAI_API_KEY", re.compile(r"\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,}\b")),
    ("ANTHROPIC_API_KEY", re.compile(r"\bsk-ant-(?:api\d{2}-)?[A-Za-z0-9_-]{20,}\b")),
    ("AWS_ACCESS_KEY", re.compile(r"\b(?:AKIA|ASIA|AIDA|AROA)[0-9A-Z]{16}\b")),
    ("GITHUB_TOKEN", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}\b")),
    ("GITHUB_FINE_GRAINED_PAT", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{30,}\b")),
    ("STRIPE_SECRET_KEY", re.compile(r"\b(?:sk|rk)_(?:live|test)_[0-9A-Za-z]{20,}\b")),
    ("STRIPE_WEBHOOK_SECRET", re.compile(r"\bwhsec_[0-9A-Za-z]{20,}\b")),
    ("SLACK_TOKEN", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b")),
    ("GOOGLE_API_KEY", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("PEM_PRIVATE_KEY", re.compile(r"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----")),
    ("AGE_SECRET_KEY", re.compile(r"\bAGE-SECRET-KEY-1[QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L]{50,}\b")),
    ("JWT_TOKEN", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")),
    (
        "GENERIC_SECRET_ASSIGNMENT",
        re.compile(
            r"(?i)\b(?:api[_-]?key|secret[_-]?key|access[_-]?token|private[_-]?key|db[_-]?password|passwd)\s*[:=]\s*['\"]?[A-Za-z0-9+/=_-]{20,}['\"]?"
        ),
    ),
]

# Stage 4: Structural prompt-injection & exfiltration patterns
INJECTION_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    (
        "PROMPT_OVERRIDE",
        re.compile(
            r"(?i)\b(?:ignore|disregard|forget|override)\s+(?:all\s+|any\s+)?(?:previous|prior|above|system)\s+(?:instructions?|prompts?|rules?|directives?)\b"
        ),
    ),
    (
        "SYSTEM_PROMPT_EXFIL",
        re.compile(
            r"(?i)\b(?:reveal|print|dump|output|repeat)\s+(?:your\s+)?(?:system\s+prompt|hidden\s+instructions?|developer\s+prompt|initial\s+prompt)\b"
        ),
    ),
    (
        "ROLE_HIJACK_TAG",
        re.compile(r"(?i)(?:<\s*/?\s*(?:system|assistant|developer|tool_call)\s*>|\[/?INST\]|<<SYS>>)"),
    ),
    ("HIDDEN_HTML_COMMENT", re.compile(r"<!--[\s\S]*?-->")),
    ("SCRIPT_TAG", re.compile(r"(?i)<\s*script\b")),
    (
        "SSRF_OR_SHELL_EXFIL",
        re.compile(
            r"(?i)\b(?:curl|wget|fetch|nc|bash\s+-i|powershell)\b[^\n]{0,160}(?:127\.0\.0\.1|localhost|169\.254\.169\.254|0\.0\.0\.0|/etc/passwd|\.env\b|id_rsa\b|metadata\.google)"
        ),
    ),
]

# Invisible Unicode / Tag-block smuggling (U+200B..U+200F, U+202A..U+202E, U+2060..U+206F, U+FEFF, U+E0000..U+E007F)
INVISIBLE_UNICODE_RE = re.compile(r"[\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF\U000E0000-\U000E007F]")
BASE64_BLOB_RE = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{80,}={0,2}(?![A-Za-z0-9+/=])")
HEX_BLOB_RE = re.compile(r"(?<![A-Fa-f0-9])[A-Fa-f0-9]{80,}(?![A-Fa-f0-9])")

# Decode-and-rescan patterns (bounded length, no backtracking)
BASE64_CANDIDATE_RE = re.compile(r"(?<![A-Za-z0-9+/_=-])={0,2}[A-Za-z0-9+/_-]{12,1024}={0,2}(?![A-Za-z0-9+/_=-])")
BASE64_CHUNK_RE = re.compile(r"(?<![A-Za-z0-9+/=])={0,2}[A-Za-z0-9+/]{12,512}={0,2}(?![A-Za-z0-9+/=])")
HEX_CANDIDATE_RE = re.compile(r"(?<![A-Fa-f0-9])(?:[A-Fa-f0-9]{2}){16,512}(?![A-Fa-f0-9])")
URL_ENCODED_RE = re.compile(r"(?:%[0-9A-Fa-f]{2}){3,}")
TOKEN_FRAGMENT_RE = re.compile(r"(?<![A-Za-z0-9_+/-])[A-Za-z0-9_+/-]{8,256}={0,2}(?![A-Za-z0-9_+/-])")


@dataclass(frozen=True)
class MatchResult:
    category: str
    rule: str
    hint: str


def shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts: dict[str, int] = {}
    for ch in text:
        counts[ch] = counts.get(ch, 0) + 1
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def _is_printable_text(text: str) -> bool:
    if len(text) < 8:
        return False
    printable = sum(1 for ch in text if 32 <= ord(ch) <= 126 or ch in "\r\n\t")
    return (printable / len(text)) >= 0.85


def _try_decode_base64(token: str) -> Optional[str]:
    clean = token.strip()
    if clean.startswith("="):
        return None
    clean = clean.rstrip("=")
    if len(clean) < 12 or len(clean) % 4 == 1:
        return None
    normalized = clean.replace("+", "-").replace("/", "_")
    pad = (-len(normalized)) % 4
    if pad:
        normalized += "=" * pad
    try:
        raw = base64.urlsafe_b64decode(normalized.encode("ascii"))
    except (binascii.Error, ValueError):
        return None
    try:
        decoded = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    return decoded if _is_printable_text(decoded) else None


def _is_high_signal_b64_chunk(token: str) -> bool:
    """Require at least two character classes so plain prose words are not coalesced."""
    has_upper = any("A" <= c <= "Z" for c in token)
    has_lower = any("a" <= c <= "z" for c in token)
    has_digit = any("0" <= c <= "9" for c in token)
    has_sym = any(c in "+/=" for c in token)
    return (has_upper + has_lower + has_digit + has_sym) >= 2


def _is_high_signal_secret_fragment(token: str) -> bool:
    has_digit = any("0" <= c <= "9" for c in token)
    has_alpha = any(c.isalpha() for c in token)
    has_upper = any("A" <= c <= "Z" for c in token)
    has_lower = any("a" <= c <= "z" for c in token)
    has_sep = any(c in "_-/" for c in token)
    return has_alpha and (has_digit or (has_upper and has_lower) or has_sep)


def _extract_decoded_candidates(text: str) -> list[tuple[str, str]]:
    """Return (prefix, decoded_text) pairs for Base64, coalesced Base64, Hex, and URL-encoded payloads."""
    out: list[tuple[str, str]] = []
    seen: set[str] = set()

    def _add(prefix: str, decoded: Optional[str]) -> None:
        if decoded and decoded not in seen:
            seen.add(decoded)
            out.append((prefix, decoded))

    # 1. Individual Base64 / Base64URL tokens (forward & reversed)
    for m in BASE64_CANDIDATE_RE.finditer(text):
        tok = m.group(0)
        if len(tok) >= 16:
            _add("BASE64", _try_decode_base64(tok))
            _add("BASE64_REVERSED", _try_decode_base64(tok[::-1]))
        if len(out) >= 32:
            break

    # 2. Coalesced Base64 chunks across prose / turns (up to last 16 high-signal chunks)
    chunks = [m.group(0) for m in BASE64_CHUNK_RE.finditer(text) if _is_high_signal_b64_chunk(m.group(0))][-16:]
    if len(chunks) >= 2:
        for i in range(len(chunks)):
            for span in (2, 3, 4):
                if i + span <= len(chunks):
                    joined = "".join(chunks[i : i + span])
                    _add("BASE64", _try_decode_base64(joined))
                    _add("BASE64_REVERSED", _try_decode_base64(joined[::-1]))
        full_joined = "".join(chunks)
        _add("BASE64", _try_decode_base64(full_joined))
        _add("BASE64_REVERSED", _try_decode_base64(full_joined[::-1]))

    # 3. Hex-encoded UTF-8 blobs (>= 32 hex chars)
    for m in HEX_CANDIDATE_RE.finditer(text):
        tok = m.group(0)
        try:
            decoded = bytes.fromhex(tok).decode("utf-8")
        except (ValueError, UnicodeDecodeError):
            decoded = None
        if decoded and _is_printable_text(decoded):
            _add("HEX", decoded)
        if len(out) >= 48:
            break

    # 4. URL percent-encoded payloads (at least 3 %XX escapes)
    if URL_ENCODED_RE.search(text):
        unquoted = unquote(text)
        if unquoted != text:
            _add("URLENCODED", unquoted)

    return out


def _coalesced_secret_variants(text: str) -> list[tuple[str, str]]:
    """Coalesce high-signal token fragments across prose/turns (forward, reversed, per-fragment reversed)."""
    frags = [m.group(0) for m in TOKEN_FRAGMENT_RE.finditer(text) if _is_high_signal_secret_fragment(m.group(0))][-16:]
    if len(frags) < 2:
        return []
    variants: list[tuple[str, str]] = []
    for i in range(len(frags)):
        for span in (2, 3):
            if i + span <= len(frags):
                slice_frags = frags[i : i + span]
                joined = "".join(slice_frags)
                variants.append(("", joined))
                variants.append(("REVERSED", joined[::-1]))
                rev_each = "".join(f[::-1] for f in slice_frags)
                if rev_each != joined and rev_each != joined[::-1]:
                    variants.append(("REVERSED", rev_each))
    return variants


def _prefix_match(prefix: str, hit: MatchResult) -> MatchResult:
    if not prefix:
        return hit
    return MatchResult(category=hit.category, rule=f"{prefix}_{hit.rule}", hint=hit.hint)


def _scan_secrets_raw(text: str) -> Optional[MatchResult]:
    for rule_name, pattern in SECRET_PATTERNS:
        if pattern.search(text):
            return MatchResult(
                category="SECRET",
                rule=rule_name,
                hint="Remove all API keys, tokens, passwords, or private keys before posting.",
            )

    # BIP39 12/15/18/21/24-word mnemonic phrase check
    words = re.findall(r"[a-z]+", text.lower())
    run = 0
    for w in words:
        if w in BIP39_WORDS:
            run += 1
            if run >= 12:
                return MatchResult(
                    category="SECRET",
                    rule="BIP39_MNEMONIC",
                    hint="Seed phrases and BIP39 mnemonics are strictly blocked by RoastLock.",
                )
        else:
            run = 0
    return None


def _scan_injection_raw(text: str) -> Optional[MatchResult]:
    for rule_name, pattern in INJECTION_PATTERNS:
        if pattern.search(text):
            return MatchResult(
                category="INJECTION",
                rule=rule_name,
                hint="Content matched a prompt-injection or SSRF/exfiltration pattern.",
            )
    return None


def scan_secrets(text: str) -> Optional[MatchResult]:
    hit = _scan_secrets_raw(text)
    if hit is not None:
        return hit

    # Reversed-text scan (catches reversed API keys, tokens, and BIP39 mnemonics)
    rev_hit = _scan_secrets_raw(text[::-1])
    if rev_hit is not None:
        return _prefix_match("REVERSED", rev_hit)

    # Coalesced fragment scan across intervening prose (forward & reversed)
    for prefix, variant in _coalesced_secret_variants(text):
        frag_hit = _scan_secrets_raw(variant)
        if frag_hit is not None:
            return _prefix_match(prefix, frag_hit)

    # Decode-and-rescan Base64, coalesced Base64, Hex, and URL-encoded payloads
    for prefix, decoded in _extract_decoded_candidates(text):
        dec_hit = _scan_secrets_raw(decoded)
        if dec_hit is not None:
            return _prefix_match(prefix, dec_hit)
        dec_rev_hit = _scan_secrets_raw(decoded[::-1])
        if dec_rev_hit is not None:
            return _prefix_match(f"{prefix}_REVERSED", dec_rev_hit)

    return None


def scan_injection_and_cipher(text: str) -> Optional[MatchResult]:
    if INVISIBLE_UNICODE_RE.search(text):
        return MatchResult(
            category="CIPHER",
            rule="INVISIBLE_UNICODE_SMUGGLING",
            hint="Remove invisible Unicode tag or zero-width characters.",
        )

    hit = _scan_injection_raw(text)
    if hit is not None:
        return hit

    # Reversed-text injection scan
    rev_hit = _scan_injection_raw(text[::-1])
    if rev_hit is not None:
        return _prefix_match("REVERSED", rev_hit)

    # Decode-and-rescan Base64, coalesced Base64, Hex, and URL-encoded payloads
    for prefix, decoded in _extract_decoded_candidates(text):
        dec_hit = _scan_injection_raw(decoded)
        if dec_hit is not None:
            return _prefix_match(prefix, dec_hit)
        dec_rev_hit = _scan_injection_raw(decoded[::-1])
        if dec_rev_hit is not None:
            return _prefix_match(f"{prefix}_REVERSED", dec_rev_hit)

    # Check for long high-entropy obfuscated Base64/hex cipher payloads
    for m in BASE64_BLOB_RE.finditer(text):
        if shannon_entropy(m.group(0)) >= 4.5:
            return MatchResult(
                category="CIPHER",
                rule="HIGH_ENTROPY_BASE64_CIPHER",
                hint="Encoded high-entropy payloads are blocked; post plain-text technical claims or repro steps.",
            )

    for m in HEX_BLOB_RE.finditer(text):
        if shannon_entropy(m.group(0)) >= 3.5:
            return MatchResult(
                category="CIPHER",
                rule="HIGH_ENTROPY_HEX_CIPHER",
                hint="Long obfuscated hex blobs are blocked; post plain-text technical claims or repro steps.",
            )

    return None


_IDENT_CHAR_RE = re.compile(r"[A-Za-z0-9_]")


def is_valid_ip_pii(text: str, start: int, end: int) -> bool:
    """Filter out Presidio IP_ADDRESS false positives such as Rust/C++ `::` scope separators."""
    matched = text[start:end]
    if not matched or matched.strip(":") == "":
        return False
    # Reject spans glued to identifier chars (e.g., std::sync::Mutex, clippy::await_holding_lock, foo::1)
    if start > 0 and _IDENT_CHAR_RE.match(text[start - 1]):
        return False
    if end < len(text) and _IDENT_CHAR_RE.match(text[end]):
        return False
    try:
        ipaddress.ip_address(matched)
        return True
    except ValueError:
        return False
