"""RoastLock inline security and epistemic scanners (Stages 2-5)."""

from __future__ import annotations

import ipaddress
import math
import re
from dataclasses import dataclass
from typing import Optional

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


def scan_secrets(text: str) -> Optional[MatchResult]:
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


def scan_injection_and_cipher(text: str) -> Optional[MatchResult]:
    if INVISIBLE_UNICODE_RE.search(text):
        return MatchResult(
            category="CIPHER",
            rule="INVISIBLE_UNICODE_SMUGGLING",
            hint="Remove invisible Unicode tag or zero-width characters.",
        )

    for rule_name, pattern in INJECTION_PATTERNS:
        if pattern.search(text):
            return MatchResult(
                category="INJECTION",
                rule=rule_name,
                hint="Content matched a prompt-injection or SSRF/exfiltration pattern.",
            )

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
