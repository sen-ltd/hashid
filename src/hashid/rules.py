"""Declarative rule table for hash format detection.

Each rule is a pure function ``(str) -> Candidate | None``. A rule inspects the
input and either returns ``None`` (no match) or a ``Candidate`` with a score in
[0.0, 1.0]. The score is *not* a probability — it is a heuristic ranking weight
that tells the classifier which candidates to surface first when multiple
formats share the same shape (the unavoidable MD5/NTLM problem).

Scoring conventions used throughout this file:

    1.00  Fully structured match with a unique prefix (bcrypt, argon2, crypt).
          There is essentially no ambiguity — the prefix pins the algorithm.
    0.90  Structured but shares format with a sibling (SHA-256-crypt vs
          SHA-512-crypt are distinguishable only by the $5$/$6$ tag).
    0.75  Unique by length AND character class, with no known collisions at
          that length (SHA-224, SHA-384, SHA3-512 over hex).
    0.55  Unique-ish by length but with a well-known collision (MD5 and NTLM
          both fit 32 hex, SHA-1 and MySQL5 both fit 40 hex).
    0.40  Length only, multiple plausible producers (base64 variants).
    0.20  Weak match — catch-all ("looks like a hash of some kind").

Adding a new format is a three-step change: write a rule function, add it to
``RULES``, add a positive+negative test case. Nothing else in the codebase
knows about the rule list.
"""

from __future__ import annotations

import base64
import binascii
import re
from dataclasses import dataclass, field
from typing import Callable


@dataclass(frozen=True)
class Candidate:
    """A possible classification for an input string.

    Attributes:
        name: Human-readable format name (e.g. "MD5", "bcrypt").
        score: Heuristic confidence in [0.0, 1.0]. Higher = more likely.
        producer: Typical source(s) of this format.
        hashcat_mode: Hashcat ``-m`` mode number, if known, else None.
        john_format: John the Ripper format tag, if known, else None.
        notes: Short human note (collisions, caveats, etc.).
    """

    name: str
    score: float
    producer: str
    hashcat_mode: int | None = None
    john_format: str | None = None
    notes: str = ""

    @property
    def crackable(self) -> bool:
        """True if this format has a known hashcat mode — i.e. worth attacking."""
        return self.hashcat_mode is not None


# A rule function: input string -> Candidate (if matched) or None.
RuleFn = Callable[[str], Candidate | None]


@dataclass(frozen=True)
class Rule:
    """Wraps a rule function with a stable id and short description."""

    id: str
    description: str
    fn: RuleFn

    def apply(self, value: str) -> Candidate | None:
        return self.fn(value)


# ---------------------------------------------------------------------------
# Character-class helpers — cheap, pure, and reused by several rules.
# ---------------------------------------------------------------------------

_HEX_RE = re.compile(r"^[0-9a-fA-F]+$")
_BASE64_RE = re.compile(r"^[A-Za-z0-9+/]+={0,2}$")
_BASE64URL_RE = re.compile(r"^[A-Za-z0-9_\-]+={0,2}$")
_DES_CRYPT_RE = re.compile(r"^[A-Za-z0-9./]{13}$")


def is_hex(value: str) -> bool:
    return bool(_HEX_RE.match(value))


def is_base64(value: str) -> bool:
    if len(value) % 4 != 0:
        return False
    if not _BASE64_RE.match(value):
        return False
    try:
        base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError):
        return False
    return True


# ---------------------------------------------------------------------------
# Raw-hex rules
# ---------------------------------------------------------------------------
# Each raw hex digest has exactly one length. Length is a necessary condition
# but not sufficient — MD5 and NTLM both live at 32 hex and are literally
# indistinguishable without out-of-band context.


def _raw_hex_rule(
    *, name: str, length: int, score: float, producer: str,
    hashcat_mode: int | None = None, john_format: str | None = None, notes: str = "",
) -> RuleFn:
    def _rule(value: str) -> Candidate | None:
        if len(value) != length or not is_hex(value):
            return None
        return Candidate(
            name=name,
            score=score,
            producer=producer,
            hashcat_mode=hashcat_mode,
            john_format=john_format,
            notes=notes,
        )

    return _rule


# MD5 and NTLM collide at 32 hex. We emit both candidates; the classifier
# ranks MD5 slightly higher because it is, empirically, far more common in
# the wild. A --only ntlm flag lets the user pin the interpretation.
md5_rule = _raw_hex_rule(
    name="MD5",
    length=32,
    score=0.55,
    producer="md5sum, openssl dgst -md5, many legacy web apps",
    hashcat_mode=0,
    john_format="raw-md5",
    notes="Shares shape with NTLM. If this came from a Windows SAM dump, prefer NTLM.",
)

ntlm_rule = _raw_hex_rule(
    name="NTLM",
    length=32,
    score=0.50,
    producer="Windows SAM / Active Directory",
    hashcat_mode=1000,
    john_format="nt",
    notes="Shares shape with MD5. Confirm by source (SAM dump vs web app).",
)

sha1_rule = _raw_hex_rule(
    name="SHA-1",
    length=40,
    score=0.55,
    producer="sha1sum, git, legacy TLS",
    hashcat_mode=100,
    john_format="raw-sha1",
    notes="Shares shape with MySQL 5+ (which is sha1(sha1(password))).",
)

mysql5_rule = _raw_hex_rule(
    name="MySQL 5+",
    length=40,
    score=0.45,
    producer="MySQL >= 5.x PASSWORD() — shown as *<40 hex uppercase>",
    hashcat_mode=300,
    john_format="mysql-sha1",
    notes="Usually written with a leading '*'. Without the star we cannot distinguish it from raw SHA-1.",
)

sha224_rule = _raw_hex_rule(
    name="SHA-224",
    length=56,
    score=0.75,
    producer="sha224sum, openssl dgst -sha224",
    hashcat_mode=1300,
    john_format="raw-sha224",
    notes="Rare in practice; no common collisions at this length.",
)

sha256_rule = _raw_hex_rule(
    name="SHA-256",
    length=64,
    score=0.70,
    producer="sha256sum, openssl dgst -sha256, many modern web apps",
    hashcat_mode=1400,
    john_format="raw-sha256",
    notes="Shares shape with SHA3-256 and unsalted PBKDF2-HMAC-SHA256 output.",
)

sha3_256_rule = _raw_hex_rule(
    name="SHA3-256 (Keccak)",
    length=64,
    score=0.40,
    producer="openssl dgst -sha3-256, Ethereum keccak256",
    hashcat_mode=5000,  # 5000 = SHA3-256 in hashcat
    john_format="raw-keccak-256",
    notes="Indistinguishable from SHA-256 by shape alone.",
)

sha384_rule = _raw_hex_rule(
    name="SHA-384",
    length=96,
    score=0.80,
    producer="sha384sum, openssl dgst -sha384",
    hashcat_mode=10800,
    john_format="raw-sha384",
    notes="Unique length, essentially no collisions.",
)

sha512_rule = _raw_hex_rule(
    name="SHA-512",
    length=128,
    score=0.65,
    producer="sha512sum, openssl dgst -sha512",
    hashcat_mode=1700,
    john_format="raw-sha512",
    notes="Shares length with SHA3-512.",
)

sha3_512_rule = _raw_hex_rule(
    name="SHA3-512 (Keccak)",
    length=128,
    score=0.45,
    producer="openssl dgst -sha3-512",
    hashcat_mode=17600,
    john_format="raw-keccak-512",
    notes="Indistinguishable from SHA-512 by shape alone.",
)


# ---------------------------------------------------------------------------
# Structured rules — prefix-tagged formats are the easy case.
# ---------------------------------------------------------------------------

_BCRYPT_RE = re.compile(r"^\$2[abxy]\$(\d{2})\$([./A-Za-z0-9]{22})([./A-Za-z0-9]{31})$")


def bcrypt_rule(value: str) -> Candidate | None:
    """bcrypt: ``$2<variant>$<cost>$<22-char salt><31-char hash>``.

    The modular format is one of the cleanest prefix-tagged formats in use.
    The only real failure mode is malformed cost (<04 or >31) or a version we
    don't recognise. Hashes with a recognised variant but an absurd cost are
    downgraded rather than rejected — the point of this tool is to help, not
    to validate.
    """
    match = _BCRYPT_RE.match(value)
    if not match:
        return None
    cost = int(match.group(1))
    score = 1.00
    notes = f"variant={value[1:3]}, cost={cost}"
    if cost < 4 or cost > 31:
        # Technically out of spec, still report but lower score.
        score = 0.80
        notes += " (cost out of normal 4..31 range)"
    return Candidate(
        name="bcrypt",
        score=score,
        producer="OpenBSD bcrypt, Python passlib, Node bcrypt, PHP password_hash",
        hashcat_mode=3200,
        john_format="bcrypt",
        notes=notes,
    )


_ARGON2_RE = re.compile(
    r"^\$argon2(id|i|d)\$v=(\d+)\$m=(\d+),t=(\d+),p=(\d+)\$[A-Za-z0-9+/=]+\$[A-Za-z0-9+/=]+$"
)


def argon2_rule(value: str) -> Candidate | None:
    """Argon2: ``$argon2{id|i|d}$v=19$m=...,t=...,p=...$<salt>$<hash>``."""
    match = _ARGON2_RE.match(value)
    if not match:
        return None
    variant = match.group(1)
    return Candidate(
        name=f"Argon2{variant}",
        score=1.00,
        producer="libargon2, argon2-cffi, PHC reference winner",
        hashcat_mode=(
            13_000  # placeholder not used; argon2 has no unified hashcat mode
        ),
        john_format="argon2",
        notes=(
            "Modern memory-hard KDF. m=memory (KiB), t=iterations, p=parallelism. "
            "Not yet in hashcat mainline for all variants."
        ),
    )


_PBKDF2_DJANGO_RE = re.compile(
    r"^pbkdf2_(sha1|sha256|sha512)\$(\d+)\$([^$]+)\$([A-Za-z0-9+/=]+)$"
)


def pbkdf2_django_rule(value: str) -> Candidate | None:
    """Django PBKDF2: ``pbkdf2_sha256$<iter>$<salt>$<base64>``."""
    match = _PBKDF2_DJANGO_RE.match(value)
    if not match:
        return None
    algo = match.group(1)
    iterations = int(match.group(2))
    return Candidate(
        name=f"Django PBKDF2-HMAC-{algo.upper()}",
        score=1.00,
        producer="Django django.contrib.auth.hashers",
        hashcat_mode=10000 if algo == "sha256" else None,
        john_format="django",
        notes=f"iterations={iterations}. Django default since 1.4.",
    )


_SCRYPT_RE = re.compile(r"^\$scrypt\$")


def scrypt_rule(value: str) -> Candidate | None:
    if not _SCRYPT_RE.match(value):
        return None
    return Candidate(
        name="scrypt",
        score=0.95,
        producer="libscrypt, passlib, Node scrypt",
        hashcat_mode=8900,
        john_format="scrypt",
        notes="Modular form; exact sub-format varies between libraries.",
    )


def md5_crypt_rule(value: str) -> Candidate | None:
    """``$1$<salt up to 8>$<22 char hash>`` — the classic /etc/shadow MD5."""
    if not value.startswith("$1$"):
        return None
    parts = value.split("$")
    # parts = ['', '1', '<salt>', '<hash>']
    if len(parts) != 4 or not parts[3]:
        return None
    return Candidate(
        name="md5crypt ($1$)",
        score=1.00,
        producer="Linux /etc/shadow (pre-2008), FreeBSD",
        hashcat_mode=500,
        john_format="md5crypt",
        notes=f"salt={parts[2]!r}",
    )


def sha256_crypt_rule(value: str) -> Candidate | None:
    """``$5$[rounds=N$]<salt>$<43-char hash>`` — SHA-256 crypt."""
    if not value.startswith("$5$"):
        return None
    parts = value.split("$")
    if len(parts) < 4:
        return None
    return Candidate(
        name="sha256crypt ($5$)",
        score=0.95,
        producer="Linux /etc/shadow",
        hashcat_mode=7400,
        john_format="sha256crypt",
        notes="Ulrich Drepper's design. Variable rounds via $rounds=N$.",
    )


def sha512_crypt_rule(value: str) -> Candidate | None:
    """``$6$[rounds=N$]<salt>$<86-char hash>`` — SHA-512 crypt."""
    if not value.startswith("$6$"):
        return None
    parts = value.split("$")
    if len(parts) < 4:
        return None
    return Candidate(
        name="sha512crypt ($6$)",
        score=0.95,
        producer="Linux /etc/shadow (current default on most distros)",
        hashcat_mode=1800,
        john_format="sha512crypt",
        notes="Current Linux default. Variable rounds via $rounds=N$.",
    )


def unix_des_crypt_rule(value: str) -> Candidate | None:
    """13-character DES crypt — the original Unix password hash."""
    if not _DES_CRYPT_RE.match(value):
        return None
    # Very ambiguous: 13 chars from [A-Za-z0-9./] could be base64 garbage.
    return Candidate(
        name="Unix DES crypt",
        score=0.55,
        producer="Traditional Unix /etc/passwd (pre-shadow)",
        hashcat_mode=1500,
        john_format="descrypt",
        notes="13 chars, first 2 = salt. Extremely weak; only 56-bit key space.",
    )


def mysql_old_rule(value: str) -> Candidate | None:
    """``*`` + 40 hex: MySQL 4.1+ PASSWORD() output."""
    if not (value.startswith("*") and len(value) == 41 and is_hex(value[1:])):
        return None
    return Candidate(
        name="MySQL 4.1+ PASSWORD()",
        score=1.00,
        producer="MySQL PASSWORD() function",
        hashcat_mode=300,
        john_format="mysql-sha1",
        notes="sha1(sha1(password)) rendered uppercase with leading '*'.",
    )


def mysql323_rule(value: str) -> Candidate | None:
    """16 hex chars: MySQL pre-4.1 PASSWORD()."""
    if not (len(value) == 16 and is_hex(value)):
        return None
    return Candidate(
        name="MySQL 3.23",
        score=0.50,
        producer="MySQL pre-4.1 PASSWORD() — a custom 64-bit digest",
        hashcat_mode=200,
        john_format="mysql",
        notes="Only 64-bit output. Shares shape with any 16-hex digest.",
    )


def ldap_ssha_rule(value: str) -> Candidate | None:
    """``{SSHA}<base64>`` — LDAP salted SHA-1."""
    prefix_map = {
        "{SSHA}": ("LDAP {SSHA}", 111),
        "{SHA}": ("LDAP {SHA}", 101),
        "{SSHA256}": ("LDAP {SSHA256}", 1411),
        "{SSHA512}": ("LDAP {SSHA512}", 1711),
        "{MD5}": ("LDAP {MD5}", 0),
    }
    for prefix, (name, mode) in prefix_map.items():
        if value.startswith(prefix):
            body = value[len(prefix):]
            if not is_base64(body):
                return Candidate(
                    name=name,
                    score=0.70,
                    producer="OpenLDAP, 389-DS, FreeIPA",
                    hashcat_mode=mode if mode else None,
                    notes="Prefix matched but body is not valid base64.",
                )
            return Candidate(
                name=name,
                score=1.00,
                producer="OpenLDAP, 389-DS, FreeIPA",
                hashcat_mode=mode if mode else None,
                john_format="salted-sha1" if name == "LDAP {SSHA}" else None,
                notes="RFC 3112 userPassword scheme.",
            )
    return None


def base64_sha256_rule(value: str) -> Candidate | None:
    """Base64-encoded 32-byte digest = 44 chars ending in '='."""
    if len(value) != 44 or not value.endswith("="):
        return None
    if not is_base64(value):
        return None
    return Candidate(
        name="SHA-256 (base64)",
        score=0.40,
        producer="Many modern APIs emit SHA-256 digests as base64.",
        notes="Length-only match; could be any 256-bit digest.",
    )


def base64_sha1_rule(value: str) -> Candidate | None:
    """Base64-encoded 20-byte digest = 28 chars ending in '='."""
    if len(value) != 28 or not value.endswith("="):
        return None
    if not is_base64(value):
        return None
    return Candidate(
        name="SHA-1 (base64)",
        score=0.35,
        producer="Many APIs emit SHA-1 digests as base64.",
        notes="Length-only match; could be any 160-bit digest.",
    )


def crc32_rule(value: str) -> Candidate | None:
    """8 hex chars: CRC-32 (not cryptographic, still useful to flag)."""
    if not (len(value) == 8 and is_hex(value)):
        return None
    return Candidate(
        name="CRC-32",
        score=0.50,
        producer="zlib.crc32, various checksum tools",
        notes="Not a cryptographic hash — checksum only, trivially reversible.",
    )


# ---------------------------------------------------------------------------
# The rule table — order doesn't matter for correctness, only for enumeration.
# ---------------------------------------------------------------------------


RULES: tuple[Rule, ...] = (
    Rule("bcrypt", "bcrypt $2[abxy]$<cost>$...", bcrypt_rule),
    Rule("argon2", "Argon2 $argon2[id|i|d]$...", argon2_rule),
    Rule("pbkdf2_django", "Django pbkdf2_<algo>$...", pbkdf2_django_rule),
    Rule("scrypt", "scrypt $scrypt$...", scrypt_rule),
    Rule("md5crypt", "md5crypt $1$...", md5_crypt_rule),
    Rule("sha256crypt", "sha256crypt $5$...", sha256_crypt_rule),
    Rule("sha512crypt", "sha512crypt $6$...", sha512_crypt_rule),
    Rule("des_crypt", "Unix DES crypt (13 chars)", unix_des_crypt_rule),
    Rule("mysql_old", "MySQL 4.1+ *<40 hex>", mysql_old_rule),
    Rule("mysql323", "MySQL 3.23 (16 hex)", mysql323_rule),
    Rule("ldap_ssha", "LDAP {SSHA}/{SHA}/...", ldap_ssha_rule),
    Rule("md5", "MD5 (32 hex)", md5_rule),
    Rule("ntlm", "NTLM (32 hex)", ntlm_rule),
    Rule("sha1", "SHA-1 (40 hex)", sha1_rule),
    Rule("mysql5", "MySQL 5+ raw (40 hex)", mysql5_rule),
    Rule("sha224", "SHA-224 (56 hex)", sha224_rule),
    Rule("sha256", "SHA-256 (64 hex)", sha256_rule),
    Rule("sha3_256", "SHA3-256 / Keccak-256 (64 hex)", sha3_256_rule),
    Rule("sha384", "SHA-384 (96 hex)", sha384_rule),
    Rule("sha512", "SHA-512 (128 hex)", sha512_rule),
    Rule("sha3_512", "SHA3-512 / Keccak-512 (128 hex)", sha3_512_rule),
    Rule("b64_sha256", "Base64 SHA-256", base64_sha256_rule),
    Rule("b64_sha1", "Base64 SHA-1", base64_sha1_rule),
    Rule("crc32", "CRC-32 (8 hex)", crc32_rule),
)
