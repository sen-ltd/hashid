# hashid

Identify unknown hash strings by format. A rule-based classifier with honest confidence scoring, 15+ formats, and zero runtime dependencies.

```bash
git clone https://github.com/sen-ltd/hashid
cd hashid
docker build -t hashid .
docker run --rm hashid 5f4dcc3b5aa765d61d8327deb882cf99
```

![Screenshot](./assets/screenshot.png)

## Why

You paste a mystery hash into the chat. *"What is this?"* For a security engineer cleaning up a legacy auth database, a CTF player staring at a JSON dump, or an admin auditing a container image, this is a routine question — and the routine answer, "well, it's 32 hex characters, so maybe MD5, maybe NTLM, maybe something else entirely", is both correct and useless.

The classic `hashid` tool (unmaintained since 2015) addresses this but has two limits:

1. It returns a flat list with no confidence signal. MD5 and NTLM appear with equal weight even though MD5 is vastly more common in web contexts.
2. The output has no structure — hard to script against, no hashcat mode, no JSON.

This tool is a modernised, zero-dependency, test-driven rewrite focused on **rules as data + confidence scores + scriptable output**.

## Quickstart

```bash
# A plain MD5 hash
docker run --rm hashid 5f4dcc3b5aa765d61d8327deb882cf99

# bcrypt — recognised by prefix, score 1.00
docker run --rm hashid '$2a$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy'

# JSON output — ready for jq
docker run --rm hashid --format json 5f4dcc3b5aa765d61d8327deb882cf99 | python3 -m json.tool

# Read from stdin, one hash per line
cat hashes.txt | docker run --rm -i hashid --stdin

# Read from a file mounted into the container
docker run --rm -v "$PWD:/work" hashid --file hashes.txt

# Filter to only hashcat-crackable formats
docker run --rm hashid --crackable 5f4dcc3b5aa765d61d8327deb882cf99

# Pin the interpretation (e.g. you know this came from a SAM dump)
docker run --rm hashid --only NTLM 5f4dcc3b5aa765d61d8327deb882cf99
```

## Supported formats

Raw hex digests:

| Format        | Length | Hashcat mode | Notes                                       |
|---------------|--------|--------------|---------------------------------------------|
| CRC-32        | 8      | —            | Not cryptographic — flagged but scored low  |
| MySQL 3.23    | 16     | 200          | Legacy 64-bit digest                        |
| MD5           | 32     | 0            | Collides with NTLM                          |
| NTLM          | 32     | 1000         | Collides with MD5                           |
| SHA-1         | 40     | 100          | Collides with raw MySQL 5+                  |
| SHA-224       | 56     | 1300         | No known same-length collisions             |
| SHA-256       | 64     | 1400         | Collides with SHA3-256                      |
| SHA3-256      | 64     | 5000         | Ranked lower than SHA-256                   |
| SHA-384       | 96     | 10800        | No collisions                               |
| SHA-512       | 128    | 1700         | Collides with SHA3-512                      |
| SHA3-512      | 128    | 17600        | Ranked lower than SHA-512                   |

Structured (prefix-tagged) formats:

| Format              | Prefix                           | Hashcat mode |
|---------------------|----------------------------------|--------------|
| bcrypt              | `$2[abxy]$`                      | 3200         |
| Argon2 (i/d/id)     | `$argon2[id]$`                   | —            |
| Django PBKDF2       | `pbkdf2_sha256$...`              | 10000        |
| scrypt              | `$scrypt$`                       | 8900         |
| md5crypt            | `$1$`                            | 500          |
| sha256crypt         | `$5$`                            | 7400         |
| sha512crypt         | `$6$`                            | 1800         |
| Unix DES crypt      | 13 chars in `[A-Za-z0-9./]`      | 1500         |
| MySQL 4.1+          | `*` + 40 hex                     | 300          |
| LDAP SSHA/SHA/...   | `{SSHA}`, `{SHA}`, ...           | 111 / 101    |
| SHA-256 (base64)    | 44 chars ending in `=`           | —            |
| SHA-1 (base64)      | 28 chars ending in `=`           | —            |

Adding a new format is three changes: a rule function, a line in `RULES`, and a positive + negative test.

## Confidence scores, not guesses

Every rule returns a score in `[0.0, 1.0]`. The meaning is not a probability — it's a heuristic ranking weight so that when multiple formats share the same shape, the more-common one surfaces first.

| Score | Meaning                                                                         |
|-------|---------------------------------------------------------------------------------|
| 1.00  | Fully structured match with a unique prefix (bcrypt, argon2, md5crypt).         |
| 0.90  | Structured but shares format with a sibling (sha256crypt vs sha512crypt).       |
| 0.75  | Unique by length + character class, no known same-length collisions.            |
| 0.55  | Unique-ish by length, well-known collision exists (MD5 vs NTLM).                |
| 0.40  | Length-only match, multiple plausible producers (base64 SHA-256).               |
| 0.20  | Weak, catch-all match.                                                          |

Being honest about uncertainty is the point. `hashid` will happily tell you "this looks like MD5 (0.55), but it could also be NTLM (0.50)", which is a materially better answer than "MD5" alone when the input came from a Windows SAM dump.

## Output formats

- `--format human` (default) — grouped, coloured-free, greppable
- `--format json` — single JSON array, each element has `input`, `length`, `candidates[]`
- `--format csv` — one row per candidate, header line included

## Exit codes

| Code | Meaning                                   |
|------|-------------------------------------------|
| 0    | At least one candidate was identified     |
| 1    | No candidates (input did not match any rule) |
| 2    | Bad arguments (conflicting flags, missing file) |

## Running without Docker

```bash
pip install .
hashid 5f4dcc3b5aa765d61d8327deb882cf99
```

Requires Python 3.10+. **No runtime dependencies** — `re`, `base64`, `binascii`, and `argparse` from the standard library. Nothing pulled in, no `rich`, no `click`, no `colorama`.

## Tests

```bash
docker run --rm --entrypoint pytest hashid -q
```

Every format has at least one positive and one negative test. Classifier tests cover the ranking logic (MD5 ranks above NTLM at the same length; SHA-256 ranks above SHA3-256), the `--only` filter, and the `--crackable` filter. CLI tests cover every output format, every exit code, and all three input modes (positional, `--stdin`, `--file`).

## How it works

The classifier is a two-file pure core: `rules.py` is a declarative table of rule functions, and `classifier.py` runs every rule against an input and sorts the results by score. The interesting rule is bcrypt, because the format carries the variant and cost in-band:

```python
_BCRYPT_RE = re.compile(
    r"^\$2[abxy]\$(\d{2})\$([./A-Za-z0-9]{22})([./A-Za-z0-9]{31})$"
)

def bcrypt_rule(value: str) -> Candidate | None:
    match = _BCRYPT_RE.match(value)
    if not match:
        return None
    cost = int(match.group(1))
    score = 1.00 if 4 <= cost <= 31 else 0.80
    return Candidate(
        name="bcrypt",
        score=score,
        producer="OpenBSD bcrypt, Python passlib, Node bcrypt, PHP password_hash",
        hashcat_mode=3200,
        notes=f"variant={value[1:4]}, cost={cost}",
    )
```

And the classifier loop is literally:

```python
candidates = [rule.apply(value) for rule in RULES]
candidates = [c for c in candidates if c is not None]
candidates.sort(key=lambda c: (-c.score, c.name))
```

That's the whole engine. Everything else is rules and tests.

## License

MIT. See [LICENSE](./LICENSE).

<!-- sen-publish:links -->
## Links

- 📝 dev.to: https://dev.to/sendotltd/building-a-hash-identifier-without-ml-just-rules-scores-and-honesty-about-ambiguity-43c9
<!-- /sen-publish:links -->
