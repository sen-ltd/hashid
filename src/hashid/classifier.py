"""Pure classifier: input string -> ranked list of Candidate."""

from __future__ import annotations

from dataclasses import dataclass

from .rules import RULES, Candidate, Rule, is_base64, is_hex


@dataclass(frozen=True)
class Analysis:
    """Full analysis result for one input.

    Attributes:
        value: Original input string (whitespace-stripped).
        length: Number of characters in ``value``.
        is_hex: True if every character is hex.
        is_base64: True if the string decodes as base64.
        candidates: Candidates sorted by score descending, then name ascending.
    """

    value: str
    length: int
    is_hex: bool
    is_base64: bool
    candidates: tuple[Candidate, ...]


def _run_rules(value: str, rules: tuple[Rule, ...]) -> list[Candidate]:
    out: list[Candidate] = []
    for rule in rules:
        try:
            c = rule.apply(value)
        except Exception:  # pragma: no cover — rules should not throw
            continue
        if c is not None:
            out.append(c)
    return out


def classify(
    value: str,
    *,
    only: str | None = None,
    crackable_only: bool = False,
) -> Analysis:
    """Classify ``value`` against every registered rule.

    Args:
        value: Input hash string. Whitespace is stripped.
        only: If set, restrict candidates to those whose name contains this
            substring (case-insensitive). Useful for ``--only NTLM`` when the
            caller already knows the producer and wants validation.
        crackable_only: If True, drop candidates that have no known hashcat
            mode (i.e. not commonly attacked).

    Returns:
        Analysis with candidates sorted by score descending.
    """
    stripped = value.strip()
    candidates = _run_rules(stripped, RULES)

    if only:
        needle = only.lower()
        candidates = [c for c in candidates if needle in c.name.lower()]
    if crackable_only:
        candidates = [c for c in candidates if c.crackable]

    # Rank: higher score first, then alphabetical on name for stability.
    candidates.sort(key=lambda c: (-c.score, c.name))

    return Analysis(
        value=stripped,
        length=len(stripped),
        is_hex=is_hex(stripped) if stripped else False,
        is_base64=is_base64(stripped) if stripped else False,
        candidates=tuple(candidates),
    )
