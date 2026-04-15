"""Output formatters: human, json, csv."""

from __future__ import annotations

import json
from dataclasses import asdict
from typing import Iterable

from .classifier import Analysis


def _candidate_dict(c) -> dict:
    return {
        "name": c.name,
        "score": round(c.score, 3),
        "producer": c.producer,
        "hashcat_mode": c.hashcat_mode,
        "john_format": c.john_format,
        "crackable": c.crackable,
        "notes": c.notes,
    }


def _analysis_dict(a: Analysis, *, verbose: bool) -> dict:
    d = {
        "input": a.value,
        "length": a.length,
        "candidates": [_candidate_dict(c) for c in a.candidates],
    }
    if verbose:
        d["character_class"] = {
            "hex": a.is_hex,
            "base64": a.is_base64,
        }
    return d


def format_human(results: Iterable[Analysis], *, verbose: bool = False) -> str:
    out: list[str] = []
    for a in results:
        out.append("=" * 60)
        out.append(f"input:  {a.value}")
        out.append(f"length: {a.length}")
        if verbose:
            klass = []
            if a.is_hex:
                klass.append("hex")
            if a.is_base64:
                klass.append("base64")
            if not klass:
                klass.append("mixed/other")
            out.append(f"class:  {', '.join(klass)}")
        if not a.candidates:
            out.append("  (no candidates — not a recognised hash format)")
            continue
        out.append(f"candidates ({len(a.candidates)}):")
        for i, c in enumerate(a.candidates, 1):
            mode = f" hashcat=-m{c.hashcat_mode}" if c.hashcat_mode is not None else ""
            out.append(f"  {i}. [{c.score:.2f}] {c.name}{mode}")
            out.append(f"       producer: {c.producer}")
            if c.notes:
                out.append(f"       note:     {c.notes}")
    return "\n".join(out)


def format_json(results: Iterable[Analysis], *, verbose: bool = False) -> str:
    data = [_analysis_dict(a, verbose=verbose) for a in results]
    return json.dumps(data, indent=2)


def format_csv(results: Iterable[Analysis], *, verbose: bool = False) -> str:
    lines = ["input,rank,score,name,hashcat_mode,crackable,producer,notes"]
    for a in results:
        if not a.candidates:
            lines.append(f'{_csv_escape(a.value)},,,,,,,(no candidates)')
            continue
        for i, c in enumerate(a.candidates, 1):
            lines.append(
                ",".join(
                    [
                        _csv_escape(a.value),
                        str(i),
                        f"{c.score:.3f}",
                        _csv_escape(c.name),
                        "" if c.hashcat_mode is None else str(c.hashcat_mode),
                        "1" if c.crackable else "0",
                        _csv_escape(c.producer),
                        _csv_escape(c.notes),
                    ]
                )
            )
    return "\n".join(lines)


def _csv_escape(value: str) -> str:
    if any(ch in value for ch in (",", '"', "\n")):
        return '"' + value.replace('"', '""') + '"'
    return value


def format_results(results: list[Analysis], fmt: str, *, verbose: bool = False) -> str:
    if fmt == "human":
        return format_human(results, verbose=verbose)
    if fmt == "json":
        return format_json(results, verbose=verbose)
    if fmt == "csv":
        return format_csv(results, verbose=verbose)
    raise ValueError(f"unknown format: {fmt}")
