"""Command-line entry point for hashid."""

from __future__ import annotations

import argparse
import sys
from typing import Sequence

from .classifier import classify
from .formatters import format_results

EXIT_OK = 0
EXIT_NO_MATCH = 1
EXIT_USAGE = 2


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="hashid",
        description=(
            "Identify unknown hash strings by format. Rule-based classifier "
            "with confidence scoring across 15+ formats. Zero dependencies."
        ),
    )
    p.add_argument("hash", nargs="?", help="hash string to identify")
    p.add_argument("--file", help="read hashes from file, one per line")
    p.add_argument("--stdin", action="store_true", help="read hashes from stdin")
    p.add_argument(
        "--format",
        choices=["human", "json", "csv"],
        default="human",
        help="output format (default: human)",
    )
    p.add_argument(
        "--only",
        help="filter candidates by name substring (case-insensitive)",
    )
    p.add_argument(
        "--crackable",
        action="store_true",
        help="only show candidates with a known hashcat mode",
    )
    p.add_argument(
        "--verbose",
        "-v",
        action="store_true",
        help="show character-class analysis (hex/base64/mixed)",
    )
    return p


def _collect_inputs(args: argparse.Namespace) -> list[str] | None:
    inputs: list[str] = []
    sources = [bool(args.hash), bool(args.file), bool(args.stdin)]
    if sum(sources) == 0:
        return None
    if sum(sources) > 1:
        print(
            "error: provide exactly one of <hash>, --file, or --stdin",
            file=sys.stderr,
        )
        return None

    if args.hash:
        inputs.append(args.hash)
    elif args.file:
        try:
            with open(args.file, "r", encoding="utf-8") as fh:
                for line in fh:
                    line = line.strip()
                    if line:
                        inputs.append(line)
        except OSError as e:
            print(f"error: cannot read {args.file}: {e}", file=sys.stderr)
            return None
    elif args.stdin:
        for line in sys.stdin:
            line = line.strip()
            if line:
                inputs.append(line)
    return inputs


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as e:
        return int(e.code) if e.code is not None else EXIT_USAGE

    inputs = _collect_inputs(args)
    if inputs is None:
        if not any([args.hash, args.file, args.stdin]):
            parser.print_help(sys.stderr)
        return EXIT_USAGE
    if not inputs:
        print("error: no input hashes provided", file=sys.stderr)
        return EXIT_USAGE

    results = [
        classify(h, only=args.only, crackable_only=args.crackable) for h in inputs
    ]

    print(format_results(results, args.format, verbose=args.verbose))

    any_matched = any(a.candidates for a in results)
    return EXIT_OK if any_matched else EXIT_NO_MATCH


if __name__ == "__main__":
    raise SystemExit(main())
