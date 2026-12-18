"""Stateful CLI and risk/fee engine (Archetype A toy fixture).

Usage:
    PYTHONPATH=src python3 -m toy_cli.cli evaluate --samples N --errors E \
        --qty Q --price-cents P [--clock ISO8601] [--dataset PATH]

Rules (public bounds):
  * Cold-start floor: samples < 10 -> healthy is True.
  * Otherwise healthy is True iff errors / samples <= 0.25.
  * fee_cents = round(qty * price_cents * 0.05).
  * error_ratio = errors / samples (0.0 when samples == 0).
  * evaluated_at comes from --clock, else $VIRTUAL_CLOCK_ISO,
    else the fixed default 2026-01-01T00:00:00Z.
Dataset mode (--dataset PATH): the CSV must have the header
``samples,errors,qty,price_cents``; rows are aggregated (samples and
errors summed, fees summed per row) and rows_processed is the row count.
Exit codes: 0 on valid input, 2 on invalid arguments.
"""

from __future__ import annotations

import argparse
import csv
import json
import os
import sys
from datetime import datetime

DEFAULT_CLOCK = "2026-01-01T00:00:00Z"
COLD_START_FLOOR = 10
ERROR_RATIO_THRESHOLD = 0.25
FEE_RATE = 0.05
VIRTUAL_CLOCK_ENV = "VIRTUAL_CLOCK_ISO"


def _is_valid_iso8601(value: str) -> bool:
    text = value.strip()
    if not text:
        return False
    candidate = text[:-1] + "+00:00" if text.endswith("Z") else text
    try:
        datetime.fromisoformat(candidate)
    except ValueError:
        return False
    return True


def resolve_clock(clock_arg: str | None) -> str | None:
    """Return the effective clock string, or None if invalid."""
    if clock_arg is not None:
        return clock_arg if _is_valid_iso8601(clock_arg) else None
    env_value = os.environ.get(VIRTUAL_CLOCK_ENV)
    if env_value is not None:
        return env_value if _is_valid_iso8601(env_value) else None
    return DEFAULT_CLOCK


def fee_cents(qty, price_cents) -> int:
    return int(round(float(qty) * float(price_cents) * FEE_RATE))


def evaluate(samples: int, errors: int, qty, price_cents: int) -> dict:
    """Pure, deterministic evaluation core."""
    samples = int(samples)
    errors = int(errors)
    price_cents = int(price_cents)
    qty = float(qty)
    error_ratio = (errors / samples) if samples else 0.0
    if samples < COLD_START_FLOOR:
        healthy = True
    else:
        healthy = error_ratio <= ERROR_RATIO_THRESHOLD
    return {
        "healthy": healthy,
        "error_ratio": error_ratio,
        "fee_cents": fee_cents(qty, price_cents),
    }


def _validate(samples, errors, qty, price_cents) -> str | None:
    """Return an error message, or None when inputs are valid."""
    if samples is None or errors is None or qty is None or price_cents is None:
        return "samples, errors, qty and price-cents are required"
    if samples < 0:
        return "samples must be >= 0"
    if errors < 0:
        return "errors must be >= 0"
    if samples == 0 and errors != 0:
        return "errors must be 0 when samples is 0"
    if errors > samples:
        return "errors must be <= samples"
    if qty < 0:
        return "qty must be >= 0"
    if price_cents < 0:
        return "price-cents must be >= 0"
    return None


def _evaluate_dataset(path: str) -> tuple[dict | None, str | None]:
    """Evaluate a CSV dataset file. Returns (partial, error)."""
    try:
        handle = open(path, newline="", encoding="utf-8")
    except OSError:
        return None, f"dataset file not found: {path}"
    total_samples = 0
    total_errors = 0
    total_fee = 0
    rows = 0
    with handle:
        reader = csv.DictReader(handle)
        if reader.fieldnames is None:
            return None, "dataset is empty"
        required = {"samples", "errors", "qty", "price_cents"}
        if not required.issubset(set(reader.fieldnames)):
            return None, "dataset header must be samples,errors,qty,price_cents"
        for line_number, row in enumerate(reader, start=2):
            try:
                samples = int(row["samples"])
                errors = int(row["errors"])
                qty = float(row["qty"])
                price_cents = int(row["price_cents"])
            except (TypeError, ValueError):
                return None, f"invalid numeric value on dataset line {line_number}"
            problem = _validate(samples, errors, qty, price_cents)
            if problem is not None:
                return None, f"invalid dataset line {line_number}: {problem}"
            total_samples += samples
            total_errors += errors
            total_fee += fee_cents(qty, price_cents)
            rows += 1
    if rows == 0:
        return None, "dataset contains no data rows"
    error_ratio = (total_errors / total_samples) if total_samples else 0.0
    if total_samples < COLD_START_FLOOR:
        healthy = True
    else:
        healthy = error_ratio <= ERROR_RATIO_THRESHOLD
    return {
        "healthy": healthy,
        "error_ratio": error_ratio,
        "fee_cents": total_fee,
        "rows_processed": rows,
    }, None


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="toy_cli.cli")
    subparsers = parser.add_subparsers(dest="command", required=True)
    evaluate_parser = subparsers.add_parser("evaluate")
    evaluate_parser.add_argument("--samples", type=int, default=None)
    evaluate_parser.add_argument("--errors", type=int, default=None)
    evaluate_parser.add_argument("--qty", type=float, default=None)
    evaluate_parser.add_argument("--price-cents", type=int, default=None)
    evaluate_parser.add_argument("--clock", type=str, default=None)
    evaluate_parser.add_argument("--dataset", type=str, default=None)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    evaluated_at = resolve_clock(args.clock)
    if evaluated_at is None:
        print("invalid clock value (expected ISO8601)", file=sys.stderr)
        return 2

    if args.dataset is not None:
        partial, problem = _evaluate_dataset(args.dataset)
        if problem is not None:
            print(problem, file=sys.stderr)
            return 2
        result = dict(partial)
    else:
        problem = _validate(args.samples, args.errors, args.qty, args.price_cents)
        if problem is not None:
            print(problem, file=sys.stderr)
            return 2
        result = evaluate(args.samples, args.errors, args.qty, args.price_cents)
        result["rows_processed"] = 1

    result["evaluated_at"] = evaluated_at
    ordered = {
        "healthy": result["healthy"],
        "error_ratio": result["error_ratio"],
        "fee_cents": result["fee_cents"],
        "evaluated_at": result["evaluated_at"],
        "rows_processed": result["rows_processed"],
    }
    print(json.dumps(ordered, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
