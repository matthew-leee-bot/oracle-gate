"""Pure deterministic pricing/discount calculator + CLI entrypoint.

Pricing rules (public bounds):
  * Discount: subtotal >= 10000 cents -> 10%; >= 5000 cents -> 5%; else 0%.
  * Tax: round(discounted_subtotal * 0.08) cents.
  * Total: discounted subtotal + tax.
All amounts are integer cents; no I/O, randomness, or clock use in the core.
"""

from __future__ import annotations

import argparse
import json
import sys

TAX_RATE = 0.08
TIER_HIGH_CENTS = 10000
TIER_MID_CENTS = 5000
RATE_HIGH = 0.10
RATE_MID = 0.05


def discount_rate(subtotal_cents: int) -> float:
    if subtotal_cents >= TIER_HIGH_CENTS:
        return RATE_HIGH
    if subtotal_cents >= TIER_MID_CENTS:
        return RATE_MID
    return 0.0


def compute_discount(subtotal_cents: int) -> int:
    return int(round(subtotal_cents * discount_rate(subtotal_cents)))


def compute_tax(taxable_cents: int) -> int:
    return int(round(taxable_cents * TAX_RATE))


def total_price(subtotal_cents: int) -> dict:
    subtotal_cents = int(subtotal_cents)
    discount = compute_discount(subtotal_cents)
    discounted = subtotal_cents - discount
    tax = compute_tax(discounted)
    return {
        "subtotal_cents": subtotal_cents,
        "discount_cents": discount,
        "tax_cents": tax,
        "total_cents": discounted + tax,
    }


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="legacy_app.calculator")
    parser.add_argument("--subtotal-cents", type=int, required=True)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.subtotal_cents < 0:
        print("subtotal-cents must be >= 0", file=sys.stderr)
        return 2
    print(json.dumps(total_price(args.subtotal_cents), sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
