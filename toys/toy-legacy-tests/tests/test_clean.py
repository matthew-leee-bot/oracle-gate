"""Clean modern pytest unit tests."""

import json
import os
import subprocess
import sys

from legacy_app.calculator import compute_discount, compute_tax, discount_rate, total_price


def test_no_discount_below_mid_tier():
    assert discount_rate(4999) == 0.0
    assert compute_discount(4000) == 0
    assert total_price(4000) == {
        "subtotal_cents": 4000,
        "discount_cents": 0,
        "tax_cents": 320,
        "total_cents": 4320,
    }


def test_mid_tier_discount_and_tax():
    assert discount_rate(5000) == 0.05
    assert compute_discount(6000) == 300
    assert compute_tax(5700) == 456
    assert total_price(6000)["total_cents"] == 6156


def test_high_tier_discount_and_tax():
    assert discount_rate(10000) == 0.10
    assert compute_discount(12000) == 1200
    assert compute_tax(10800) == 864
    assert total_price(12000)["total_cents"] == 11664


def test_tier_boundaries():
    assert compute_discount(5000) == 250
    assert compute_discount(9999) == 500
    assert total_price(0)["total_cents"] == 0


def test_cli_outputs_json():
    env = dict(os.environ)
    proc = subprocess.run(
        [sys.executable, "-m", "legacy_app.calculator", "--subtotal-cents", "6000"],
        capture_output=True,
        text=True,
        env=env,
        timeout=10,
    )
    assert proc.returncode == 0, proc.stderr
    assert json.loads(proc.stdout)["total_cents"] == 6156
