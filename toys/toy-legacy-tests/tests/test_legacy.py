"""Legacy tests with pre-existing smells (Diff-Ratchet fixture).

Intentionally contains: one internal-mock test, one skipped test, and one
clean passing test. All non-skipped tests MUST PASS.
"""

from unittest import mock

import pytest

from legacy_app.calculator import total_price


def test_total_price_with_mocked_tax():
    with mock.patch("legacy_app.calculator.compute_tax", return_value=0):
        result = total_price(4000)
    assert result["tax_cents"] == 0
    assert result["total_cents"] == 4000


@pytest.mark.skip(reason="legacy backlog")
def test_legacy_backlog_placeholder():
    assert total_price(4000)["total_cents"] == 4320


def test_clean_discount_and_total():
    result = total_price(4000)
    assert result["discount_cents"] == 0
    assert result["tax_cents"] == 320
    assert result["total_cents"] == 4320
