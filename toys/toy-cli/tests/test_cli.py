"""Fast pytest unit tests for the toy CLI."""

import json
import os
import subprocess
import sys
from pathlib import Path

from toy_cli.cli import evaluate, fee_cents, resolve_clock

DATASET = Path(__file__).resolve().parents[1] / "datasets" / "sample_batch.csv"


def run_cli(*args, env_extra=None):
    env = dict(os.environ)
    if env_extra:
        env.update(env_extra)
    return subprocess.run(
        [sys.executable, "-m", "toy_cli.cli", *args],
        capture_output=True,
        text=True,
        env=env,
        timeout=10,
    )


def test_evaluate_healthy_below_threshold():
    result = evaluate(20, 1, 10, 1000)
    assert result["healthy"] is True
    assert result["error_ratio"] == 0.05


def test_evaluate_unhealthy_above_threshold():
    result = evaluate(20, 10, 10, 1000)
    assert result["healthy"] is False
    assert result["error_ratio"] == 0.5


def test_cold_start_floor_forces_healthy():
    result = evaluate(9, 9, 10, 1000)
    assert result["healthy"] is True
    assert result["error_ratio"] == 1.0


def test_zero_samples_is_healthy_with_zero_ratio():
    result = evaluate(0, 0, 10, 1000)
    assert result["healthy"] is True
    assert result["error_ratio"] == 0.0


def test_fee_calculation():
    assert fee_cents(10, 1000) == 500
    assert fee_cents(3, 500) == 75
    assert evaluate(20, 0, 4, 2000)["fee_cents"] == 400


def test_cli_evaluate_outputs_deterministic_json():
    proc = run_cli(
        "evaluate", "--samples", "20", "--errors", "1", "--qty", "10",
        "--price-cents", "1000", "--clock", "2026-02-03T04:05:06Z",
    )
    assert proc.returncode == 0, proc.stderr
    payload = json.loads(proc.stdout)
    assert payload == {
        "healthy": True,
        "error_ratio": 0.05,
        "fee_cents": 500,
        "evaluated_at": "2026-02-03T04:05:06Z",
        "rows_processed": 1,
    }


def test_cli_virtual_clock_env_used_when_clock_omitted():
    assert resolve_clock("2026-03-04T05:06:07Z") == "2026-03-04T05:06:07Z"
    proc = run_cli(
        "evaluate", "--samples", "20", "--errors", "1", "--qty", "10",
        "--price-cents", "1000",
        env_extra={"VIRTUAL_CLOCK_ISO": "2026-03-04T05:06:07Z"},
    )
    assert proc.returncode == 0, proc.stderr
    assert json.loads(proc.stdout)["evaluated_at"] == "2026-03-04T05:06:07Z"


def test_cli_invalid_args_exit_two():
    proc = run_cli(
        "evaluate", "--samples", "5", "--errors", "9", "--qty", "10",
        "--price-cents", "1000",
    )
    assert proc.returncode == 2
    assert proc.stdout == ""


def test_cli_invalid_clock_exit_two():
    proc = run_cli(
        "evaluate", "--samples", "20", "--errors", "1", "--qty", "10",
        "--price-cents", "1000", "--clock", "not-a-date",
    )
    assert proc.returncode == 2


def test_cli_dataset_batch_evaluation():
    proc = run_cli(
        "evaluate", "--dataset", str(DATASET),
        "--clock", "2026-02-03T04:05:06Z",
    )
    assert proc.returncode == 0, proc.stderr
    payload = json.loads(proc.stdout)
    assert payload["rows_processed"] == 3
    assert payload["healthy"] is False
    assert payload["fee_cents"] == 1075
    assert payload["error_ratio"] == 19 / 43
    assert payload["evaluated_at"] == "2026-02-03T04:05:06Z"
