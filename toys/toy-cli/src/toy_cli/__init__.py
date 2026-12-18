"""Toy CLI risk/fee engine (Archetype A fixture)."""

__all__ = ["evaluate"]
__version__ = "1.0.0"


def evaluate(samples, errors, qty, price_cents):
    """Pure evaluation core shared by the CLI entrypoint."""
    from toy_cli.cli import evaluate as _evaluate

    return _evaluate(samples, errors, qty, price_cents)
