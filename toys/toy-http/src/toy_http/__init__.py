"""Toy HTTP service (Archetype B fixture)."""

__all__ = ["evaluate"]
__version__ = "1.0.0"


def evaluate(samples, errors, qty):
    from toy_http.server import evaluate as _evaluate

    return _evaluate(samples, errors, qty)
