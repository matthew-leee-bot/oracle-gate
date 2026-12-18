"""HTTP service (Archetype B toy fixture) — pure stdlib.

Endpoints:
  * GET  /healthz        -> 200 {"status": "ok"}
  * POST /v1/evaluate    -> 200 {"id", "healthy", "fee_cents"} or 400

Rules (public bounds):
  * Cold-start floor: samples < 10 -> healthy is True.
  * Otherwise healthy is True iff errors / samples <= 0.25.
  * fee_cents = round(qty * 5).
  * id is deterministic for a given payload (sha256 of the JSON body).
Run: PYTHONPATH=src python3 -m toy_http.server --host 127.0.0.1 --port 8080
``--port 0`` binds an ephemeral port (for fast unit tests).
"""

from __future__ import annotations

import argparse
import hashlib
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

COLD_START_FLOOR = 10
ERROR_RATIO_THRESHOLD = 0.25
FEE_PER_UNIT = 5


def evaluate(samples: int, errors: int, qty) -> dict:
    samples = int(samples)
    errors = int(errors)
    qty = float(qty)
    error_ratio = (errors / samples) if samples else 0.0
    if samples < COLD_START_FLOOR:
        healthy = True
    else:
        healthy = error_ratio <= ERROR_RATIO_THRESHOLD
    return {"healthy": healthy, "fee_cents": int(round(qty * FEE_PER_UNIT))}


def _deterministic_id(samples: int, errors: int, qty) -> str:
    payload = json.dumps(
        {"samples": samples, "errors": errors, "qty": qty},
        sort_keys=True,
        separators=(",", ":"),
    )
    digest = hashlib.sha256(payload.encode("utf-8")).hexdigest()
    return f"eval-{digest[:16]}"


def validate_payload(body) -> tuple[int, int, float] | None:
    """Return (samples, errors, qty) or None when invalid."""
    if not isinstance(body, dict):
        return None
    if "samples" not in body or "errors" not in body or "qty" not in body:
        return None
    samples = body["samples"]
    errors = body["errors"]
    qty = body["qty"]
    if isinstance(samples, bool) or not isinstance(samples, int):
        return None
    if isinstance(errors, bool) or not isinstance(errors, int):
        return None
    if isinstance(qty, bool) or not isinstance(qty, (int, float)):
        return None
    if samples < 0 or errors < 0 or qty < 0:
        return None
    if samples == 0 and errors != 0:
        return None
    if errors > samples:
        return None
    return samples, errors, qty


class Handler(BaseHTTPRequestHandler):
    server_version = "ToyHTTP/1.0"

    def log_message(self, format, *args):  # keep test output quiet
        pass

    def _send_json(self, status: int, obj: dict) -> None:
        data = json.dumps(obj, sort_keys=True).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self) -> None:
        if self.path == "/healthz":
            self._send_json(200, {"status": "ok"})
        else:
            self._send_json(404, {"error": "not found"})

    def do_POST(self) -> None:
        if self.path != "/v1/evaluate":
            self._send_json(404, {"error": "not found"})
            return
        length = self.headers.get("Content-Length")
        try:
            size = int(length) if length is not None else 0
        except ValueError:
            self._send_json(400, {"error": "invalid content length"})
            return
        raw = self.rfile.read(size) if size > 0 else b""
        try:
            body = json.loads(raw.decode("utf-8")) if raw else None
        except (UnicodeDecodeError, json.JSONDecodeError):
            self._send_json(400, {"error": "invalid json"})
            return
        parsed = validate_payload(body)
        if parsed is None:
            self._send_json(400, {"error": "invalid payload"})
            return
        samples, errors, qty = parsed
        result = evaluate(samples, errors, qty)
        self._send_json(
            200,
            {
                "id": _deterministic_id(samples, errors, qty),
                "healthy": result["healthy"],
                "fee_cents": result["fee_cents"],
            },
        )


def create_server(host: str, port: int) -> ThreadingHTTPServer:
    return ThreadingHTTPServer((host, port), Handler)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="toy_http.server")
    parser.add_argument("--host", default="0.0.0.0")
    parser.add_argument("--port", type=int, default=8080)
    args = parser.parse_args(argv)
    server = create_server(args.host, args.port)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
