"""Fast pytest unit tests for the toy HTTP service."""

import json
import threading
import urllib.error
import urllib.request

import pytest

from toy_http.server import create_server, evaluate


@pytest.fixture()
def base_url():
    server = create_server("127.0.0.1", 0)
    thread = threading.Thread(
        target=lambda: server.serve_forever(poll_interval=0.02), daemon=True
    )
    thread.start()
    host, port = server.server_address
    yield f"http://{host}:{port}"
    server.shutdown()
    server.server_close()
    thread.join(timeout=5)


def get_json(url):
    try:
        with urllib.request.urlopen(url, timeout=5) as response:
            return response.status, json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read().decode("utf-8"))


def post_json(url, payload):
    data = json.dumps(payload).encode("utf-8")
    request = urllib.request.Request(
        url, data=data, headers={"Content-Type": "application/json"}, method="POST"
    )
    try:
        with urllib.request.urlopen(request, timeout=5) as response:
            return response.status, json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read().decode("utf-8"))


def test_evaluate_core_logic():
    assert evaluate(20, 1, 10) == {"healthy": True, "fee_cents": 50}
    assert evaluate(20, 10, 10) == {"healthy": False, "fee_cents": 50}
    assert evaluate(9, 9, 10) == {"healthy": True, "fee_cents": 50}


def test_healthz(base_url):
    status, payload = get_json(f"{base_url}/healthz")
    assert status == 200
    assert payload == {"status": "ok"}


def test_evaluate_healthy(base_url):
    status, payload = post_json(
        f"{base_url}/v1/evaluate", {"samples": 20, "errors": 1, "qty": 10}
    )
    assert status == 200
    assert payload["healthy"] is True
    assert payload["fee_cents"] == 50
    assert isinstance(payload["id"], str) and payload["id"]


def test_evaluate_unhealthy(base_url):
    status, payload = post_json(
        f"{base_url}/v1/evaluate", {"samples": 20, "errors": 10, "qty": 10}
    )
    assert status == 200
    assert payload["healthy"] is False
    assert payload["fee_cents"] == 50


def test_evaluate_cold_start_floor(base_url):
    status, payload = post_json(
        f"{base_url}/v1/evaluate", {"samples": 9, "errors": 9, "qty": 4}
    )
    assert status == 200
    assert payload["healthy"] is True
    assert payload["fee_cents"] == 20


def test_evaluate_fee_math(base_url):
    status, payload = post_json(
        f"{base_url}/v1/evaluate", {"samples": 20, "errors": 0, "qty": 7}
    )
    assert status == 200
    assert payload["fee_cents"] == 35


def test_id_is_deterministic(base_url):
    first = post_json(f"{base_url}/v1/evaluate", {"samples": 20, "errors": 1, "qty": 10})
    second = post_json(f"{base_url}/v1/evaluate", {"samples": 20, "errors": 1, "qty": 10})
    assert first == second


def test_evaluate_invalid_payload_returns_400(base_url):
    status, payload = post_json(
        f"{base_url}/v1/evaluate", {"samples": 20, "errors": 99, "qty": 10}
    )
    assert status == 400
    assert "error" in payload


def test_evaluate_missing_fields_returns_400(base_url):
    status, payload = post_json(f"{base_url}/v1/evaluate", {"samples": 20})
    assert status == 400
    assert "error" in payload


def test_unknown_path_returns_404(base_url):
    status, payload = get_json(f"{base_url}/nope")
    assert status == 404
    assert "error" in payload
