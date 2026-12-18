# Review Checklist — Toy HTTP

- [ ] `GET /healthz` returns `200 {"status": "ok"}` and unknown paths return `404`.
- [ ] `POST /v1/evaluate` returns `healthy=false` only when samples meet the floor and error ratio exceeds the public threshold.
- [ ] Cold-start floor and boundary-ratio cases behave as documented.
- [ ] Fee calculation (`round(qty * 5)`) and deterministic `id` are covered by unit tests.
- [ ] Invalid JSON, missing fields, and inconsistent samples/errors return `400`, never `500` or a traceback.
- [ ] The server binds `--host`/`--port` (including ephemeral port `0`), uses only the standard library, and runs as non-root.
