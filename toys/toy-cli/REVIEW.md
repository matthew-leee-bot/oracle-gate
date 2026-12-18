# Review Checklist — Toy CLI

- [ ] `evaluate` reports `healthy=false` only when samples meet the floor and error ratio exceeds the public threshold.
- [ ] Cold-start floor, zero-sample, and boundary-ratio cases behave as documented in `oracle.config.yaml` interface notes.
- [ ] Fee calculation (`round(qty * price_cents * 0.05)`) and `error_ratio` are deterministic and covered by unit tests.
- [ ] `--clock` and `VIRTUAL_CLOCK_ISO` produce the documented `evaluated_at`; invalid clocks exit `2` without a traceback.
- [ ] Invalid arguments (negative values, errors above samples) exit `2`; valid input exits `0` with only JSON on stdout.
- [ ] Dataset CSV mode aggregates rows, reports `rows_processed`, and rejects malformed files cleanly.
- [ ] No secrets, network calls, or third-party dependencies are introduced; the image runs as non-root.
