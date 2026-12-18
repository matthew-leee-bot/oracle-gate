# Review Checklist — Toy Legacy Tests

- [ ] Refactor preserves tiered discount, tax, and total composition for all subtotal ranges.
- [ ] Boundary subtotals at each discount tier behave as documented.
- [ ] Pre-existing legacy test smells are untouched by the refactor (no new mocks, skips, or weakened assertions added).
- [ ] Clean tests cover the calculator core and the CLI JSON output with real assertions.
- [ ] Data fixtures under `tests/` remain non-executable data files.
- [ ] No secrets, network calls, or third-party dependencies are introduced; the image runs as non-root.
