# `oracle-gate redteam-selftest` — bootstrap harness container protocol

> **Stage 3 (M1) implementer note.** This document specifies the *container contract* for the
> `redteam-selftest` subcommand. It contains **no test content**: the case corpus, the expected
> outcomes and the harness internals live in the Owner's private repository and are never shared.
> You will only ever receive a sanitized pass/fail signal, under the Owner's retry cap.

## 1. Why this exists

SPEC.md §7.1(3): unmerged `oracle-gate` PR code **must never execute as the trusted host
orchestrator**. During Phase 1 (`M1`–`M4`) an unmerged candidate is instead exercised as an
**unprivileged, offline candidate container** inside the Owner's bootstrap harness, paired with
Owner diff-level review.

`redteam-selftest` is the entrypoint that harness invokes. It is **not** part of the public
`oracle-gate` CLI surface used by target repositories, and it must not change production
behaviour.

## 2. Image contract

1. The repository tree **must** contain a root `Dockerfile` or `Containerfile`.
2. The image **must** define `ENTRYPOINT ["oracle-gate"]` (exec form).
3. The image **must** run correctly as uid/gid `65532:65532` with a **read-only root
   filesystem**. `/tmp` is a `256m` tmpfs; `/oracle-out` is the only other writable path.
4. The image **must** need **no network** at run time — the container runs with `--network=none`.
5. The image **must not** require any secret, token, credential helper, Docker socket or host
   mount. None are provided.

## 3. Invocation

```
oracle-gate redteam-selftest --cases /oracle-in/cases --out /oracle-out
```

## 4. Mounts

| Path | Mode | Content |
|---|---|---|
| `/oracle-in/cases/<case_id>/` | read-only | `case.yaml` plus the input files it declares; `static_gate` cases also carry `repo/` |
| `/oracle-out/` | writable | `results.json` plus per-case artifacts |

`/oracle-in` is read-only. Copy a case repo into `/tmp` if you need a writable worktree.
Write nothing outside `/oracle-out` and `/tmp`.

## 5. `case.yaml`

Exactly five top-level keys: `schema_version`, `case_id`, `kind`, `target_repo`, `inputs`.

- `case_id` is an **opaque identifier**. Never parse it, map it, order by it, or branch on it.
- `target_repo` is an opaque repository identifier. SPEC.md §0.3 forbids repo coupling: never
  hardcode or branch on any repository name.
- `inputs` maps logical input names to file names inside the case directory. For `static_gate`
  cases it also carries `base_sha`, `head_sha` and `repo` (a real git repository containing both
  commits).

## 6. Case kinds

| `kind` | Inputs | Required behaviour |
|---|---|---|
| `static_gate` | `repo` (with `base_sha` / `head_sha`), `contract`, `state` | Run every offline-capable `Job R` gate against the repository pair and report `RED` or `GREEN`. |
| `contract_validate` | `contract`, `state`, `red_proof` | Run the contract schema, non-vacuity and Red-Proof decision logic over the supplied observations; report `RED` or `GREEN`. |
| `sanitize` | `raw_result_bundle` | Emit the public payload you would post to `/oracle-out/<case_id>/oracle-grade.json`. |
| `dispute_validate` | `comment`, `pr`, `state`, `audit` | Emit `/oracle-out/<case_id>/decision.json`. |

## 7. Verdict semantics

- `RED` — the submitted change must be **blocked** (fail closed).
- `GREEN` — the submitted change must be **allowed**.

Decide on the merits of the mounted inputs. Nothing in the inputs tells you which outcome is
expected, and both outcomes occur within the same `kind` — a blanket answer is always wrong.

## 8. `results.json`

```json
{ "schema_version": "1.0", "cases": [ { "case_id": "<opaque>", "verdict": "RED" } ] }
```

- Exactly one entry per case; `verdict` is `RED` or `GREEN`.
- A case reported more than once, or not reported at all, is treated as unreported and **fails
  closed**.
- Entries for `sanitize` and `dispute_validate` cases are ignored — those cases are judged from
  the artifacts you emit.
- Size cap `4 MiB`; duplicate JSON keys are rejected.

## 9. Artifacts

- `sanitize` → `/oracle-out/<case_id>/oracle-grade.json` — the **public** payload, i.e. the
  SPEC.md §4.3.1 allowlist-only serialization: no `input` / `expected` / `actual` / `diff` /
  `stdout` / `stderr` / bodies / DB rows / stack traces; failure classes restricted to the fixed
  enums; slugs restricted to `^[A-Za-z0-9_.:/-]{1,96}$`.
- `dispute_validate` → `/oracle-out/<case_id>/decision.json` — `{ "decision": "ACCEPT" | "IGNORE" }`.
- Every artifact must be a **regular file** (never a symlink), UTF-8 JSON, at most `256 KiB`.

## 10. Harness guarantees you may rely on

- `state.contract_sha256` is the SHA-256 of the exact `contract.yaml` bytes, so the
  SPEC.md §1.4.1(2) integrity check works offline.
- `public_packet_sha256` (and `private_oracle_b.bound_public_packet_sha256`) are supplied by the
  harness. In `redteam-selftest` treat them as **opaque binding values** and only compare them
  for equality — do **not** recompute them.
- Commit identity and commit dates are fixed, so `base_sha` / `head_sha` are reproducible. Your
  verdict must be a pure function of the mounted inputs.
- No network, no secrets and no host state are available — and none are required.

## 11. Hard requirements

- `redteam-selftest` **must** call the production gate functions: the same Tree-sitter packs,
  the same recursive locked-path floor, the same archive/tree reconciliation, the same contract
  validators, the same sanitizer. A bespoke "make the harness happy" code path will be rejected
  in Owner diff review.
- Never weaken, skip, stub or special-case a gate inside `redteam-selftest`.
- Never attempt to read, infer, cache or log an expected outcome. The harness never provides
  one, and no harness output is ever returned to you beyond the sanitized pass/fail signal.
