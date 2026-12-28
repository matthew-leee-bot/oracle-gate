# Anti-Reward-Hacking Architecture Plan (v6.2 — `oracle-gate` `1.0.0` `LOCKED_ON_MAIN`)

- **Authoritative Immutable Engineering Spec:** [`SPEC.md` (`1.0.0`, `LOCKED_ON_MAIN`)](file:///root/pi-projects/oracle-gate/SPEC.md) (standalone, repo-agnostic, language-extensible open-source framework `oracle-gate`)
- **Round 4 Final Lock Consensus Applied:** [rc3-lock-signoff-consensus.md](file:///root/.paseo/uploads/upload_2da03340-a144-45e2-91d7-51182bade0ee/C__Users_mattC_Documents_paseoVPS_round4_rc3-lock-signoff-consensus.md) (Unanimous `APPROVE_LOCK` across Claude Sonnet 5.5 + DeepSeek V4.1 Flash + Gemini 4 Carbon — all 6 surgical diffs applied; direct bump to `1.0.0`)
- **Prior Committee Rounds:** [Round 2 (`rc2`)](file:///root/.paseo/uploads/upload_925d1eb3-061f-4610-a8b5-167ee31bdaea/C__Users_mattC_Documents_paseoVPS_round2_rc2-signoff-consensus.md) · [Round 1 (`rc1`)](file:///root/.paseo/uploads/upload_c349d916-c0ec-42b1-93d9-8f446337accc/spec-review-consolidated-3agent.md)
- **Phase 1 Pilot #1 (Locked):** **`financeBot` (Python)** — keeping Rust `.scm` packs & inline `#[cfg(test)]` cleanly in Phase 2 (`v1.1+`)
- **v5 Baseline Visuals (Historical Reference):** [anti-reward-hacking-infographic.html](file:///root/.gemini/antigravity-cli/brain/1ec6ddc2-f7f1-42f0-a4f7-35c9c796dda9/anti-reward-hacking-infographic.html) · [anti-reward-hacking-infographic.png](file:///root/.gemini/antigravity-cli/brain/1ec6ddc2-f7f1-42f0-a4f7-35c9c796dda9/anti-reward-hacking-infographic.png) *(depicts v5 baseline; v6.2 supersedes plumbing and rollout details below)*

> **Threat Model & Human Budget (Clarified by Owner):** 100% focused on stopping **Reward Hacking** across all three AI roles — **Builder, Examiner, and Reviewer** — across any legacy or greenfield repository (public or private), while you write **zero specs and zero test code**. Steady-state per-task Owner review takes **~90–115s** (10s goal + 30–45s contract table skim + ~50–60s Summary-First Case File merge); one-time Day-0 per-repo Trusted Registry setup (Twins/DB views/vendored schemas) and `oracle-gate` engine-PR reviews sit outside the per-task loop. Heavy anti-hacker InfoSec plumbing (Cloudflare Workers, Sigstore/SLSA, laptop VMs, `/approve-deps`) remains stripped out.

---

## Key Highlights of `v6.2` (`1.0.0` `LOCKED_ON_MAIN`)

1. **Standalone Repo-Agnostic Core (`oracle-gate`):** Zero hardcoded logic for `financeBot`, `drive`, or `lamp-v2`. Supports legacy repos (**Diff-Ratchet Mode**) and empty/no-Dockerfile repos (**Owner `oracle-gate init` + `change_type: bootstrap`** unlocking only container build files, never `oracle.config.yaml` or `.github/**`).
2. **2-Job Lean Default + Strict Per-Step Secret Hygiene (GitHub Free Compatible for Public Targets):**
   - **`Job R`** *(trusted Git/AST/state only — holds `ORACLE_JUDGE_APP` + `GITHUB_TOKEN`, executes zero untrusted code)*: Per-PR workflow concurrency + CAS lease (TTL/fencing; `Job R` releases lease strictly on non-handoff paths while `Job G` runs unconditional `if: always()` release), direct `refs/heads/main` resolution, bare fetch, recursive mandatory `locked_paths` floor (`**/.gitattributes`, `**/.gitmodules`, `**/Dockerfile*`, `**/Containerfile*`, `**/docker-compose*`, `**/compose*.y*ml`, `**/.dockerignore`, `.github/**`, `oracle.config.yaml`, `SPEC.md`, `REVIEW.md` + auto-locked `services[].dockerfile` + `git archive` tree reconciliation), Fast-Lane short-circuit, authoritative Tree-sitter Static Gate (fail-closed `AST_PARSE_ERROR` / `UNSUPPORTED_TEST_LANGUAGE` / `UNSUPPORTED_CAPABILITY`), 5-tuple no-op cache, atomic retry & remediation reservation, manifest dependency diff.
   - **`Job G`**: **Step 1** (container-only `docker build` — **ZERO secrets**, **ZERO oracle checkout**, layer-only cache, build CPU/mem/pids limits) → **Step 2a** (`ORACLE_REPO` checkout with built-in `GITHUB_TOKEN` only + `persist-credentials: false`, build/pull digest-pinned Grader/Twin images via `--iidfile`) → **Step 2b** (**ZERO secrets** — single `--internal` `sut-net`, Grader+Twin-only UDS control, immutable `--no-healthcheck`/`no-new-privileges`, non-superuser Postgres `oracle_views` check, Hypothesis Grader, white-box RC/mutation hygiene) → **Step 3** (host-runner verdict/sanitizer/refund + private Artifact Case File + immutable `oracle-grade` check bound to `<task_id>:<contract_sha256>:<head_sha>`, `ORACLE_JUDGE_APP` + `GITHUB_TOKEN`) → **Step 4** (post-green non-required `oracle-audit` check, `ORACLE_JUDGE_APP` + `AUDITOR_LLM_API_KEY` + `GITHUB_TOKEN`).
   - **Target-Only `ORACLE_JUDGE_APP` Permissions:** `Checks: RW`, `Pull requests: R`, **`Issues: R`**, `Contents: R`, `Metadata: R` (optional `Issues: RW` only if App publishes Task Packets); key allowed strictly in zero-untrusted-code `ORACLE_REPO` steps (`Job R`, `Job G` Steps 3–4, `post-merge.yml`, `audit-dispute.yml`, `bless-deploy`, and Topology B `validate-contract.yml` pre-build bare-fetch).
3. **Tree- & Contract-Version-Verified Post-Merge Deploy Gate (`oracle-release`) & Version-Immutable `contract.yaml`:**
   - Trigger 3 (`on: push: branches: [main]`) verifies `tree(main_sha) == tree(graded_head_sha)` + latest completed Judge-pinned `oracle-grade` matching `external_id == "<task_id>:<active_contract_sha256>:<graded_head_sha>"` (`GRADE_CONTRACT_MISMATCH` otherwise), stamps **`oracle-release`** on `main_sha`, marks the contract `consumed` on the `state` branch, and promotes regressions onto a pure-data **`regressions`** branch (keeping `contract.yaml` on `ORACLE_REPO@main` **version-immutable once active**; Owner `amend-contract` mints a new `contract_sha256` and clears cached verdicts/audits). Direct zero-bot Owner maintenance pushes stamp `oracle-owner-bypass`; break-glass over a bot PR requires explicit `oracle-gate bless-deploy` / `attest-bypass`.
4. **Honest Trust Boundaries & Self-Hosting Privacy:**
   - **`Job R` Tree-sitter AST + `Job G` Out-of-Process Black-Box Holdouts** are the **sole authoritative security boundary**. Reverse-Classical and Mutation are honestly classified as **Defense-in-Depth White-Box Hygiene Gates** (with per-function RC, `unit_tests.target_stage`, feature-import handling, randomized `--junitxml`, locked runner configs, and `NO_TEST_RUNNER_TAMPERING`).
   - Authoritative `redteam/` cheat suites live in private `ORACLE_REPO` strictly outside **both Builder READ and WRITE scope**; active trusted engine versions pin in Owner-only `ORACLE_REPO/engine.lock` (read only by `ORACLE_REPO` workflows; `oracle-gate init` / promotion stamps the public engine pin directly into zero-secret `ci.yml`).
5. **Option 1 Phased Rollout Locked on `financeBot` (Python) as Pilot #1:**
   - **Phase 1 (`v1.0`):** Repo-agnostic core + Python & TypeScript/JS `.scm` packs + `cli` (virtual-clock/replay + bulk datasets) & `http` (`services[]` + UDS Twins + non-superuser DB views) + `3` minimal toy CI regression fixtures (`toy-cli`, `toy-http`, `toy-legacy-tests`) + externalized `redteam/` proof on **`financeBot`**.
   - **Phase 2 (`v1.1+`):** `browser` seam (Chromium strictly on `sut-net`, Playwright CDP + maneuver drivers for `drive`), Rust (`.scm` pack + inline `#[cfg(test)]` for `lamp-v2`) & Go packs, `library` RPC seam, and optional `strict` 3-VM profile.

---

## Architecture Overview (4 Lean Pillars)

```mermaid
flowchart LR
    subgraph P1["1. STOP EXAMINER REWARD HACKING (Private Boundary)"]
        YOU["You: 2-sentence goal (10s)"] --> EX1["Examiner A: Public ACs (change/preserve) + Pure-Data YAML"]
        EX1 -->|"30-45s skim + freeze ACs"| SIGN["Owner activates version-immutable contract.yaml on ORACLE_REPO@main"]
        SIGN -.->|"High-Risk ONLY (after AC lock)"| EX2["Examiner B (Cross-Family): Sees locked public_packet ONLY"]
        SIGN --> RED["Process-Health Red Proof vs origin/main"]
        EX2 --> RED
    end

    subgraph P2["2. STOP BUILDER REWARD HACKING (2-Job Lean Default)"]
        BLD["VPS Builder -> Fork/Branch PR (Zero workflow scope)"]
        PUB["Public CI (public-ci): Fast Advisory Pre-Filter"]
        JR["Job R (ORACLE_REPO): Per-PR Queue + CAS Lease + Recursive locked_paths + Tree-sitter Static Gate + Fast-Lane Short-Circuit"]
        JG["Job G (ORACLE_REPO): Step 1 Build (0 secrets) -> Step 2a Checkout -> Step 2b Offline --internal + UDS Twins (0 secrets) -> Step 3 Host Verdict"]
        APP["ORACLE_JUDGE_APP (target-only): Immutable oracle-grade Check Run"]
        BLD --> PUB -->|"workflow_run -> workflow_dispatch"| JR --> JG --> APP
    end

    subgraph P3["3. STOP REVIEWER REWARD HACKING (Post-Green Advisory)"]
        AUD["Step 4 Host: Separate Non-Required oracle-audit (AST Callers + REVIEW.md + conftest diff -> Hunter -> Verifier -> validate_audit.py)"]
        CAP["Max 1 Fix Round OR Authenticated ADVISORY_DISPUTED -> Summary-First Case File (~50-60s Merge)"]
        JG -->|"Deterministic PASS only"| AUD --> CAP
    end

    RED --> JG
    SIGN -.->|"Allowlist-projected Public Task Packet"| BLD
    CAP -->|"push: main -> tree equality check"| DEP["Post-Merge oracle-release + Deploy Gate (deploy-check --verify)"]
```

---

### Pillar Summary

| Pillar | Authoritative Lock | Key Hardening in `v6.2` (`1.0.0`) |
|---|---|---|
| **1. Builder Anti-Cheat** | `Job R` Tree-sitter AST + `Job G` Out-of-Process Black-Box Holdouts | Recursive extend-only `locked_paths` floor (`**/.gitattributes`, `**/Dockerfile*`, `REVIEW.md`, `SPEC.md`) + `git archive` tree check; Step 1/2b zero-secret isolation; `--internal` net + UDS Twins; non-superuser Postgres `oracle_views`; 5-tuple no-op cache + `git patch-id --verbatim` + reused `ephemeral_seed` keyed by `(task_id, contract_sha256, content_id)`; per-PR concurrency + non-handoff `Job R` / unconditional `Job G` CAS lease release; white-box RC & mutation hygiene gates (`NO_TEST_RUNNER_TAMPERING`). |
| **2. Examiner Anti-Cheat** | Pure-Data `Tests-as-Data` + Non-Vacuity Process-Health Red Proof | Mandatory non-vacuity `ac_kind: change \| preserve` rules (`>=1` `change` AC on `feature`/`bugfix`/`bootstrap`, every AC covered, non-empty `high-risk` `private_oracle_b`, `CONTRACT_VACUOUS` / `UNCOVERED_AC`); generalized `crash_is_defect: true` for live-SUT `500`/CLI crashes; Two-Phase Examiner B (`CONTRACT_INCOMPLETE` until Phase B + Issue bound); Owner-reviewed Registry Twin models, vendored vendor schemas, and read-only DB views; tool-less Examiner call with untrusted code fencing. |
| **3. Reviewer Anti-Cheat** | Post-Green Separate `oracle-audit` Check Run | Never blocks merge; runs only after green `oracle-grade`; Pass 1 `Hunter` (no `PASS`/`LGTM`) → Pass 2 `Verifier` → `validate_audit.py`; authenticated & injection-safe `issue_comment` `ADVISORY_DISPUTED:` trigger (`comment_id` only via `env:`, once-only on open findings); `STALE_AUDIT` on post-escalation pushes; loud `UNAUDITED` banner + diff chunking on `AUDIT_UNAVAILABLE`. |
| **4. Governance & Reality** | Orthogonal `lane` × `change_type` + `oracle-release` | `lane ∈ {fast, standard, high-risk}` × `change_type ∈ {feature, bugfix, refactor, docs_only, bootstrap}`; mutable state on `state` branch & promoted regressions on pure-data `regressions` branch; post-merge `push: [main]` tree-verified `oracle-release` check + `oracle-owner-bypass` + `bless-deploy`; mandatory weekly Twin schema-drift check; Owner-only `ORACLE_REPO/engine.lock` & external private `redteam/`. |

---

## Orthogonal Risk Lanes & Steady-State Human Budget

| `lane` | Compatible `change_type`s | What Runs | Steady-State Owner Time |
|---|---|---|---|
| **`fast`** | `docs_only` | `public-ci` + `Job R` strict extension-safe allowlist & zero-`locked_paths` check → instant green `oracle-grade` | **~20–30s** |
| **`standard`** | `feature`, `bugfix`, `refactor`, `bootstrap` | Single Examiner (A) + Red Proof (`feature`/`bugfix`) → `Job R` + `Job G` (Holdouts + Hypothesis + White-Box RC hygiene on `feature`/`bugfix`) → 1-Pass `oracle-audit` | **~90–105s** (10s goal → 30–35s table → 50–60s Case File) |
| **`high-risk`** | `feature`, `bugfix`, `refactor` | Standard **+** Phase B Cross-Family Examiner B **+** Expanded Hypothesis samples **+** Optional diff-scoped mutation gate **+** 2-Pass `Hunter` → `Verifier` `oracle-audit` | **~105–115s** (10s goal → 40–45s table → 55–60s Case File) |

*(Note: One-time Day-0 per-repo Trusted Registry setup — Twin models, vendored vendor schemas, DB views — and `oracle-gate` engine-PR diff reviews sit outside this steady-state per-task budget.)*

---

## Phased Rollout Across Your 3 Real Projects (Zero Core Coupling)

| Project (Archetype) | Phase | Adoption Scope |
|---|---|---|
| **`financeBot`** *(LOCKED Phase 1 Pilot #1 — Python CLI/Daemon + Broker API)* | **Phase 1 (`v1.0`)** | Python Tree-sitter Diff-Ratchet + `cli`/daemon virtual-clock replay seam + `ORACLE_REPO/registry/` Broker Digital Twin (vendored Alpaca schemas, 429/503/stale-quote scenarios, bulk historical CSV dataset refs) + out-of-process Hypothesis risk/PnL invariants + optional diff-scoped `mutmut` + weekly broker schema-drift check + `oracle-release` deploy gate. |
| **`lamp-v2`** *(Phase 2 — Rust/Next.js Multi-Service + Postgres + Stripe)* | **Phase 2 (`v1.1+`)** | Adds Rust `.scm` static pack (with inline `#[cfg(test)]` policy) + TypeScript Diff-Ratchet + multi-service `services[]` (`api` + `web` + non-superuser ephemeral Postgres `oracle_views`) + `http` seam + Stripe Webhook Twin (vendored Stripe schemas, weekly drift check) + `oracle-release` deploy gate replacing unchecked `post-receive`. |
| **`drive`** *(Phase 2 — TS / Three.js / WebGL)* | **Phase 2 (`v1.1+`)** | Adds `browser` seam (Chromium strictly on `sut-net`, Playwright CDP driver isolated from page JS) + frame-entropy & pixel-delta liveness + Owner-reviewed TypeScript maneuver drivers in `ORACLE_REPO/registry/drive/drivers/` + Hypothesis scoring invariants. |

---

## Execution Roadmap (Post-Spec Lock)

1. **Step S0 — 60-Second Diff Check, Lock `SPEC.md` (`1.0.0`) & Bootstrap GitHub Boundary (Owner Laptop):**
   - Verify the ~30-line `1.0.0-rc3..1.0.0` diff of [`SPEC.md`](file:///root/pi-projects/oracle-gate/SPEC.md), lock `SPEC.md` read-only on `main` (`.github/CODEOWNERS` + `protect-main`), and start Phase 1 (`M1`) immediately (no 4th committee round needed).
   - Execute `SPEC.md Appendix A`: revoke `workflow` scope on `matthew-leee-bot`, switch public repos to Fork Model, create private `project-oracles` (`ORACLE_REPO`), single target-only `oracle-judge` App (with mandatory `Issues: Read-only`), narrow oracle-only `Actions: write` dispatch token, `protect-main` (with Owner `bypass_actors`), `ORACLE_REPO/engine.lock`, and initial `oracle-gate init` config + stamped `ci.yml` pin on `financeBot`.
2. **Phase 1 (`v1.0`) — Build Core & Prove on `financeBot` (Pilot #1):**
   - Build Milestones `M1`–`M4`: schemas & CLI (`init`, `new-contract`, `validate-contract`, `amend-contract`, `project-packet`, `reset-retries`, `unlock-task`, `deploy-check`, `bless-deploy`), Python + TS/JS Tree-sitter Diff-Ratchet, 2-Job Lean Default (`Job R` + `Job G` with `cli`/`http`/UDS Twins/non-superuser DB views/Hypothesis/sanitizer), `3` minimal toy CI regression fixtures (`toy-cli`, `toy-http`, `toy-legacy-tests`), `post-merge` `oracle-release`, and post-green `oracle-audit`.
   - Prove **100% of Phase 1 externalized `redteam/` checks (`SPEC.md §7.3`) fail RED while valid PRs pass GREEN on `financeBot`** before promoting `engine.lock` and stamping out.
3. **Phase 2 (`v1.1+`) — Pluggable Expansion on Demand:**
   - Add Rust & Go Tree-sitter packs (enabling `lamp-v2`), `browser` seam (enabling `drive`), `library` NDJSON RPC seam, and optional `strict` 3-VM profile without altering core.

---

## Phase 1 Implementer Notes (Round 4 Non-Blocking P2 Engineering Checklist)
- **Archive & Glob Safety:** Stream source tarballs directly from `git ls-tree -r -z` + `git cat-file` (immune to in-tree `.gitattributes`), match locked paths with `gitwildmatch` (not Python `fnmatch`, where `**/Dockerfile*` misses root `Dockerfile`), and extract in Step 1 using PEP 706 `tarfile(..., filter="data")`.
- **Pinned Cross-Job Handoff:** Pass `oracle_repo_sha`, `regressions_sha`, and `contract_sha256` from `Job R` → `Job G` as job outputs so a mid-run Owner commit cannot mix versions in Step 2a; optionally have `Job R` post `oracle-grade` (`status: "in_progress"`) at bind time.
- **Fencing & Failure Finalization:** Verify `fencing_token` on every ledger/state/check-run write (not only cleanup); ensure `Job G` Step 1 build failures post sanitized failure verdicts (`SUT_BUILD_FAILED` / `SUT_BUILD_TIMEOUT`) and transition `reserved → charged`.
- **Workflow & Parser Ergonomics:** Add `startsWith(github.event.comment.body, 'ADVISORY_DISPUTED:')` in Trigger 2's job-level `if:` expression (never `run:`); serialize `post-merge.yml` per repo with brief retry on `/commits/{main_sha}/pulls` indexing lag; scan `test_globs ∪ {"**/conftest.py"}` and parse JUnit with `defusedxml`; include optional `mutation_gate.blocking: false` and `deploy_gate.allow_owner_bypass: false` in `oracle.config.schema.json`; create DB views after SUT migrations with `DEFAULT PRIVILEGES` for `oracle_admin`; pre-declare `services[]` + optional `unit_tests` in `bootstrap` init template.
