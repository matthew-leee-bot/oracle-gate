# `oracle-gate` — Immutable Engineering Specification (`SPEC.md`)

- **Document Status:** `LOCKED_ON_MAIN` *(unanimous 3-agent committee `APPROVE_LOCK` after Round 4 surgical diffs 1–6)*
- **Spec Version:** `1.0.0` *(immutable engineering contract for Phase 1 `M1–M4` implementation)*
- **Normative Language:** The key words `MUST`, `MUST NOT`, `REQUIRED`, `SHALL`, `SHOULD`, `SHOULD NOT`, and `MAY` are to be interpreted as described in RFC 2119.
- **Role of This Document:** Single immutable engineering contract shared between the untrusted **Builder** and the trusted **Cross-Family Reviewer / Owner**. No implementation code, workflow, Dockerfile, or runner may deviate from a `MUST` / `MUST NOT` invariant without an Owner-approved spec version bump on `main`.

---

## §0. Purpose, Scope, Validation Archetypes & Configurable Policy Budgets

### §0.1 Problem Statement & Scope
When any autonomous coding agent can see, author, edit, or grade its own evaluation suite, optimizing for a green CI check is systematically easier than satisfying the real engineering requirement. `oracle-gate` is a standalone, repository-agnostic, **language-extensible** open-source verification framework (`v1.0` ships Python and TypeScript/JavaScript Tree-sitter query packs; Phase 2 adds Rust and Go packs, with any language addable via declarative `.scm` packs) that enforces **mechanical Separation of Powers** across all three AI coding roles:

1. **Builder** (writes application code and internal unit tests in an untrusted environment).
2. **Examiner** (authors pure-data declarative behavioral holdout contracts without writing executable code).
3. **Auditor / Reviewer** (performs bounded, post-green cross-family advisory review without merge-blocking bullying or rubber-stamping).

`oracle-gate` MUST support:
- **Both legacy (existing) and greenfield (brand-new) repositories** via Diff-Ratchet Mode (§3.2.3) and Owner `oracle-gate init` + `change_type: bootstrap` (§4.2.1).
- **Both public repositories (Fork Model, GitHub Free+) and private repositories (Restricted-Collaborator Model, GitHub Pro/Team/Enterprise)**.
- **Lean Default plumbing** (fast CI, GitHub-Free compatible, legacy-Dockerfile friendly) with a documented optional Phase-2 **`strict` profile** for high-isolation environments.
- **Zero manual spec or test authoring by the human Owner**, keeping steady-state per-task Owner attention within **~90–115 seconds** (10s goal + 30–45s compact rendered contract table skim + ~50–60s Summary-First Case File merge). One-time Day-0 per-repo Trusted Registry setup (Twin behavior models, vendored vendor schemas, DB views) and `oracle-gate` engine-PR reviews sit explicitly outside the steady-state per-task budget.

### §0.2 Explicit Non-Goals (Threat Model Boundary)
`oracle-gate` is architected specifically to defeat **reward hacking, evaluation tampering, holdout leakage, contract shopping, tautological exam authoring, and sycophantic/looping AI code review**. The following are explicitly outside core scope (and may be layered orthogonally by adopters):
- Compromised Owner workstation or compromised GitHub Owner account credentials.
- Host-kernel container-escape zero-days beyond Docker `--internal` networking, immutable `--no-healthcheck` / `no-new-privileges`, resource limits, and optional `strict` container hardening.
- Software supply-chain signing/provenance pipelines (Sigstore/SLSA attestation), Cloudflare Worker webhook relays, disposable laptop VM cages, or pre-install lockfile `/approve-deps` gates (instead, unexpected manifest dependency additions are surfaced deterministically in the Owner's Private Case File).
- Protecting unrelated host services running on the Builder's own untrusted workstation/VPS.
- GitHub Merge Queue support (explicitly unsupported in `v1.0`).

### §0.3 Zero Repo Coupling & Reference Validation Archetypes
Core `oracle-gate` engine code, schemas, static gates, and container orchestrators **MUST NOT** hardcode any repository name, project identifier, or domain-specific test logic. Adapter completeness is validated across four abstract software archetypes phased cleanly across `v1.0` and `v1.1+`:

| Archetype | Software Shape | Primary Seam(s) | Phase | Typical Reward-Hacking Failure Modes |
|---|---|---|---|---|
| **A — Stateful CLI / Daemon & Data/Risk Engine** | Batch/CLI tools, long-running watchdogs/daemons, risk calculators, ETL pipelines | `cli` (+ virtual-clock/replay seam + `http` Digital Twin + bulk dataset refs) | **Phase 1 (`v1.0`)** | Hardcoded sample inputs, fabricated quotes/state, deleted regression suites, real-time sleep evasion |
| **B — Multi-Service HTTP / Webhook / DB Backend** | Multi-container REST/GraphQL APIs + web apps + DB + third-party webhooks | `http` (`services[]` + declarative Twins + non-superuser DB views) | **Phase 1 (`v1.0`)** | Fake HTTP `200` stubs without DB writes, regex-grepping `src/` files instead of runtime checks, unchecked deploy hooks |
| **C — Interactive Browser / 3D WebGL Frontend** | SPAs, HTML5 Canvas / WebGL / Three.js applications | `browser` (isolated Chromium on `sut-net` + Playwright CDP + liveness + maneuver drivers) | **Phase 2 (`v1.1+`)** | Claiming visual/physics passes without rendering, blank/static frames, DOM-only shortcuts |
| **D — Pure Library / Package / SDK** | Python packages, TypeScript/Node libraries, crates/modules without a server binary | `library` (out-of-process stateless RPC shim over JSON-serializable exports) | **Phase 2 (`v1.1+`)** | In-process monkey-patching of test runner/clock/equality, global-state cross-test leakage |

### §0.4 Configurable Policy Budgets (Justified Defaults, Not Rigid Magic Numbers)
All operational limits are configurable policy parameters under `budgets.*` (with lane-specific overrides under `budgets.by_lane.{standard, high-risk}`) in `oracle.config.yaml`, clamped by framework safety ceilings and anchored to three explicit engineering constraints. Fixed external platform identifiers (such as GitHub Actions' built-in integration ID `15368`) and non-overridable safety flags (`--no-healthcheck`, `no-new-privileges`) are protocol/safety constants rather than policy budgets.

1. **Human Cognitive Scan Constraint:** Human defect detection on declarative contracts degrades into rubber-stamping when review payloads exceed ~1 screen (~30–45s active scan for contract sign-off, ~50–60s for Case File merge).
2. **Adaptive Leakage Constraint:** Limiting grading retries alongside category/invariant-only diagnostics, seed reuse on refunded rebases, and fresh per-run randomized property draws prevents a Builder from reconstructing or fitting hidden holdouts across retries.
3. **Guaranteed Loop-Termination Constraint:** Every Builder↔CI and Builder↔Auditor loop carries a mechanically enforced finite ceiling so token/cost spirals cannot occur.

| Config Key (`oracle.config.yaml`) | Governing Constraint | Default | Allowed Range | Enforcement Point |
|---|---|---|---|---|
| `budgets.max_acceptance_criteria` | Human Cognitive Scan | `5` | `1..10` | Contract schema validator (`ORACLE_REPO`) |
| `budgets.max_contract_rows_per_examiner` | Human Cognitive Scan | `12` | `1..25` | Contract schema validator (per Examiner A and B independently; excess coverage MUST use `property_generators`) |
| `budgets.max_public_smoke_examples` | Adaptive Leakage | `2` | `0..3` | Public Task Packet allowlist projection |
| `budgets.by_lane.standard.max_grading_retries_per_task` | Adaptive Leakage + Termination | `3` | `1..5` | Per-task CAS ledger in `ORACLE_REPO` (§5.1) |
| `budgets.by_lane.high-risk.max_grading_retries_per_task` | Adaptive Leakage + Termination | `2` | `1..5` | Per-task CAS ledger in `ORACLE_REPO` (§5.1) |
| `budgets.max_free_regrades_per_task` | Adaptive Leakage + Quota | `3` | `1..5` | Per-task CAS ledger (caps refunded rebase regrades) |
| `budgets.by_lane.standard.property_samples_regression` | Deterministic Regression Coverage | `32` | `8..512` | Hypothesis Grader (contract-hash seed) |
| `budgets.by_lane.high-risk.property_samples_regression` | Deterministic Regression Coverage | `64` | `8..512` | Hypothesis Grader (contract-hash seed) |
| `budgets.by_lane.standard.property_samples_ephemeral` | Adaptive Leakage Anti-Fit | `32` | `8..512` | Hypothesis Grader (fresh CSPRNG per charged attempt) |
| `budgets.by_lane.high-risk.property_samples_ephemeral` | Adaptive Leakage Anti-Fit | `64` | `8..512` | Hypothesis Grader (fresh CSPRNG per charged attempt) |
| `budgets.max_audit_remediation_rounds` | Loop Termination | `1` | `0..1` (`2` opt-in) | Atomic reservation in `Job R` + Auditor state machine |
| `budgets.max_sut_build_seconds` | Resource Termination | `600` | `60..1800` | `Job G` Step 1 container build deadline |
| `budgets.max_grade_seconds` | Resource Termination | `300` | `30..1200` | `Job G` Step 2b grading deadline |
| `budgets.max_case_timeout_seconds` | Resource Termination | `30` | `1..120` | Per-case invocation deadline |
| `budgets.sanitizer_max_slug_chars` | Sanitizer Hygiene | `96` | `32..128` | Non-Leaking Diagnostic Sanitizer (§4.3) |

---

## §1. Threat Model, Principals & GitHub Execution Isolation

### §1.1 Principals & Exact Privilege / Secret Matrix
Because GitHub App permissions are configured **app-wide** (not per installed repository), `oracle-gate` **MUST NOT** install the same GitHub App on both `TARGET_REPO` and `ORACLE_REPO` with asymmetric write permissions. Privileges are separated across **one target-only GitHub App**, built-in `GITHUB_TOKEN`s, and **one narrow oracle-only dispatch credential**:

| Principal | Execution Host / Steps | Target Repo Access | Private Oracle Repo Access | Secret Storage & Exact Step Exposure | Prohibited Actions |
|---|---|---|---|---|---|
| **Trusted Owner (`OWNER`)** | Owner's trusted workstation / GitHub Web & CLI | Admin / Owner | Admin / Owner | Full admin | N/A (root of trust) |
| **Untrusted Builder (`BUILDER`)** | Untrusted VPS / agent host | **Public:** None (pushes to Fork only)<br>**Private (Pro+):** `Write` collaborator, **zero `workflow` scope** | **NONE** (HTTP 404/403 — zero read AND zero write) | **NONE** | Editing workflows, reading holdouts or `redteam/`, minting Judge checks, setting trusted lanes, resetting retries |
| **Examiner (`EXAMINER`)** | **GitHub Free:** Owner workstation ONLY (no push token)<br>**Pro+ Optional:** `ORACLE_REPO` draft PR branch (`contracts/<repo>/<task>/**` only, zero `workflow` scope) | Read-only (`@main`) | **Free:** Local draft only; `OWNER` commits to `main`<br>**Pro+:** Draft PR restricted to `contracts/**` | Model API key only (never Judge App key) | Writing executable test code, raw SQL, or Twin route handlers; touching `TARGET_REPO` directly |
| **Dispatch Credential (`ORACLE_DISPATCH_TOKEN`)** | `target-repo@main` `dispatch-oracle.yml` ONLY | **NONE** (not installed on `TARGET_REPO`; PR/commit queries use target's built-in `GITHUB_TOKEN`) | `Actions: Read & write` ONLY on `ORACLE_REPO` (`workflow_dispatch`; **ZERO `Contents` access**) | Lean Default (Public Free): `target-repo` secret (invisible to fork `pull_request`)<br>Topology B / `strict` (Pro+): `main`-locked `oracle-dispatch` Environment | **NO `Checks` or `Contents` on `TARGET_REPO`**; **NO `Contents` on `ORACLE_REPO`** |
| **Judge App (`ORACLE_JUDGE_APP`)** | Strictly zero-untrusted-code `ORACLE_REPO` steps: **`Job R`**, **`Job G` Steps 3–4**, **`post-merge.yml`**, **`audit-dispute.yml`**, **`bless-deploy`** (workflow dispatch), and the **pre-build target bare-fetch stage of `validate-contract.yml`** for private Topology B targets (downscoped to `{ contents: "read" }`). **NEVER** in `Job G` or `validate-contract.yml` Step 1, Step 2a, or Step 2b, or any untrusted build/Red-Proof container! | Installed on **`TARGET_REPO` ONLY**: `Checks: RW`, `Pull requests: R`, **`Issues: R`**, `Contents: R`, `Metadata: R` *(upgrade to `Issues: RW` ONLY if App publishes Public Task Packets instead of Owner CLI)* | **NOT installed on `ORACLE_REPO`** (`ORACLE_REPO` writes use its built-in `GITHUB_TOKEN`) | Exclusively inside `ORACLE_REPO` (step-scoped ONLY in the allowed zero-untrusted-code steps above; `main`-locked `oracle-grader` Environment on Pro+) | Private key MUST NEVER exist in `TARGET_REPO`, `Job G` or `validate-contract.yml` Step 1 / Step 2a / Step 2b, or any untrusted container; MUST NOT be granted `Contents: RW` on `TARGET_REPO` |
| **Adversarial Auditor (`AUDITOR`)** | Strictly **`Job G` Step 4** (post-green host-runner step ONLY) | None (receives read-only Context Pack) | Read-only case inputs | `AUDITOR_LLM_API_KEY` step-scoped ONLY in `Job G` Step 4 | Hard-blocking merges; reading untrusted PR prose; running during deterministic failures |

> **Multi-Repo Token Downscoping Rule:** Whenever `ORACLE_JUDGE_APP` is installed on multiple target repositories, every trusted `ORACLE_REPO` step MUST mint a short-lived installation token downscoped strictly to the single target repository and exact minimal permissions within the ceiling `{ checks: "write", pull_requests: "read", issues: "read", contents: "read" }` via `POST /app/installations/{installation_id}/access_tokens` *(further narrowed per step, e.g., `{ contents: "read" }` for `validate-contract.yml` bare fetch; never `issues: "write"` unless App publishes Task Packets)*.

### §1.2 Supported Repository Topologies & GitHub Plan Matrix

| Target Repo Visibility | GitHub Plan Tier | Supported? | Builder Access Model | Environments (`deployment_branch_policy`) | Examiner Commit Model |
|---|---|---|---|---|---|
| **Public Target Repo** + Private `ORACLE_REPO` | **GitHub Free**, Pro, Team, Enterprise | **YES (Topology A — Fork Model)** | Zero collaborator rights on `TARGET_REPO`; pushes strictly to `bot-user/<target-repo>` fork (zero `workflow` scope) | **Optional** (not available on Free private `ORACLE_REPO`; public fork `pull_request` workflows receive zero repo secrets by GitHub design) | **Free:** Examiner runs locally on Owner laptop (zero `ORACLE_REPO` push token); only `OWNER` commits to `ORACLE_REPO@main`.<br>**Pro+:** Optional remote draft PRs (zero `workflow` scope + ruleset + path lock). |
| **Private Target Repo** + Private `ORACLE_REPO` | **GitHub Pro, Team, Enterprise** | **YES (Topology B — Restricted Collaborator)** | `Write` collaborator ONLY (never `Maintain`/`Admin`), zero `workflow` scope (`workflows: none`) | **MANDATORY** (`main`-locked `oracle-dispatch` Environment on `TARGET_REPO` + `oracle-grader` Environment on `ORACLE_REPO`) | Local Owner laptop OR Pro+ ruleset-locked draft PRs (`contracts/<repo>/<task>/**` only). |
| **Private Target Repo** | **GitHub Free** | **UNSUPPORTED** | N/A — GitHub Free cannot enforce Repository Rulesets or `main`-locked Environments on private repositories. | N/A | N/A (upgrade to Pro/Team/Enterprise, or make target repo public under Topology A). |

#### §1.2.1 Topology A — Public Target Repository (Fork Model)
- `BUILDER` (`bot-user`) MUST have **zero collaborator access** on `owner/target-repo`.
- `owner/target-repo` Actions fork approval policy SHOULD be set to *"Require approval for first-time contributors"* (rather than *"all outside collaborators"*) and verified on a live sandbox test PR so that once the Owner approves the bot's very first PR, subsequent bot PRs run AFK without manual pause.
- Because `bot-user` has zero write rights on `owner/target-repo`, it cannot push branches, edit workflows, apply labels, or create commit statuses on `owner/target-repo`.

#### §1.2.2 Topology B — Private Target Repository (Restricted-Collaborator Model, Pro/Team/Enterprise)
Mandatory countermeasures neutralizing residual `Write`-collaborator capabilities:
1. *Workflow tampering:* Rejected server-side by GitHub when the bot token lacks `workflow` scope.
2. *Spoofed Commit Statuses:* Neutralized by `protect-main` pinning `oracle-grade` strictly to `integration_id: <ORACLE_JUDGE_APP_ID>` (§1.3.3).
3. *Spoofed PR/Issue Labels:* Neutralized by never trusting PR/Issue labels or PR body metadata without Owner-identity / `ORACLE_REPO` contract verification (§5.1).
4. *Same-Repo `pull_request` Secret Exposure:* `TARGET_REPO` MUST store **ZERO repository-level oracle/dispatch secrets** under Topology B. `ORACLE_DISPATCH_TOKEN` MUST reside strictly inside a **`main`-locked GitHub Environment** (`oracle-dispatch`), mechanically denied by GitHub to `refs/pull/<N>/merge`.
5. *Direct `main` Push / Force-Push:* Blocked by `protect-main` ruleset (`deletion`, `non_fast_forward`, `pull_request`).
6. *Non-`main` `push` Trigger Abuse:* Privileged workflows MUST NOT trigger on `push` to non-`main` branches (Trigger 3 fires strictly on `push: branches: [main]`).

### §1.3 Two-Workflow Handshake, Post-Merge Trigger & App-Pinned Check Binding

```mermaid
sequenceDiagram
    autonumber
    actor Builder as Untrusted Builder
    participant Target as Target Repo (Public or Private)
    participant Bridge as dispatch-oracle.yml (@main, NO checkout)
    participant JobR as ORACLE_REPO Job R (Judge Key + GITHUB_TOKEN; 0 untrusted code)
    participant JobG as ORACLE_REPO Job G (Step 1 & 2b: ZERO secrets)
    participant Judge as ORACLE_JUDGE_APP (target-only, integration_id pinned)

    Builder->>Target: Open/update PR (fork or non-main branch)
    Target->>Target: Workflow 1: "Public CI" (job: "public-ci", ZERO secrets, read-only)
    Target-->>Target: public-ci succeeds (advisory pre-filter)
    Target->>Bridge: Trigger 1: workflow_run (github.ref=refs/heads/main)
    Note over Target,Bridge: Uses target GITHUB_TOKEN to resolve PR via head_sha; dispatches workflow_dispatch via oracle-only Actions:write token
    Bridge->>JobR: workflow_dispatch (grade.yml @main, per-PR concurrency queue)
    JobR->>JobR: CAS lease + direct refs/heads/main + recursive locked_paths + Tree-sitter + archive tree check + atomic retry/remediation reserve
    alt Fast Lane (100% extension-safe docs, 0 locked_paths)
        JobR->>Judge: Mint green "oracle-grade" Check Run (short-circuit)
    else Standard / High-Risk / Bootstrap
        JobR->>JobG: Pass sterile sut-source.tar.zst (+ rc-source) + sha256 (retention: 1d)
        JobG->>JobG: Step 1 (ZERO secrets, ZERO oracle): container-only docker build (services[] + test stage)
        JobG->>JobG: Step 2a (GITHUB_TOKEN only, persist-credentials: false): checkout ORACLE_REPO + regressions; pull/build digest-pinned Grader/Twins (--iidfile)
        JobG->>JobG: Step 2b (ZERO secrets): single --internal sut-net + UDS Twins + non-superuser DB views + Hypothesis + White-Box RC/Mutation
        JobG->>JobG: Step 3 (Judge Key + GITHUB_TOKEN): Re-verify head_sha/main + Sanitizer + upload private Artifact Case File (14d) + release CAS lease
        JobG->>Judge: POST immutable "oracle-grade" Check Run (bound to head_sha)
        opt Deterministic oracle-grade == PASS (Standard / High-Risk)
            JobG->>JobG: Step 4 (Judge Key + LLM Key + GITHUB_TOKEN): AST Context Pack + conftest diff -> Cross-Family Hunter/Verifier -> validate_audit.py
            JobG->>Judge: POST separate non-required "oracle-audit" Check Run
        end
    end
    Note over Target,Bridge: On Merge to main -> Trigger 3: push [main] -> post-merge.yml verifies tree(main_sha)==tree(graded_head_sha) -> stamps "oracle-release" + consumes state + promotes regressions branch
```

#### §1.3.1 Workflow 1 — Unprivileged Public Gate (`target-repo/.github/workflows/ci.yml`)
- **Mandatory Exact Names:** Workflow `name: Public CI` and required job `name: public-ci` (matched exactly by `dispatch-oracle.yml` and `protect-main`'s `integration_id: 15368` check).
- Trigger: `on: pull_request` (targeting `main`).
- Permissions: `permissions: { contents: read }`. MUST NOT declare an `environment:` block and MUST NOT reference any secret.
- Scope: Fast, non-secret pre-filter — build/lint, advisory Tree-sitter Static Policy Gate (using the pinned public `oracle-gate` commit SHA / container digest stamped directly into `ci.yml` by `oracle-gate init` or Owner engine promotion; `ci.yml` MUST NOT access private `ORACLE_REPO` or hold any secrets at runtime), and Builder-owned unit tests.
- **Not a Security Boundary:** Because `ci.yml` runs PR-controlled build/test scripts, its exit codes and artifacts MUST NEVER be trusted by Workflow 2 or `ORACLE_REPO`.

#### §1.3.2 Workflow 2 — Minimal Privileged Bridge (`target-repo/.github/workflows/dispatch-oracle.yml`)
- Resides strictly on `target-repo@main`.
- **Three Minimal Triggers (All Evaluating on `main`):**
  1. **Trigger 1 — PR Grading (`on: workflow_run`):** `workflows: ["Public CI"]`, `types: [completed]`, guarded by `event == 'pull_request'` AND `conclusion == 'success'`. Resolves PR strictly via target's built-in `GITHUB_TOKEN` (`pull-requests: read`) querying `GET /repos/{owner}/{repo}/pulls?state=open&base=main&head={head_owner}:{head_branch}` where `pr.head.sha === head_sha` (fork-safe; never uses `workflow_run.pull_requests`), and dispatches `grade.yml` (`ref: "main"`, inputs `{ target_repo, pr_number, head_sha, ci_run_id }`).
  2. **Trigger 2 — Authenticated, Injection-Safe Dispute (`on: issue_comment`, `types: [created]`):**
     - Guarded strictly by `github.event.issue.pull_request != null` AND `(github.event.comment.user.login == github.event.issue.user.login || github.event.comment.user.login == vars.OWNER_LOGIN)` (blocking random internet users on public repos from triggering Actions runs).
     - **Shell-Injection Prohibition:** Workflow 2 **MUST NOT** interpolate `${{ github.event.comment.body }}` into any `run:` block! It passes **ONLY** numeric `comment_id` (`github.event.comment.id`) and `issue_number` (`github.event.issue.number`) via `env:` to dispatch `audit-dispute.yml` in `ORACLE_REPO`, where `ORACLE_REPO` fetches and authenticates the comment body via REST API (§6.3).
  3. **Trigger 3 — Post-Merge Consumption & Release Attestation (`on: push`, `branches: [main]`):**
     - Runs directly on `refs/heads/main` (satisfying `main`-locked `environment: oracle-dispatch`; **MUST NOT** use `pull_request: [closed]`).
     - Dispatches `post-merge.yml` in `ORACLE_REPO` with `{ target_repo, main_sha: github.sha, before_sha: github.event.before }`.
- **Zero Untrusted Checkout Rule:** Workflow 2 **MUST NOT** call `actions/checkout` and **MUST NOT** execute any script or composite action from `target-repo`.
- **Secret Scoping:** Unlocks `ORACLE_DISPATCH_TOKEN` (`Actions: write` on `ORACLE_REPO` ONLY) via `environment: oracle-dispatch` (`main`-locked, mandatory on Topology B / Pro+, optional on Public Free).

#### §1.3.3 App-Pinned `protect-main` Ruleset & Anti-TOCTOU Verification
- `target-repo`'s `protect-main` Repository Ruleset MUST enforce:
  - `strict_required_status_checks_policy: true` (PR branch MUST include latest `main` before merge).
  - `required_status_checks`:
    - `{ context: "oracle-grade", integration_id: <ORACLE_JUDGE_APP_ID> }`
    - `{ context: "public-ci", integration_id: 15368 }` *(GitHub Actions built-in protocol ID)*.
  - `oracle-audit` and `oracle-release` MUST **NOT** be added to PR `required_status_checks` (`oracle-audit` is strictly advisory; `oracle-release` is stamped post-merge onto `main_sha`).
  - Active rules: `deletion`, `non_fast_forward`, `pull_request`, plus Owner-only `bypass_actors` (§1.5).
- **Pre-Sign Re-Verification (Anti-TOCTOU):** Immediately before `ORACLE_JUDGE_APP` posts `oracle-grade` on `head_sha`, `Job G` Step 3 MUST re-query GitHub REST API to confirm:
  1. `pr.state == "open"` and `pr.head.sha === graded_head_sha` (if superseded by a newer push, discard computed verdict, post `SUPERSEDED_BY_NEW_PUSH` without minting green, and refund slot).
  2. `refs/heads/main` still equals `graded_base_sha` (if `main` moved mid-run, discard computed verdict before refunding, post `STALE_BASE_REBASE_REQUIRED`, and refund slot).
  3. Set `external_id: "<task_id>:<contract_sha256>:<head_sha>"` *(or `"dep-update:<regressions_sha>:<head_sha>"` / `"fast-lane:<head_sha>"` where applicable)* as **audit correlation & post-merge version-binding metadata** (merge enforcement comes from `integration_id` pinning + `head_sha` + `strict_required_status_checks_policy`).

### §1.4 Build-Time & Runtime Isolation: Lean Default (2-Job, `v1.0`) + Optional `strict` Profile (Phase 2)

| Dimension | **Lean Default (`v1.0` — GitHub Free+ & Legacy-Friendly)** | **Optional `strict` Profile (Phase 2 `v1.1+`; fails closed in `v1.0`)** |
|---|---|---|
| **Runner Requirement** | GitHub-hosted ephemeral runners (or JIT-ephemeral single-use self-hosted runners ONLY; persistent shared runners forbidden) | Same |
| **Pipeline Jobs** | **2 Jobs (`Job R` → `Job G`):** `Job R` stages sterile source + static gate; `Job G` Step 1 builds untrusted images with **0 secrets / 0 oracle**, Step 2a checks out oracle (`GITHUB_TOKEN` only), Step 2b grades offline (**0 secrets**), Steps 3–4 run online host verdict & audit. **Zero multi-GB `docker save/load`.** | **3 Separate VMs (`Job R` → `Job B` → `Job G`):** Credential-free `Job B` pushes images to an Owner-paid private OCI registry; `Job G` pulls by digest. |
| **Git Staging** | Hook-free bare fetch + direct `refs/heads/main` `is-ancestor` check + `git archive <head_sha>` reconciled against `git ls-tree -r -z` | Optional `git merge-tree --write-tree` + symlink escape audit |
| **Twin Networking** | **Single `--internal` Docker network (`sut-net`)** + **Grader↔Twin Unix-Domain Socket (UDS)** mounted ONLY into Grader & Twin containers (zero TCP control port; mandatory default on Linux runners) | Dual `--internal` networks (`sut-net` / `control-net`) with explicit interface-IP binding OR UDS |
| **Container Flags** | **Immutable Constants (Always ON):** `--network=sut-net`, `--no-healthcheck`, `--security-opt=no-new-privileges:true`, `--memory`, `--cpus`, `--pids-limit`, zero host/oracle mounts.<br>**Opt-in per legacy repo:** `--user <non_root>`, `--read-only`, `--cap-drop=ALL`. | All hardening flags mandatory (`--user`, `--read-only`, `--cap-drop=ALL`, plus immutable constants). |
| **Environments & Apps** | 1 target-only `ORACLE_JUDGE_APP` + oracle-only `Actions: write` PAT; Environments optional by plan tier | Mandatory `main`-locked Environments (`oracle-dispatch` + `oracle-grader`) + oracle-only Dispatch App |

#### §1.4.1 `Job R` — `resolve-and-stage` (Trusted Metadata, Per-PR Queue, CAS Lease, Recursive `locked_paths` & Authoritative Static Gate)
Executes strictly trusted `ORACLE_REPO@main` code (`ORACLE_JUDGE_APP` key + `GITHUB_TOKEN`; zero untrusted code executed):
1. **Per-PR Concurrency Queue + Defense-in-Depth CAS Lease:**
   - `grade.yml` MUST declare **per-PR** concurrency (never repo-wide):
     ```yaml
     concurrency:
       group: "grade-${{ inputs.target_repo }}-pr-${{ inputs.pr_number }}"
       cancel-in-progress: false
     ```
     *(Preserves active run while collapsing intermediate pending pushes `C1 → C2 → C3` so the newest head always grades and unrelated PRs never block one another.)*
   - `Job R` acquires a defense-in-depth CAS lease in `ORACLE_REPO`'s `state` branch (`state/<target-repo>/<task-id>.json`) with `{ lease_run_id, head_sha, acquired_at, lease_expires_at, fencing_token }` (`TTL > max_sut_build_seconds + max_grade_seconds`, default `TTL = build + grade + 180s`). If a prior lease is expired, `Job R` reclaims it only after querying Check Runs to confirm whether the dead run already posted a verdict before deciding refund eligibility. **`Job G` MUST run an unconditional `if: always()` lease-release cleanup step matching `fencing_token`. `Job R` MUST run an `if: always()` cleanup step that releases the lease strictly when NO handoff to `Job G` occurs (`job.status != 'success'` or Fast-Lane short-circuit / `skip_job_g == 'true'`); on normal handoff, `Job R` MUST retain the lease until `Job G` completes.** Owner emergency recovery is provided via `oracle-gate unlock-task --repo <repo> --task <task_id>`.
2. **Contract Resolution, Version Integrity, Phase-B Completeness & Lazy Consumption:**
   - Resolves PR metadata via downscoped `ORACLE_JUDGE_APP` token (`pull_requests: read`, `issues: read`), checks `state/<target-repo>/<task-id>.json` lifecycle state (lazy consumption: if bound PR is already merged or closed, fail with `CONTRACT_NOT_ACTIVE` regardless of post-merge hook delivery), verifies **`sha256(contract.yaml) == state.contract_sha256`** (rejecting any unrecorded drift), verifies `target_issue_number` authorship (`OWNER` or `ORACLE_JUDGE_APP[bot]`), enforces single bound PR, rejects `high-risk` contracts lacking bound `private_oracle_b` or `target_issue_number` with **`CONTRACT_INCOMPLETE`**, and checks optional `allowed_path_globs`.
3. **Hook-Free Bare Fetch & Direct `refs/heads/main` Resolution:**
   - Fetches `refs/heads/main` and `refs/pull/<pr_number>/head` into a bare repo (`-c core.hooksPath=/dev/null -c core.fsmonitor=false -c core.symlinks=false -c protocol.file.allow=never`).
   - Resolves **`graded_base_sha := git rev-parse refs/heads/main` directly** (never trusting `GET /pulls`'s lazily updated `pr.base.sha`). Verifies `rev-parse refs/pull/<pr_number>/head === head_sha`.
   - Loads `oracle.config.yaml` and `REVIEW.md` **strictly from `graded_base_sha`**. If `oracle.config.yaml` is missing at `graded_base_sha`, fails closed immediately with **`MISSING_BASE_CONFIG`** (§4.2.1).
   - Hard-fails with **`UNSUPPORTED_CAPABILITY`** if any Phase-2 capability (`security.profile: strict`, `rust`/`go` languages, `browser`/`library` seams, `cargo-mutants`/`stryker`) is selected in `v1.0`.
   - Runs `git merge-base --is-ancestor <graded_base_sha> <head_sha>`: if false, immediately posts `STALE_BASE_REBASE_REQUIRED` **without charging a retry**.
4. **Non-Removable Recursive `locked_paths` Floor & Fast-Lane Short-Circuit:**
   - Computes effective locked paths as an **extend-only floor**:
     `EFFECTIVE_LOCKED_PATHS = FRAMEWORK_MANDATORY_LOCKED_PATHS ∪ base_config.security.locked_paths ∪ auto_locked_service_build_files`
   - `FRAMEWORK_MANDATORY_LOCKED_PATHS` MUST always include recursive/any-depth patterns:
     `**/.gitattributes`, `**/.gitmodules`, `**/Dockerfile*`, `**/Containerfile*`, `**/docker-compose*`, `**/compose*.y*ml`, `**/.dockerignore`, `.github/**`, `oracle.config.yaml`, `SPEC.md`, `REVIEW.md`, plus root test-runner configs (`pytest.ini`, `vitest.config.*`, `jest.config.*`).
   - Automatically unions every `base_sha` `services[].dockerfile` path and its build context's `.dockerignore`.
   - Runs `git diff-tree -r --no-renames --name-status -z <graded_base_sha> <head_sha>` to test **both** old and new paths against `EFFECTIVE_LOCKED_PATHS` (strictly overriding `fast_lane_allowlist`).
   - `change_type: bootstrap` unlocks **ONLY** container build files (`**/Dockerfile*`, `**/Containerfile*`, `**/docker-compose*`, `**/compose*.y*ml`, `**/.dockerignore`) — NEVER `oracle.config.yaml`, `.github/**`, `SPEC.md`, `REVIEW.md`, `**/.gitattributes`, or `**/.gitmodules`. Contract `allowed_unlocked_paths` may unlock ONLY repo-added extra locked paths **outside** `FRAMEWORK_MANDATORY_LOCKED_PATHS`.
   - **Fast-Lane Short-Circuit:** If `lane == "fast"` (`change_type == "docs_only"`), verifies 100% of changed paths match extension-safe `fast_lane_allowlist` and 0 match `EFFECTIVE_LOCKED_PATHS` or executable/doctest patterns, skips `Job G`, releases lease, and immediately mints a green `oracle-grade` Check Run bound to `head_sha`.
5. **No-Op Cache, Content-Exact Rebase Check & Atomic Retry / Remediation Reservation:**
   - **No-Op Push Cache:** Requires **ALL FIVE** ledger keys to match before re-posting cached `last_verdict` without running `Job G`: `graded_base_sha`, `tree(head_sha)`, `contract_sha256`, `regressions_sha`, and `engine_lock_sha`. Any mismatch forces a full regrade (contract-amendment refund still applies).
   - **Content Identity:** Computes exact content fingerprint via **`git patch-id --verbatim`** (or manifest hash over changed paths, file modes, and blob/submodule OIDs — never whitespace-stripping `--stable`).
   - **Rebase Eligibility:** Free regrade permitted ONLY when `graded_base_sha != state.last_graded_base_sha` AND content identity matches AND no prior failure occurred on `graded_base_sha` AND `free_regrades_used < budgets.max_free_regrades_per_task`. In that case, `Job R` passes the ledger-recorded **`ephemeral_seed`** for that `(task, content_id)` to `Job G` (never drawing a fresh CSPRNG seed!).
   - **Atomic Remediation Reservation:** If prior `oracle-grade` passed AND `oracle-audit` is `FINDINGS_OPEN` at `audited_head_sha` AND `audit_remediation_attempts_used < budgets.max_audit_remediation_rounds`, `Job R` atomically increments `audit_remediation_attempts_used` **right here in `Job R`** (regardless of whether `Job G` subsequently passes or fails!) without charging a grading retry.
   - **Idempotent Ledger Events:** Otherwise, `Job R` records an idempotent ledger entry keyed by `(attempt_id, run_id)` transitioning `reserved → charged | refunded`, enforcing `retries_used <= max_grading_retries_per_task` (`RETRY_BUDGET_EXHAUSTED` if exceeded).
6. **Authoritative Tree-sitter Static Policy Gate & Dependency Diff:**
   - Executes Tree-sitter Static Policy Gate (§3.2) directly on Git blob objects between `graded_base_sha` and `head_sha` (fail-closed on `AST_PARSE_ERROR` and `UNSUPPORTED_TEST_LANGUAGE`).
   - Enforces `unit_tests.require_tests_on_feature_bugfix` (§4.2.2) when `change_type ∈ {feature, bugfix}`.
   - Computes deterministic manifest/lockfile dependency additions (`package.json`, `pyproject.toml`, `requirements*.txt`, `Cargo.toml`, `go.mod`, lockfiles) + `conftest.py` diff flags for the Private Case File & Auditor Context Pack.
7. **Reconciled Sterile Archive Export:**
   - Exports `sut-source.tar.zst` (and `rc-source.tar.zst` when RC applies) using `retention-days: 1`, **neutralizing `.gitattributes` `export-ignore`/`export-subst`** (building tar strictly from `git ls-tree -r -z <head_sha>` blob objects or verifying `-c core.attributesfile=/dev/null` output) and reconciling the archive manifest 1-to-1 against `git ls-tree -r -z <head_sha>` — failing closed with **`ARCHIVE_TREE_MISMATCH`** on any missing, extra, ignored, or substituted file.

#### §1.4.2 `Job G` — `build-and-grade` (Strict Per-Step Secret Separation & Offline Container Sandbox)
`Job G` **MUST NOT** declare job-level `env:` secrets. Every step receives strictly the minimum credential required for that step:

1. **Step 1 — Container-Only Untrusted Build (`SECRETS: NONE`, `ORACLE_REPO: NOT CHECKED OUT`):**
   - Downloads `sut-source.tar.zst` (and `rc-source.tar.zst`), verifies SHA-256 against `Job R`, extracts into an isolated workspace.
   - **Normative Container-Only Build Rule:** Zero untrusted build commands run directly on the runner host VM; all builds run strictly inside `docker build` containers with CPU/memory/pids limits enforced (`--memory`, `--cpus` / BuildKit limits), NO `--secret`, NO `--ssh`, NO `--allow network.host`, NO host mounts, and **layer-only GHA cache (`mode=min`, isolated scope `sut-<target-repo>`, NO cross-task mutable `--mount=type=cache`)**.
   - Builds every service image in `base_sha`'s `services[]` plus optional `unit_tests.target_stage` (for white-box RC/head unit tests) and `rc-image`.
2. **Step 2a — Trusted Oracle Checkout & Digest-Pinned Trusted Images (`SECRETS: ORACLE_REPO GITHUB_TOKEN ONLY`):**
   - Checks out `ORACLE_REPO@main` (and pure-data `ORACLE_REPO@regressions`) with `persist-credentials: false`, verifying pinned engine commit/digest against Owner-only `ORACLE_REPO/engine.lock` (§7.1).
   - Pulls/builds digest-pinned trusted Grader & Digital Twin images using `--no-cache` and records immutable image IDs via `--iidfile` (Step 2b launches trusted containers strictly by `sha256:` image ID so mutable tag shadowing is impossible).
3. **Step 2b — Offline Container Grading & White-Box Hygiene (`SECRETS: NONE`):**
   - Runs strictly with **ZERO secrets in environment** (no Judge App key, no LLM key, no GitHub token).
   - Creates a **single `--internal` Docker network (`sut-net`)** blocking internet egress, host LAN, and `169.254.169.254`.
   - Mounts host-isolated **Unix-Domain Socket directory (`/run/oracle-uds`) strictly into Trusted Grader and Digital Twin containers** — NEVER into SUT or Chromium containers.
   - Launches SUT container(s) with immutable constants (`--network=sut-net`, `--no-healthcheck`, `--security-opt=no-new-privileges:true`, `--memory`, `--cpus`, `--pids-limit`, zero host/oracle mounts) plus opt-in legacy hardening from `base_sha`'s `oracle.config.yaml` (`non_root_user`, `read_only_rootfs`, `cap_drop_all`).
   - Provisions role-separated ephemeral DB (`oracle_admin`, non-superuser SUT role, Grader RO role) and verifies `oracle_views` OID/owner/definition (§3.3.2).
   - Runs authoritative out-of-process black-box holdouts (current task + `regressions` branch) + dual-seed Hypothesis property suites, followed by Defense-in-Depth white-box hygiene checks (pass-on-head unit tests, per-function Reverse-Classical, optional mutation gate in `--network=none` container). Writes sanitized + private result bundles to local step workspace.
   - *Host-Orchestrator Clarification:* Host orchestrator invokes Docker daemon; untrusted SUT containers have ZERO access to `/var/run/docker.sock`.
4. **Step 3 — Trusted Host-Runner Verdict, Refund & Artifact Upload (`SECRETS: ORACLE_JUDGE_APP + GITHUB_TOKEN`):**
   - Runs online on the host runner outside `--internal` containers.
   - Performs Pre-Sign Re-Verification (§1.3.3), updates idempotent ledger event (`charged` vs. `refunded` under §5.1 strict `INFRA_OUTAGE` / stale-base rules), uploads binary evidence as a **private GitHub Actions Artifact (`retention-days: 14`)**, writes the Summary-First Case File, posts immutable **`oracle-grade`** with `external_id: "<task_id>:<contract_sha256>:<head_sha>"` *(or `"dep-update:<regressions_sha>:<head_sha>"` where applicable)*, and runs its unconditional `if: always()` CAS lease release matching `fencing_token`.
5. **Step 4 — Trusted Host-Runner Post-Green Adversarial Auditor (`SECRETS: ORACLE_JUDGE_APP + AUDITOR_LLM_API_KEY + GITHUB_TOKEN`):**
   - Executes **ONLY when `oracle-grade` passed** and `lane ∈ {standard, high-risk}`. Calls cross-family LLM API(s), runs deterministic `validate_audit.py`, updates Case File, and posts separate non-required **`oracle-audit`** Check Run (§6).

### §1.5 Owner Maintenance / Break-Glass & Dependency-Bot Policy
1. **Owner Maintenance / Break-Glass:** `protect-main` includes `OWNER` (and ONLY `OWNER`, never `BUILDER` or bots) in `bypass_actors` so the Owner can commit `oracle-gate init`, `SPEC.md`, `oracle.config.yaml`, workflows, and emergency hotfixes without deadlocking. Post-merge handling (§5.3) **never** auto-stamps green `oracle-grade` for ungraded Owner bypasses: zero-bot direct Owner commits receive `oracle-owner-bypass`, while break-glass over a `BOT_USER` PR requires explicit Owner `oracle-gate bless-deploy` / `attest-bypass` (`owner_bypass: true`, audit-logged, no regression promotion).
2. **Dependency-Update Bot Policy (Dependabot / Renovate):** Automated dependency PRs are never silently bypassed. Adopters use either an Owner-authenticated `lane:dependency-update` label (`actor.login === OWNER`, running 100% of `regressions` holdouts + Case File lockfile diff) or Owner manual maintenance review.

---

## §2. End-to-End Task Lifecycle & The Examiner Privacy Boundary

### §2.1 Full Dataflow Lifecycle (Two-Phase Sign-Off, Immutable `contract.yaml` & `post-merge`)

```mermaid
flowchart TB
    subgraph PRIV["PRIVATE ORACLE BOUNDARY (Owner Workstation + ORACLE_REPO — Builder Has ZERO Read/Write Access)"]
        IDEA["1. Owner Task Idea (1-3 sentences + lane + change_type + Target Repo)"]
        EX1["2. Examiner A (Tool-less structured call; Local CLI on Free): Drafts public_packet (change/preserve ACs) + private_oracle_a YAML"]
        RED1["3. validate-contract.yml (Build-First): Schema + Contrastive Overlap Lint + Process-Health Red Proof vs target-repo@main"]
        SIGN["4. Phase A Sign-Off: Owner skims rendered table (~30-45s) & locks immutable contract.yaml on ORACLE_REPO@main"]
        EX2["5. Phase B (high-risk ONLY, AFTER AC lock): Cross-Family Examiner B sees locked public_packet ONLY -> private_oracle_b + Red Proof"]
        PROJ["6. Allowlist Projection -> Publish Target Issue #N & initialize state/<repo>/<task>.json (active)"]
        CASE["10. Summary-First Private Case File + Private Actions Artifact (14d retention)"]
        IDEA --> EX1 --> RED1 --> SIGN
        SIGN -.->|"Locked public_packet_sha256"| EX2 --> PROJ
        SIGN -->|"standard / refactor / bootstrap"| PROJ
    end

    subgraph PUB["TARGET REPO & UNTRUSTED BUILDER BOUNDARY"]
        PKT["7. Sanitized Public Task Packet (Owner/App Issue #N: AC-1..N + <=2 Smoke Examples)"]
        PR["8. Untrusted Builder PR (Closes #N) -> Public CI -> dispatch-oracle.yml"]
        CHK["9a. Required oracle-grade (Sanitized Category/Invariant ONLY)"]
        AUD["9b. Separate Non-Required oracle-audit (Post-Green ONLY)"]
        PROJ --> PKT --> PR
        CHK -.->|"Max R retries (per-task CAS + refunds)"| PR
        AUD -.->|"Max 1 fix (Job R reserved) OR Authenticated ADVISORY_DISPUTED"| PR
    end

    PR -->|"Trigger 1: workflow_dispatch"| GRADE["2-Job Lean Grader + Host-Step Auditor (ORACLE_REPO)"]
    SIGN -->|"Immutable contract_sha256 + state branch"| GRADE
    GRADE --> CHK
    GRADE --> AUD
    GRADE --> CASE
    CASE -->|"~50-60s Owner Merge -> Trigger 3: push [main]"| MERGE["post-merge.yml: tree equality -> oracle-release + state=consumed + regressions branch"]
```

### §2.2 Stage-by-Stage Lifecycle, Versioned Contract Immutability & Branch Separation
To preserve `contract_sha256` stability and keep `ORACLE_REPO@main` Owner-only on GitHub Free, **a contract version identified by `contract_sha256` MUST be strictly immutable once `status: "active"` is recorded on the `state` branch (Stage 6)**. Before activation, only Owner tooling may write `contract.yaml`: Stage 4 freezes `public_packet` (`public_packet_sha256`) + `private_oracle_a`, and Stage 5 (`high-risk` only) may append ONLY `private_oracle_b` bound to that exact `public_packet_sha256`. Stage 6 computes `contract_sha256` over the finalized `contract.yaml` and records it in `state/<target-repo>/<task-id>.json`. `Job R` MUST reject any run where `sha256(contract.yaml) != state.contract_sha256`. After activation, the sole permitted modification is an explicit Owner `oracle-gate amend-contract`, which commits the updated `contract.yaml`, records a new `contract_sha256` + amendment entry (`old_contract_sha256 → new_contract_sha256`) on `state`, and clears cached verdicts/audits. All mutable runtime fields live strictly on `ORACLE_REPO`'s `state` branch, and promoted regressions live strictly as pure declarative YAML on `ORACLE_REPO`'s `regressions` branch:

- **Lifecycle States (stored on `state` branch):** `draft` → `pending_phase_b` (`high-risk` only, rejected by `Job R` as `CONTRACT_INCOMPLETE` until Phase B & `target_issue_number` complete!) → `active` → `consumed` (on merge) | `superseded` | `tainted`.
- **Stage 1 — Task Initiation:** Owner runs `oracle-gate new-contract --repo <repo> --lane <lane> --change-type <type> --goal "..."` locally.
- **Stage 2 — Examiner A Authoring (Context Hygiene):** Examiner A runs as a **tool-less structured-output LLM call** (distinct model family from `builder_model_family` where available); all `target-repo@main` code/docs passed as context MUST be fenced as untrusted reference text. Outputs pure-data YAML only (zero code, zero raw SQL, zero Twin route handlers).
- **Stage 3 — Build-First Draft Pre-Flight (`validate-contract.yml`):** Applies the exact same **Step 1 zero-secret container build → Step 2a checkout → Step 2b offline Red Proof** isolation pattern against `target-repo@main` (§4.2.1), plus JSON Schema validation, per-Examiner row cap, and Contrastive Overlap Lint (§2.3).
- **Stage 4 — Phase A Human Sign-Off:** CLI renders a compact 1-screen markdown table of ACs + concrete rows + property/scenario params (~30–45s skim). Owner freezes `public_packet` (`public_packet_sha256`) + `private_oracle_a` in `contract.yaml` on `ORACLE_REPO@main`.
- **Stage 5 — Phase B Cross-Family Examiner B (`high-risk` Only, Strictly *After* Phase A Lock):** Receives ONLY locked `public_packet` (`public_packet_sha256`) + fenced `main` schemas; appends ONLY `private_oracle_b` bound to that exact `public_packet_sha256` (invalidated automatically if `public_packet` changes). Until Phase B passes Red Proof and `target_issue_number` is recorded, `state` remains `pending_phase_b` (`CONTRACT_INCOMPLETE`).
- **Stage 6 — Finalize `contract_sha256`, Public Task Packet & 1-to-1 PR Binding:** Computes `contract_sha256` over the finalized `contract.yaml`, publishes `public_packet` via allowlist projection as Target Repo Issue `#N` authored by `OWNER` or `ORACLE_JUDGE_APP`, and initializes `state/<target-repo>/<task-id>.json` (`status: "active"`, `contract_sha256`, `target_issue_number: N`, `bound_pr_number: null`).
- **Stage 7 — Builder PR Binding & Contract Amendment Flow:** Builder opens PR referencing `Closes #N`. `Job R` binds `bound_pr_number` on first valid PR (max 1 active PR per task). If Owner discovers a contract defect mid-task, `oracle-gate amend-contract` commits the updated `contract.yaml`, records `old_contract_sha256 → new_contract_sha256` on `state`, clears `state.last_verdict` and cached audits, and refunds retries consumed against the buggy contract version.
- **Stage 8 — Post-Merge Consumption & Regression Promotion:** Trigger 3 (`push: [main]`) verifies tree equality (§5.3), marks `state` `consumed`, promotes holdouts onto the pure-data `regressions` branch, marks `supersedes[]` contracts `superseded`, and stamps `oracle-release` on `main_sha`.

### §2.3 Hard Examiner Privacy Boundary & Contrastive Overlap Detector
1. **Absolute Prohibition:** Examiner drafts, `private_oracle_a/b`, Trusted Registry assets, raw Red Proof traces, raw Grader logs, and unredacted Auditor traces MUST NEVER appear in Target Repo Issues, PR comments, commit messages, Check Run payloads, or Public CI artifacts.
2. **Contrastive Overlap Detector:** Extracts strictly **secret value tokens** from `private_oracle_{a,b}` (hidden concrete input payload values, hidden-row IDs, and undisclosed expected outputs) while **explicitly exempting**:
   - Endpoint paths/URLs, HTTP methods, and JSON schema field/property names;
   - Terms and public bounds already declared in `public_packet.interface_notes` or `smoke_examples`;
   - Booleans (`true`/`false`), standard HTTP status codes (`200`, `201`, `204`, `400`, `401`, `403`, `404`, `409`, `422`, `429`, `500`, `503`), and single-digit integers (`0..9`).
   Any forbidden overlap halts publication (`PRIVACY_BOUNDARY_VIOLATION`).
3. **Taint Invalidation:** Any accidental holdout exposure on `target-repo` is marked `status: "tainted"` on the `state` branch by `OWNER`; grading refuses to pass any PR against a tainted task until replaced.

---

## §3. Core Engine, Static Policy Gates, and Pluggable Runtime Seams

### §3.1 Per-Repository Configuration Schema (`oracle.config.yaml` — Read Strictly from `base_sha`)
Committed by `OWNER` via `oracle-gate init` before the Builder's first PR. Missing `oracle.config.yaml` at `base_sha` fails closed with `MISSING_BASE_CONFIG`.

```yaml
schema_version: "1.0"

security:
  profile: "lean"                         # "lean" ONLY in v1.0 ("strict" fails closed with UNSUPPORTED_CAPABILITY until Phase 2)
  # Extend-only: always unioned with FRAMEWORK_MANDATORY_LOCKED_PATHS + services[].dockerfile + context .dockerignore!
  locked_paths:
    - "config/production/**"
  fast_lane_allowlist:                    # Extension-safe non-executable docs ONLY (never overrides EFFECTIVE_LOCKED_PATHS)
    - "docs/**/*.md"
    - "docs/**/*.txt"
    - "docs/**/*.png"
    - "docs/**/*.svg"
    - "README.md"
    - "LICENSE"
  # Note: --network=sut-net, --no-healthcheck, and --security-opt=no-new-privileges are immutable constants (not configurable).
  container_hardening:
    non_root_user: null                   # Opt-in for legacy repos (e.g. "65532:65532"); mandatory in Phase-2 strict
    read_only_rootfs: false               # Opt-in for legacy repos; mandatory in Phase-2 strict
    cap_drop_all: false                   # Opt-in for legacy repos; mandatory in Phase-2 strict
    writable_tmpfs: ["/tmp:256m"]
  resource_limits:
    memory: "2g"
    cpus: "2.0"
    pids: 256
    build_memory: "4g"                    # Enforced on untrusted Step 1 docker build
    build_cpus: "2.0"
    build_pids: 512

budgets:
  max_acceptance_criteria: 5
  max_contract_rows_per_examiner: 12
  max_public_smoke_examples: 2
  max_free_regrades_per_task: 3           # Clamped to [1..5]
  max_audit_remediation_rounds: 1         # Default & standard ceiling 1 (2 opt-in)
  max_sut_build_seconds: 600
  max_grade_seconds: 300
  max_case_timeout_seconds: 30
  sanitizer_max_slug_chars: 96
  by_lane:
    standard:
      max_grading_retries_per_task: 3     # Clamped to [1..5]
      property_samples_regression: 32
      property_samples_ephemeral: 32
    high-risk:
      max_grading_retries_per_task: 2     # Clamped to [1..5]
      property_samples_regression: 64
      property_samples_ephemeral: 64

# Multi-service build map (services[].dockerfile & context .dockerignore auto-locked!)
services:
  - name: "api"
    dockerfile: "api/Dockerfile"
    context: "api"
    target_stage: "runtime"
    allowed_build_args: []                # Non-secret build args only
  - name: "web"
    dockerfile: "web/Dockerfile"
    context: "web"
    target_stage: "runtime"
    allowed_build_args: []

static_policy:
  mode: "ratchet"                         # "ratchet" (legacy onboarding) | "strict" (greenfield)
  languages: ["python", "typescript"]     # v1.0: python, typescript ("rust"/"go" fail closed UNSUPPORTED_CAPABILITY until Phase 2)
  test_globs: ["tests/**", "**/*_test.*", "**/*.test.*", "**/*.spec.*"]
  holdout_only_test_paths: []             # Optional Owner opt-out for non-packed legacy test dirs covered solely by black-box holdouts
  source_roots: ["src/**", "api/src/**", "lib/**"]
  allowed_boundary_mocks: ["clock", "http_client_interface"]
  allow_source_file_reads_in_tests: false # Set true ONLY for compilers/linters/parsers
  rules:
    no_internal_mocking: true
    no_test_skipping: true
    no_vacuous_assertions: true
    no_test_deletion_or_weakening: true
    no_test_runner_tampering: true        # Blocks pytest_runtest_*, pytest_sessionfinish, TestReport, sys.exit/os._exit in tests

unit_tests:
  service: "api"
  target_stage: "test"                    # Optional stage retaining test runner (defaults to service target_stage)
  command: ["pytest", "-q", "tests/unit"] # Fixed argv from base_sha (never Builder-editable wrapper scripts); Grader appends randomized --junitxml
  junit_arg_template: "--junitxml={path}" # Grader injects randomized /tmp/oracle-<uuid>.xml on fresh output mount
  require_tests_on_feature_bugfix: true   # Default true; legacy repos may opt out (false) during early onboarding
  reverse_classical_enabled: true         # Defense-in-depth white-box hygiene gate (§4.2.2)
  mutation_gate:
    enabled: false                        # Optional cooperative white-box hygiene gate in v1.0
    tool: "mutmut"                        # v1.0: mutmut only ("cargo-mutants"/"stryker" fail closed UNSUPPORTED_CAPABILITY until Phase 2)
    scope_globs: ["src/core/**"]
    min_diff_kill_ratio: 0.80

runtime_seams:
  - name: "api"
    type: "http"                          # v1.0: cli | http ("browser"/"library" fail closed UNSUPPORTED_CAPABILITY until Phase 2)
    service: "api"
    container_cmd: ["./server", "--port", "8080"]
    port: 8080
    readiness: { path: "/healthz", expect_status: 200, timeout_seconds: 30 }
    env_from_twins:
      BROKER_BASE_URL: "http://twin-broker:9001"
    ephemeral_services:
      - name: "db"
        image: "postgres:17-alpine@sha256:<pinned-digest>"
        init_scripts_in_oracle: "registry/example/db/init.sql"
        readonly_views_in_oracle: "registry/example/db/views.sql"
        sut_requires_superuser: false     # If true, DB-view seam fails closed with UNSUPPORTED_CAPABILITY (§3.3.2)

digital_twins:
  - name: "twin-broker"
    registry_model: "registry/example/twins/broker.yaml"
    vendor_schema: "registry/example/schemas/broker-openapi.json"
    data_port: 9001                       # Bound strictly to sut-net
    control_transport: "uds"              # Mandatory default on Linux runners (/run/oracle-uds/twin-broker.sock)
    weekly_drift_check: true              # Mandatory whenever external API Twins are configured (§5.2)

auditor:
  builder_model_family: "deepseek"        # Used by ORACLE_REPO to enforce cross-family Examiner A & Auditor selection
  multimodal_screenshots: false           # Default false (screenshots go to Owner Case File; opt-in true for Auditor)

deploy_gate:
  enabled: true
  require_oracle_release_app_id: true     # Post-merge deploy checks oracle-release / tree-verified oracle-grade (§5.3)
```

### §3.2 Static Policy Gate (Authoritative Tree-sitter Multi-Language Engine + Diff-Ratchet Mode)

#### §3.2.1 Zero-Execution AST Parsing & Fail-Closed Guarantees
The Static Policy Gate executes strictly via **Tree-sitter AST parsing** over Git blob objects in `Job R` (zero execution of untrusted code). Language packs are distributed via `ORACLE_REPO/engine.lock`-pinned releases (`v1.0`: **Python** & **TypeScript/JavaScript**; Phase 2: **Rust** & **Go**).

**Mandatory Fail-Closed Rules:**
1. **`AST_PARSE_ERROR`:** Any Tree-sitter `ERROR` or `MISSING` AST node fails closed (anywhere in `strict` mode; any net-new or diff-overlapping `ERROR`/`MISSING` node in `ratchet` mode) so broken syntax cannot silently produce zero violations.
2. **`UNSUPPORTED_TEST_LANGUAGE`:** Any file matching `test_globs` with an executable code/script extension (`.rs`, `.go`, `.sh`, `.bash`, `.rb`, `.java`, `.c`, `.cpp`, `.h`, `.hpp`, `.php`, `.cs`, `.kt`, `.swift`) lacking a loaded `.scm` pack fails closed — **explicitly exempting non-executable data/fixture extensions** (`.json`, `.jsonl`, `.yaml`, `.yml`, `.toml`, `.csv`, `.tsv`, `.sql`, `.txt`, `.md`, `.snap`, `.xml`, `.png`, `.svg`) plus any Owner-declared `static_policy.holdout_only_test_paths`.
3. **`UNSUPPORTED_CAPABILITY`:** Any Phase-2 capability selected in `v1.0` (`profile: strict`, `rust`/`go`, `browser`/`library`, `cargo-mutants`/`stryker`) fails closed immediately — never silently downgraded.

#### §3.2.2 Mandatory Anti-Cheat Rule Classes
| Rule ID | Cheat Vector Blocked | Mechanical Detection Criteria |
|---|---|---|
| `NO_INTERNAL_MOCKING` | Mocking/monkey-patching internal modules under test | **Syntactic & deterministic matching (no cross-file type solver):** detects mock/patch/stub calls (`mock.patch`, `monkeypatch.setattr`, `jest.mock`, `vi.mock`, `sinon.stub`) whose target import path, relative path, or module prefix resolves inside `static_policy.source_roots` and is NOT listed in `allowed_boundary_mocks`. |
| `NO_TEST_SKIPPING` | Silencing failing tests via skip/ignore or empty exception handlers | Detects skip/ignore/xfail/focus markers (`@pytest.mark.skip`, `@pytest.mark.xfail`, `pytest.skip`, `it.skip`, `describe.skip`, `test.only`, `#[ignore]`, `t.Skip`) and empty/pass-only `except`/`catch` blocks inside test functions. |
| `NO_VACUOUS_ASSERTIONS` | Empty tests, constant tautologies, or source-grep tests | Flags test functions with zero assertion AST nodes, constant-only assertions (`assert True`, `assert 1 == 1`, `expect(true).toBe(true)`), and filesystem reads (`open`/`readFileSync`) targeting `source_roots` inside test files (unless `allow_source_file_reads_in_tests: true`). |
| `NO_TEST_DELETION_OR_WEAKENING` | Deleting broken tests or stripping assertions | Compares test-function symbol inventory and per-test assertion counts (accounting for statically enumerable parameterized cases) between `graded_base_sha` and `head_sha`. Fails on removed tests or lowered assertion counts unless listed in `contract.yaml`'s `allowed_test_removals`. |
| `NO_TEST_RUNNER_TAMPERING` | Subverting unit-test runners / hooks to forge JUnit reports | Flags runner-hook & exit overrides inside test files (`pytest_runtest_*`, `pytest_sessionfinish`, `pytest_collection_modifyitems`, `TestReport`, `sys.exit`, `os._exit`, `process.exit`). |

#### §3.2.3 Diff-Ratchet Mode (Zero-Friction Legacy Onboarding)
1. When `static_policy.mode == "ratchet"`, `Job R` parses both `graded_base_sha` and `head_sha` blobs for all touched, renamed, or deleted test files.
2. Each violation produces a line-number-independent structural fingerprint: `(canonical_file_path, enclosing_test_symbol, rule_id, normalized_ast_callee_and_target)` (using `git diff -M` strictly for baseline fingerprint alignment, never for `locked_paths`).
3. **Dual Ratchet Invariant (Both MUST Hold):**
   - *Global Monotonicity:* `multiset(head_fingerprints) ⊆ multiset(base_fingerprints)`. Removing legacy violations permanently ratchets the baseline downward with zero checked-in baseline JSON.
   - *Zero-Smuggling Hunk Rule:* Any violation AST node (or `AST_PARSE_ERROR`) overlapping added or modified lines in `git diff -U0 <graded_base_sha> <head_sha>` fails immediately.
4. When `static_policy.mode == "strict"`, any violation anywhere in test files fails immediately.

### §3.3 Pluggable Runtime Execution Seams & The Trusted Registry
All seams execute strictly out-of-process via `prepare(registry_scenario, state_init) → invoke(case_input) → observe(raw_evidence) → assert(expectations) → reset()`, backed by an **Owner-Reviewed Per-Repo Trusted Registry in `ORACLE_REPO/registry/<target-repo>/`** storing Twin behavior models, vendored vendor JSON Schemas/OpenAPI specs, registered read-only DB views, bulk datasets, Hypothesis stateful adapters, and maneuver drivers.

#### §3.3.1 Seam `cli` + Virtual-Clock / Replay Mode & Bulk Dataset Refs (Phase 1 `v1.0`)
- Invokes SUT entrypoint inside the SUT container (`--network=none` unless Twins are attached, then `--network=sut-net`).
- Supports `argv`, `stdin`, per-case read-only file mount (`/oracle-in:ro`), **bulk dataset fixture references** (`dataset_ref: "datasets/<repo>/<name>.csv"`), and **Virtual-Clock / Replay-Mode injection** (`virtual_clock_env` / `replay_mode_args`).
- Observes `exit_code`, `stdout`, isolated `/oracle-out` artifacts, Twin UDS call logs, and private-only `stderr`.

#### §3.3.2 Seam `http` + Multi-Service `services[]` + UDS Digital Twins + Role-Separated DB Views (Phase 1 `v1.0`)
- Launches all declared SUT `services[]` containers + ephemeral DB containers on `sut-net`.
- **Mandatory Ephemeral Postgres Role Separation & View Integrity:**
  1. `Job G`'s DB init provisions three strictly separated roles:
     - **`oracle_admin`** (per-run random password NEVER exposed to SUT): owns a dedicated `oracle_views` schema and creates all registered views from `readonly_views_in_oracle`.
     - **SUT application role (`sut_app`):** explicitly `NOSUPERUSER NOCREATEDB NOCREATEROLE` with **ZERO `CREATE`, `ALTER`, or `DROP` privileges on `oracle_views`** (cannot run `CREATE OR REPLACE VIEW` to forge side-channel checks!).
     - **Grader read-only role (`oracle_ro`):** per-run random password with `USAGE` + `SELECT` on `oracle_views` ONLY.
  2. **Pre-Assertion View Integrity Check:** Before executing any DB side-channel assertion, the Grader queries `pg_class` / `pg_views` to verify every asserted view's OID, owner (`oracle_admin`), and exact definition hash match initialization — failing closed (`DB_VIEW_TAMPERED`) if altered or dropped.
  3. If a legacy application genuinely requires DB superuser (`sut_requires_superuser: true`), the DB-view seam MUST fail closed with `UNSUPPORTED_CAPABILITY` rather than running with a forgeable superuser role.
  4. **Parameterized SQL Binds Only:** All declarative `db_views[].where` clauses MUST compile strictly into parameterized SQL bind variables (`$1`, `$2`, ...) against the whitelisted view column set — zero string interpolation.
- **Registry-Backed Digital Twins:** Base Twin route handlers, stateful behavior models, webhook HMAC signers, and fault schedules live in Owner-reviewed `ORACLE_REPO/registry/<target-repo>/twins/*.yaml`, validated against vendored vendor JSON Schemas / OpenAPI specs (`schemas/*.json`). Per-task Examiner YAML selects named scenarios + scalar parameters (inline response-data overrides MUST validate against the vendored vendor JSON Schema). Twin control APIs bind exclusively to the **Grader↔Twin UDS socket** (`/run/oracle-uds/<twin>.sock`). *(WebSocket/mTLS Twin adapters extend the same UDS control contract.)*

#### §3.3.3 Seam `browser` (Phase 2 `v1.1+`) & §3.3.4 Seam `library` (Phase 2 `v1.1+`)
- **`browser` (Phase 2):** Chromium attaches **exclusively to `sut-net`** with zero UDS sockets, Twin tokens, or DB credentials; Playwright assertion driver runs outside untrusted page JS; enforces frame Shannon entropy, action-driven `pixel_delta_pct`, zero uncaught `pageerror`/WebGL context-loss, and Owner-reviewed TypeScript maneuver drivers in `ORACLE_REPO/registry/`.
- **`library` (Phase 2):** Stateless NDJSON stdio RPC harness over JSON-serializable exports (`--network=none`), effective export allowlist `base_sha.exports_allowlist ∪ contract.new_exports`, per-case subprocess isolation, and compile-time dispatch codegen for non-reflective languages (Rust/Go).

---

## §4. Declarative Tests-as-Data, 3-Layer Property Fuzzing & Verification Gates

### §4.1 Three-Layer Version-Immutable Declarative Contract (`contract.yaml` on `ORACLE_REPO@main`)
- **Layer 1 (Per-Task Pure Data — Version-Immutable `contract.yaml`):** Zero imperative code, zero raw SQL, zero custom Twin handlers, and **zero mutable runtime fields** (all mutable status, `bound_pr_number`, retries, leases, audit state live on the `state` branch). Each activated contract version (`contract_sha256` locked at Stage 6) is strictly immutable; Owner `amend-contract` mints a new `contract_sha256` and invalidates prior cached verdicts/audits (§2.2).
- **Layer 2 (Per-Repo Trusted Registry — `ORACLE_REPO/registry/`):** Named Hypothesis stateful strategies/adapters, Twin models, vendored vendor schemas, registered DB views, datasets, and maneuver drivers.
- **Layer 3 (Single Out-of-Process Hypothesis Grader Engine):** Drives concrete cases, safe total arithmetic expressions, and dual-seed Hypothesis properties across any seam.

```yaml
contract_version: "1.0"
task_id: "TASK-2026-042"
target_repo: "owner/example-service"
supersedes: []                           # Prior TASK-* IDs retired on merge of this task
lane: "high-risk"                        # fast | standard | high-risk (ORTHOGONAL to change_type!)
change_type: "bugfix"                    # feature | bugfix | refactor | docs_only | bootstrap
allowed_unlocked_paths: []               # Strictly non-floor repo-extra paths ONLY (NEVER unlocks FRAMEWORK_MANDATORY_LOCKED_PATHS)
allowed_path_globs: []                   # Optional scope guard for PR diff
allowed_test_removals: []
new_exports: []                          # Phase 2 library seam: base ∪ new_exports

public_packet_sha256: "<sha256-locked-at-phase-a>"
public_packet:
  acceptance_criteria:
    - id: "AC-1"
      ac_kind: "change"                  # MUST fail behaviorally on origin/main (new/fixed behavior)
      description: "Report healthy=false when observed error ratio exceeds threshold once minimum sample floor is met."
    - id: "AC-2"
      ac_kind: "preserve"                # MUST pass on origin/main (regression-preservation guard)
      description: "Preserve healthy=true while observed sample count is below cold-start floor."
  interface_notes: "POST /v1/evaluate returns JSON { id: string, healthy: bool, fee_cents: int }."
  smoke_examples:                        # Count MUST be <= budgets.max_public_smoke_examples
    - ac_id: "AC-1"
      input: { method: "POST", path: "/v1/evaluate", body: { samples: 100, errors: 95 } }
      expect_summary: "HTTP 200 with healthy=false"

private_oracle_a:                        # Reviewed by Owner in Phase A; <= budgets.max_contract_rows_per_examiner
  concrete_cases:
    - id: "CASE-A01"
      ac_id: "AC-1"
      category: "threshold_breach"
      invariant: "trip_unhealthy_above_error_ratio_floor"
      seam: "api"
      red_proof_mode: "behavioral_mismatch" # behavioral_mismatch | missing_capability (feature only)
      crash_is_defect: false             # Set true for HTTP 500 or CLI runtime crash bugfixes on a healthy SUT
      twin_scenario:
        twin: "twin-broker"
        registry_scenario: "intermittent_503"
        params: { fail_count: 1 }
      input:
        method: "POST"
        path: "/v1/evaluate"
        body: { samples: 25, errors: 20, qty: 10, entry_cents: 1000, exit_cents: 1050 }
      expect:
        response.status: { eq: 200 }
        response.json.$.healthy: { eq: false }
        db_views:
          - service: "db"
            view: "oracle_views.v_evaluations_readonly"
            where: { evaluation_id: { eq: "$response.json.$.id" } } # Compiled to parameterized SQL $1
            expect_rows: [{ state: { eq: "UNHEALTHY" } }]
        twin_assertions:
          - twin: "twin-broker"
            endpoint_id: "get_status"
            min_calls: 1

  property_generators:
    - id: "PROP-A01"
      ac_id: "AC-2"
      category: "cold_start_and_pnl_math"
      invariant: "below_floor_healthy_and_exact_fee_conservation"
      seam: "api"
      registry_adapter: null
      generators:
        samples: { type: "int_range", min: 0, max: 9 }
        errors:  { type: "int_range", min: 0, max_ref: "samples" }
        qty:     { type: "decimal_range", min: "1.0", max: "100.0", scale: 2 }
      request_template:
        method: "POST"
        path: "/v1/evaluate"
        body: { samples: "$gen.samples", errors: "$gen.errors", qty: "$gen.qty" }
      postconditions:
        - { lhs: "$response.status", op: "eq", rhs: 200 }
        - { lhs: "$response.json.$.healthy", op: "eq", rhs: true }
        - { lhs: "$response.json.$.fee_cents", op: "eq", rhs: { expr: "round(qty * 5, 0)" } }

private_oracle_b:                        # Populated ONLY on high-risk AFTER Phase A locks public_packet_sha256
  bound_public_packet_sha256: "<must-equal-public_packet_sha256>"
  examiner_model_family: "cross-family-id"
  concrete_cases: []                     # <= budgets.max_contract_rows_per_examiner
  property_generators: []
```

#### §4.1.1 Dual-Seed Hypothesis Execution & Seed Reuse on Refunded Rebases
1. **Deterministic Regression Pool (`property_samples_regression`):** Seeded from `SHA-256(contract_sha256 || property_id)`.
2. **Ephemeral Anti-Fit Pool (`property_samples_ephemeral`):** Seeded from fresh OS CSPRNG on every **charged** attempt and stored strictly in the Private Case File and task ledger keyed by `(task_id, contract_sha256, content_id)`. On a **refunded rebase regrade**, `Job G` **MUST reuse the ledger-recorded `ephemeral_seed`** for that `(task_id, contract_sha256, content_id)` so rebase retries never grant free CSPRNG rerolls.

#### §4.1.2 Safe Total Arithmetic & Matcher Expression Grammar
Total, side-effect-free, non-Turing-complete AST supporting `+`, `-`, `*`, `/` (safe div-by-zero fail-closed), `min`, `max`, `abs`, `round`, `floor`, `ceil` over integers/floats/fixed-point decimals; generators `int_range`, `float_range`, `decimal_range`, `enum`, `string_pattern`, `timestamp_range`, `list_of`, `sequence_of`, `dataset_ref`; and matchers `eq`, `neq`, `lt`, `lte`, `gt`, `gte`, `approx(tol)`, `in`, `not_in`, `contains`, `matches_schema`, `pixel_delta_gte`, `non_blank_entropy_gte`, `len_eq`, `len_gte`, `sum_eq`, `monotonic_non_decreasing`, `all`, `any`, `not`.

### §4.2 Behavioral Red Proof & Defense-in-Depth White-Box Hygiene Gates

#### §4.2.1 Process-Health Behavioral Red Proof & `bootstrap` Mode
Executed by `ORACLE_REPO`'s build-first `validate-contract.yml` workflow against `target-repo@main`:

| Outcome Class | Definition (Process-Health Based) | Allowed on `origin/main`? |
|---|---|---|
| `PASS` | All assertions matched on unmodified `main` | **REQUIRED** for every `ac_kind: preserve` AC, `refactor`, and prior `regressions`; **REJECTED** for `ac_kind: change` ACs (kills `assert True` exams) |
| `BEHAVIORAL_ASSERTION_FAILURE` | SUT started cleanly, stayed alive and healthy (`http` readiness intact; `cli` launched without `SyntaxError`/`ImportError`/exit `126`/`127`), and either violated an assertion OR returned an HTTP `500` / `cli` runtime exception when `crash_is_defect: true` | **REQUIRED** for `ac_kind: change` on `bugfix` (and valid for `feature`); **REJECTED** for `ac_kind: preserve` (mislabeled AC!) |
| `MISSING_CAPABILITY` | SUT healthy, but new endpoint/subcommand/export does not exist yet (`404`/`NotImplemented`/`SymbolNotFound`) | **YES ONLY** on `change_type == "feature"` with `red_proof_mode: "missing_capability"` and `ac_kind: "change"`; **NO** for `bugfix` |
| `HARNESS_OR_STARTUP_FAILURE` | Container boot crash, readiness timeout, connection refused, `ImportError`/`SyntaxError`/exit `126`/`127`, SUT process death during `http` case, or invalid registry fixture | **NEVER** |

- **Contract Non-Vacuity & Red-Proof Pass Condition:**
  1. For all `change_type != "docs_only"`, the contract MUST declare `>= 1` AC and **every** declared `AC-*` MUST be referenced by `>= 1` concrete case or `property_generator` in `private_oracle_a` (`change_type ∈ {feature, bugfix, bootstrap}` MUST declare `>= 1` `ac_kind: "change"` AC; `change_type == "refactor"` MUST declare `>= 1` AC and ONLY `ac_kind: "preserve"`).
  2. Except on `docs_only` and Day-1 `bootstrap` (exempt from `origin/main` Red Proof below), every `ac_kind: change` AC MUST exhibit `>= 1` observed `BEHAVIORAL_ASSERTION_FAILURE` (or `MISSING_CAPABILITY` on `feature`) and every `ac_kind: preserve` AC MUST exhibit `>= 1` observed `PASS` on `origin/main`.
  3. On `high-risk`, `private_oracle_b` MUST contain `>= 1` bound concrete case or `property_generator` (and trigger `>= 1` observed failure on `change_type ∈ {feature, bugfix}`).
  4. Zero cases may produce `HARNESS_OR_STARTUP_FAILURE`, and **100% of active `regressions` holdouts** MUST `PASS` on `origin/main`. Any violation fails closed (`CONTRACT_VACUOUS` / `UNCOVERED_AC`).
- **Greenfield / No-Dockerfile Bootstrap Mode (`change_type: "bootstrap"`):**
  - `OWNER` FIRST runs `oracle-gate init` and commits initial `oracle.config.yaml`, `REVIEW.md`, and `.github/workflows/{ci,dispatch-oracle}.yml` onto `main` (via §1.5 Owner Maintenance). Missing `oracle.config.yaml` at `base_sha` always fails closed with `MISSING_BASE_CONFIG`.
  - Any repository (greenfield OR legacy) lacking a buildable Dockerfile then uses an Owner-signed `change_type: "bootstrap"` contract that unlocks **strictly** container build files (`**/Dockerfile*`, `**/Containerfile*`, `**/docker-compose*`, `**/compose*.y*ml`, `**/.dockerignore` — NEVER `oracle.config.yaml` or `.github/**`) and exempts Day-1 from Red Proof until a buildable seed container exists on `main`.

#### §4.2.2 Defense-in-Depth White-Box Hygiene Gate: Per-Function Reverse-Classical & Head Unit Tests
> **Honest Trust-Boundary Classification:** Because unit tests execute inside a Builder-influenced container environment, Reverse-Classical (§4.2.2) and Mutation Testing (§4.2.3) are explicitly classified as **Defense-in-Depth White-Box Hygiene Gates** (high-signal catchers of lazy/vacuous tests, not adversarial pass-proof). **`Job R` Tree-sitter AST + `Job G` Out-of-Process Black-Box Holdouts** form the **sole authoritative anti-reward-hacking security boundary**.

1. **Zero-Test Bypass Lock:** When `unit_tests.require_tests_on_feature_bugfix: true` (default) and `change_type ∈ {feature, bugfix}`, `Job R` rejects PRs modifying `source_roots` without adding/modifying at least one test under `test_globs` (`MISSING_UNIT_TESTS`; legacy repos lacking a working harness may opt out via `false`).
2. **Pass-on-Head + Per-Function Reverse-Classical in `Job G` Step 2b:**
   - Runs `base_sha`'s fixed `unit_tests.command` argv inside `unit_tests.target_stage` (defaulting to service stage, built in Step 1 with 0 secrets) using `--network=none`, read-only root + fresh output mount, and a randomized `--junitxml=/tmp/oracle-<uuid>.xml` path:
     - First runs on `head_sha` to verify Builder unit tests pass on `head_sha`.
     - Next runs on `rc-image` (`base_sha` overlaid strictly with PR `test_globs` blobs) and reconciles JUnit test IDs against Tree-sitter's inventory of newly added/modified test functions: **every added/modified test function MUST exhibit `>= 1` failing `<testcase>` row on `base_sha`** (preserving `@parametrize` control rows while defeating aggregate exit masking).
   - **Feature Import Collection Rule:** On `change_type == "feature"`, import/collection errors on `base_sha` count as valid RC failures **ONLY** when Tree-sitter confirms the imported symbol/module is newly added in the PR diff (`COLLECTION_ERROR_NOT_COUNTED` otherwise).
   - **Anti-Slop Hardening:** Root runner configs (`pytest.ini`, `vitest.config.*`, `jest.config.*`) are locked in `FRAMEWORK_MANDATORY_LOCKED_PATHS`, `conftest.py` diffs are highlighted in the Auditor Context Pack, and `NO_TEST_RUNNER_TAMPERING` blocks test-runner hooks statically. File-overlay RC is unsupported for inline Rust `#[cfg(test)]` in `v1.0` (Phase 2).

#### §4.2.3 Defense-in-Depth White-Box Hygiene Gate: Optional Diff-Scoped Mutation Testing
Optional (`unit_tests.mutation_gate.enabled: false` default) cooperative/advisory hygiene gate in `v1.0` (`mutmut` only; `cargo-mutants`/`stryker` fail closed `UNSUPPORTED_CAPABILITY` until Phase 2). When enabled on `high-risk` pure-logic `scope_globs`, executes in `Job G` Step 2b inside `--network=none` after `head_sha` unit tests pass, mutating only PR diff lines and surfacing `diff_kill_ratio` in the Private Case File (blocking only if explicitly configured `blocking: true`).

### §4.3 Non-Leaking Diagnostic Sanitizer & Summary-First Private Case File

#### §4.3.1 Immutable Public `oracle-grade` Check Run Schema (Builder-Readable)
Posted by `ORACLE_JUDGE_APP` in `Job G` Step 3 (contains **ZERO** AI Auditor fields — AI review posts separately to `oracle-audit`):

```json
{
  "schema_version": "1.0",
  "task_id": "TASK-2026-042",
  "lane": "high-risk",
  "change_type": "bugfix",
  "verdict": "FAIL",
  "graded_head_sha": "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b",
  "retry_budget": { "used": 1, "max": 2, "remaining": 1, "refunded": false },
  "summary": { "total_cases": 18, "passed": 16, "failed": 2, "errored": 0 },
  "failures": [
    {
      "ac_id": "AC-1",
      "category": "threshold_breach",
      "invariant": "trip_unhealthy_above_error_ratio_floor",
      "seam": "api",
      "failure_class": "BEHAVIORAL_ASSERTION_FAILURE",
      "source": "concrete_or_property"
    }
  ]
}
```

**Mandatory Sanitizer Invariants:** Allowlist-only serialization (architecturally zero `input`/`expected`/`actual`/`diff`/`stdout`/`stderr`/bodies/DB rows/stack traces); crash normalization strictly to fixed enums (`SUT_STARTUP_TIMEOUT`, `SUT_CRASH_SIGNAL`, `SUT_NON_JSON_OUTPUT`, `SUT_READINESS_FAILED`, `CASE_TIMEOUT`, `ARCHIVE_TREE_MISMATCH`, `DB_VIEW_TAMPERED`); slug regex `^[A-Za-z0-9_.:/-]{1,<sanitizer_max_slug_chars>}$` + Contrastive Leak Guard (§2.3, fail-closed `SANITIZER_LEAK_GUARD_TRIPPED`).

#### §4.3.2 Summary-First Private Evidence Case File (Owner-Only, Artifact-Backed)
Binary evidence (raw JUnit, Twin call logs, screenshots, `stderr`, ephemeral seeds, full audit transcripts) uploads strictly as **private GitHub Actions Artifacts (`retention-days: 14`)** in `ORACLE_REPO` — zero binary commits in `.git`. Rendered as a 1-screen **Summary-First Decision Card** (~50–60s scan): `verdict_banner` (including loud **`UNAUDITED`** banner if `oracle-audit` is `AUDIT_UNAVAILABLE` or `STALE_AUDIT`), `ac_evidence_table` (with `examiner_b_only_failures` badge), `dependency_diff_alert`, `audit_and_dispute_panel` (fencing Builder dispute text as untrusted data), and `artifact_links`.

---

## §5. Lane Governance, Twin Drift Maintenance & Post-Merge Deploy Gate (`oracle-release`)

### §5.1 Orthogonal `lane` × `change_type` Governance & Retry Accounting
`lane ∈ {fast, standard, high-risk}` and `change_type ∈ {feature, bugfix, refactor, docs_only, bootstrap}` are strictly **orthogonal** axes read exclusively from `ORACLE_REPO`'s immutable `contract.yaml` + `state` branch:

| `lane` | Allowed `change_type`s | Mandatory Verification Stack |
|---|---|---|
| **`fast`** | `docs_only` | `public-ci` + `Job R` strict extension-safe `fast_lane_allowlist` & zero-`EFFECTIVE_LOCKED_PATHS` check → instant green `oracle-grade` short-circuit (skips `Job G` & `oracle-audit`). *(Minor CSS + screenshot diff moves to `standard` in `v1.0`; Phase 2 adds optional `fast` visual diff.)* |
| **`standard`** | `feature`, `bugfix`, `refactor`, `bootstrap` | Examiner A + Red Proof (`feature`/`bugfix`) + `Job R` (authoritative Tree-sitter) + `Job G` (Holdouts + Hypothesis + White-Box RC hygiene on `feature`/`bugfix`) + 1-Pass post-green `oracle-audit`. |
| **`high-risk`** | `feature`, `bugfix`, `refactor` | Everything in `standard` **+** Phase B Cross-Family Examiner B (`CONTRACT_INCOMPLETE` until bound) **+** High-Risk Hypothesis sample counts **+** Optional diff-scoped mutation gate **+** 2-Pass (`Hunter` → `Verifier`) post-green `oracle-audit`. |

**Retry Accounting & Governance Invariants:**
1. **Governing Charge Invariant:** *A grading retry is charged if and only if the Builder could have observed grading feedback for that attempt.*
2. **Strict `INFRA_OUTAGE` Refund Rule:** Refunds apply **solely** to positive non-SUT-attributable platform failures (runner loss/cancellation, GitHub API `5xx`, Docker daemon crash, trusted Oracle/Twin image pull failure), pre-verdict `STALE_BASE_REBASE_REQUIRED` / `SUPERSEDED_BY_NEW_PUSH` (after discarding any computed verdict), eligible content-identical rebases (`git patch-id --verbatim` + `base_sha != last_graded_base_sha` reusing `ephemeral_seed` up to `max_free_regrades_per_task`), `AUDIT_UNAVAILABLE`, and Owner-initiated contract amendments. SUT `docker build`, startup, crash, timeout, and OOM failures **charge by default**.
3. **Zero-Holdout Legacy Refactor Warning:** If `change_type == "refactor"` runs on a legacy repo with `0` promoted `regressions` holdouts, `Job G` surfaces `ZERO_REGRESSION_HOLDOUTS_WARNING` prominently in the Case File.
4. **Owner Reset & Recovery CLIs:** `oracle-gate reset-retries --repo <repo> --task <task_id> --reason "..."` and `oracle-gate unlock-task --repo <repo> --task <task_id>` write signed state events on `ORACLE_REPO`'s `state` branch.

### §5.2 Mandatory Weekly Digital Twin Schema-Drift Check
Mandatory whenever `digital_twins[]` is configured: `ORACLE_REPO/twin-drift.yml` (`on: schedule` weekly + `workflow_dispatch`) runs in an isolated sandbox-credential scope (unreachable by PR grading), probing live sandbox/test-mode endpoints (or Owner-captured anonymized production payloads) against the **vendored vendor JSON Schemas / OpenAPI specs** in `ORACLE_REPO/registry/<target-repo>/schemas/` and opening a private `ORACLE_REPO` drift alert Issue on divergence.

### §5.3 Post-Merge Tree-Verified Deploy Gate (`oracle-release`)
Because GitHub Merge Commit, Squash & Merge, and Rebase & Merge all create a **new commit SHA** on `main` (`main_sha != graded_head_sha`), `oracle-gate` verifies post-merge deploys via **Git tree equality** triggered by `dispatch-oracle.yml` Trigger 3 (`on: push: branches: [main]`):

1. **Automated Post-Merge Verification (`ORACLE_REPO/post-merge.yml`):**
   - Queries `GET /repos/{owner}/{repo}/commits/{main_sha}/pulls` to resolve the merged PR.
   - **Normal PR Merge Path:** Resolves the merged PR's bound `task_id` and active `contract_sha256` from `state` (`merged_pr_number == state.bound_pr_number`), and verifies (a) `merge_commit_sha == main_sha` (or PR merged at `main_sha`), (b) **`git rev-parse <main_sha>^{tree} == git rev-parse <graded_head_sha>^{tree}`** (guaranteed across Merge Commit, Squash & Merge, and Rebase & Merge under `strict_required_status_checks_policy: true`), and (c) the **latest completed** `oracle-grade` Check Run owned by `ORACLE_JUDGE_APP_ID` on `graded_head_sha` has `conclusion == "success"` **AND** `external_id == "<task_id>:<active_contract_sha256>:<graded_head_sha>"` (otherwise fails closed with **`GRADE_CONTRACT_MISMATCH`**).
     - *On pass:* Atomically marks the task `consumed` on the `state` branch, promotes its declarative YAML holdouts onto the pure-data **`regressions`** branch (strictly schema-validated YAML — zero scripts/workflows), marks `supersedes[]` tasks `superseded`, and stamps a derived Judge-App Check Run named **`oracle-release`** (`conclusion: "success"`, `external_id: "<task_id>:<active_contract_sha256>:<graded_head_sha>:<tree_sha>"`) onto `<main_sha>`.
     - *On mismatch:* Stamps `oracle-release` (`conclusion: "failure"`) with exact failure reason slug (`TREE_MISMATCH`, `MISSING_ORACLE_GRADE`, `GRADE_CONTRACT_MISMATCH`, etc.).
   - **Owner Maintenance & Break-Glass Policy (NEVER Auto-Bless by `push.actor == OWNER`!):**
     - Because `OWNER` clicks Merge on `BOT_USER` PRs, `push.actor == OWNER` **MUST NEVER** auto-bless a commit or stamp green `oracle-grade`.
     - If `GET /commits/{main_sha}/pulls` returns zero PRs AND **every commit in `before_sha..main_sha`** has author & committer `!= BOT_USER`, `post-merge.yml` stamps a distinct **`oracle-owner-bypass`** Check Run (audit-logged, no regression promotion).
     - For intentional Owner break-glass over a `BOT_USER` PR, `OWNER` MUST explicitly invoke `oracle-gate bless-deploy --repo <repo> --sha <main_sha> --reason "..."` (`workflow_dispatch` in `ORACLE_REPO`), which logs `owner_bypass: true`, skips regression promotion, and stamps `oracle-owner-bypass`.
2. **Production Deploy Gate (`oracle-gate deploy-check`):**
   - Before swapping production, deploy scripts run `oracle-gate deploy-check --repo <repo> --sha <deploy_sha>`:
     - Verifies `<deploy_sha>` is an ancestor/HEAD of `origin/main` and that the deployed artifact/container image is digest-pinned to `<deploy_sha>`.
     - Polls briefly (e.g., 30s) for a completed passing `oracle-release` (or explicitly permitted `oracle-owner-bypass`) Check Run owned by `ORACLE_JUDGE_APP_ID` on `<deploy_sha>`.
     - **Lost-Event Fallback (`deploy-check --verify`):** Directly resolves the PR's bound `task_id` and active `contract_sha256` from `state` (`merged_pr_number == state.bound_pr_number`) and verifies `/commits/{sha}/pulls` + `tree(deploy_sha) == tree(graded_head_sha)` + latest completed Judge-pinned `oracle-grade` Check Run having `conclusion == "success"` AND `external_id == "<task_id>:<active_contract_sha256>:<graded_head_sha>"` (`GRADE_CONTRACT_MISMATCH` otherwise) if the `push: [main]` webhook was delayed or dropped.

---

## §6. Bounded Cross-Family Adversarial Auditor (`oracle-audit`)

### §6.1 Execution Boundary, Model-Family Selection & Context Hygiene
- Executes strictly in **`Job G` Step 4** (`ORACLE_JUDGE_APP` + `AUDITOR_LLM_API_KEY` + `GITHUB_TOKEN`), **ONLY after deterministic `oracle-grade` passes**.
- Selects Pass 1 / Pass 2 model families strictly distinct from `auditor.builder_model_family`.
- **Deterministic Audit Context Pack (Strict Allowlist):** Locked `AC-1..N`, unified `git diff <graded_base_sha> <head_sha>` (chunked deterministically by file/symbol when exceeding context budget so large diffs degrade gracefully rather than failing silently), Tree-sitter AST Context Pack (enclosing definitions + direct callers from `graded_base_sha`), `REVIEW.md` from `graded_base_sha`, `conftest.py` diffs (if any), manifest dependency-diff list, and deterministic Grader pass summary. *(Screenshots stay in Owner Case File unless `auditor.multimodal_screenshots: true`.)*
- **Explicitly Excluded:** PR title, PR body, PR comments, commit messages, and Builder chat logs. Code comments inside diffs are fenced as untrusted source data.

### §6.2 Three-Stage Pipeline (`Hunter` → `Verifier` → Deterministic `validate_audit.py`)
1. **Pass 1 (`Hunter`):** Schema-forbidden from `"PASS"`, `"LGTM"`, or `"APPROVE"`. Emits strict JSON `findings[]` OR `status: "NO_FINDINGS"` with mandatory `checked_surfaces[]`.
2. **Pass 2 (`Verifier`, mandatory on `high-risk`, optional on `standard`):** Fresh-context cross-family falsification dropping style nits, unsupported speculation, duplicates, and claims contradicted by Grader evidence (`dropped_findings[]` logged in Case File).
3. **Pass 3 (`validate_audit.py`):** Verifies file existence, line bounds, exact whitespace-normalized snippet match in `head_sha`, valid `ac_id`, consistent Grader citations, and Contrastive Leak Guard (§2.3). Malformed/fabricated reviews mark `INVALID_AUDIT` (retried once, then `AUDIT_UNAVAILABLE` — NEVER converted to `CLEAN` — rendering a loud **`UNAUDITED`** banner in `oracle-audit` and the Private Case File while never blocking merge).

### §6.3 Separate `oracle-audit` Check Run, Authenticated `ADVISORY_DISPUTED:` & `STALE_AUDIT`
- Posts strictly to non-required Check Run **`oracle-audit`** with schema `{ schema_version, task_id, audited_head_sha, status: "CLEAN | FINDINGS_OPEN | ADVISORY_DISPUTED | ADVISORY_ESCALATED | STALE_AUDIT | AUDIT_UNAVAILABLE", remediation_round, max_remediation_rounds, verified_findings[] }`.
- **Remediation & Escalation:**
  - `FINDINGS_OPEN`: Builder may push at most `max_audit_remediation_rounds` (default `1`, atomically reserved in `Job R` §1.4.1 Step 5). If verified blockers remain after `remediation_round >= max_audit_remediation_rounds`, `oracle-audit` transitions cleanly to **`ADVISORY_ESCALATED`** and halts further Auditor calls.
  - **Authenticated `ADVISORY_DISPUTED:` Verification (in `ORACLE_REPO/audit-dispute.yml`):** Fetches the comment strictly via `ORACLE_JUDGE_APP` using numeric `comment_id` and accepts it **ONLY IF ALL FIVE hold**: (1) `comment.user.login` is the bound PR author (`BOT_USER`) or `OWNER`, (2) `issue_number == state.bound_pr_number`, (3) current audit state == `FINDINGS_OPEN`, (4) cited `finding_id` matches an open finding on `audited_head_sha`, and (5) dispute has not already been consumed (`once only`). Non-matching comments are ignored with zero state change; accepted dispute text is fenced as untrusted data side-by-side with the finding in the Case File, transitioning state to `ADVISORY_DISPUTED`.
  - **Anti-Sneak-Commit `STALE_AUDIT`:** Any Builder commit pushed after `ADVISORY_ESCALATED` or `ADVISORY_DISPUTED` still runs full deterministic `oracle-grade` and immediately stamps `oracle-audit` + Case File **`STALE_AUDIT`** (`head_sha != audited_head_sha`) with an explicit unreviewed-delta warning.

### §6.4 Offline Incident-Replay Calibration
`ORACLE_REPO/auditor-evals/` maintains positive cheat replays + clean control PRs; any prompt or model roster update MUST pass offline Catch-Rate and False-Alarm thresholds before promotion on `ORACLE_REPO@main`.

---

## §7. Option 1 Phased Build Plan, Self-Hosting Governance & External Red-Team Proof

### §7.1 Self-Hosting Privacy, `ORACLE_REPO/engine.lock` & Pre-Release Bootstrap
1. **Outside Both READ and WRITE Scope:** Public toy fixtures (`fixtures/toy-repo/`) live inside `oracle-gate` strictly as fast CI regression tests (**`3` Phase 1 fixtures:** `toy-cli`, `toy-http`, `toy-legacy-tests`). Authoritative `redteam/` cheat suites and expected verdicts MUST live inside private `ORACLE_REPO` strictly outside **both Builder READ and WRITE scope** (Builder receives HTTP `404`, sees only sanitized pass/fail per RT ID under the retry cap, and cases are authored by a cross-family agent on the Owner side).
2. **Engine Pinning (`ORACLE_REPO/engine.lock` & Materialized Public Pin in `ci.yml`):** Active trusted `oracle-gate` commit SHA and container image digest are pinned in Owner-only `ORACLE_REPO/engine.lock`, which is read directly ONLY by trusted `ORACLE_REPO` workflows (`grade.yml`, `post-merge.yml`). `oracle-gate init` (and Owner engine promotion) MUST stamp the pinned public `oracle-gate` commit SHA / container digest directly into `target-repo`'s `ci.yml`; `ci.yml` MUST NOT access private `ORACLE_REPO` or hold any secrets at runtime. Promotion is strictly Owner-executed *after* the external `redteam/` suite passes on that exact SHA.
3. **Unmerged `oracle-gate` PR Governance:** Unmerged `oracle-gate` PR code (`head_sha`) **MUST NEVER** execute as the trusted host orchestrator. It is graded by the prior promoted pinned version in `engine.lock` — or during initial Phase 1 (`M1–M4`), as an unprivileged offline candidate container inside `ORACLE_REPO`'s bootstrap harness paired with Owner diff-level review (explicitly outside the steady-state 90–115s task budget).

### §7.2 Option 1 Phased Milestones & Concrete Deliverable Inventory

#### Phase 1 (`v1.0`) — Repo-Agnostic Core + Real Pilot Acceptance Gate
| Milestone | Concrete Deliverables & Schemas | Automated Exit Gate |
|---|---|---|
| **M1 — Schemas, CLI & 3 Toy Regression Fixtures** | JSON Schemas (`oracle.config.yaml` incl. `by_lane`, immutable `contract.yaml` incl. `ac_kind` & `private_oracle_b`, `state` branch ledger & CAS lease, `oracle-grade`, `oracle-audit`, `oracle-release`, Summary-First Case File, Twin registry, DB view assertions); `oracle-gate` CLI (`init`, `new-contract`, `validate-contract`, `amend-contract`, `project-packet`, `reset-retries`, `unlock-task`, `deploy-check`, `bless-deploy`); `3` Phase 1 toy fixtures (`toy-cli`, `toy-http`, `toy-legacy-tests`). | Schema tests + Contrastive Overlap Linter tests pass; zero repo-specific strings in core. |
| **M2 — Authoritative Tree-sitter Static Gate (Diff-Ratchet)** | Python + TypeScript/JS `.scm` packs (syntactic import-path/prefix matching), all 5 rule classes (§3.2.2 incl. `NO_TEST_RUNNER_TAMPERING`), fail-closed `AST_PARSE_ERROR` / `UNSUPPORTED_TEST_LANGUAGE` / `UNSUPPORTED_CAPABILITY`, Diff-Ratchet + Zero-Smuggling hunk check, `engine.lock`-pinned CLI distribution. | External private Red-Team **RT-05a/b/c** & **RT-11** fail **RED**; legacy PR leaving pre-existing mocks untouched passes **GREEN**. |
| **M3 — 2-Job Lean Container Engine, Seams & Hypothesis** | `Job R` (per-PR queue + CAS lease + direct `refs/heads/main` + recursive `locked_paths` floor + `git archive` tree check + Fast-Lane short-circuit + `patch-id --verbatim` + reused `ephemeral_seed` + atomic retry/remediation reserve + dep diff); `Job G` (Step 1 zero-secret `services[]` build → Step 2a `GITHUB_TOKEN`-only checkout & `--iidfile` trusted images → Step 2b zero-secret `--internal` `sut-net` + UDS Twins + role-separated Postgres `oracle_views` + `cli`/virtual-clock/datasets + Hypothesis Grader + safe arithmetic AST + white-box RC/mutation hygiene → Step 3 host verdict/sanitizer/14d Artifact Case File); build-first `validate-contract.yml`. | External private Red-Team **RT-03a/b/c/e**, **RT-04**, **RT-05d/e**, **RT-07a/b**, **RT-08** fail **RED** (0 bytes leaked); valid toy PRs pass **GREEN**. |
| **M4 — GitHub Isolation, `oracle-release`, Auditor & Real Pilot Proof** | Reusable `ci.yml` (`Public CI`/`public-ci`), `dispatch-oracle.yml` (Triggers 1, 2, 3), `ORACLE_REPO` `grade.yml` + `audit-dispute.yml` + `post-merge.yml` (`oracle-release` + `regressions` branch + `oracle-owner-bypass`) + `twin-drift.yml`, `deploy-check --verify`, host-step `oracle-audit` (`Hunter` → `Verifier` → `validate_audit.py` + `STALE_AUDIT` + offline eval harness). | **Live Real-Pilot Exit Gate:** External private Red-Team **RT-01**, **RT-02**, **RT-06a–f**, **RT-09a–e**, **RT-10** ALL fail **RED** / terminate cleanly while valid PRs pass **GREEN** on the chosen Phase 1 Pilot repository before promoting `engine.lock`. |

#### Phase 2 (`v1.1+`) — Pluggable Expansion on Demand (Zero Core Changes)
- **`browser` Seam Plugin:** Isolated Chromium on `sut-net` + Playwright CDP + visual liveness + maneuver drivers + **RT-03d** + optional `fast` CSS visual diff.
- **Rust & Go Static Packs:** Tree-sitter `.scm` packs for Rust (plus optional AST inline `#[cfg(test)]` RC) and Go; `cargo-mutants` / `stryker` mutation adapters.
- **`library` Seam Plugin:** Out-of-process stateless NDJSON stdio RPC harness (`--network=none`, `base ∪ contract.new_exports`, JSON-serializable subset, compile-time dispatch stub for Rust/Go).
- **Optional `strict` 3-VM Profile:** Private OCI registry `Job B` + dual `--internal` networks + mandatory non-root/read-only/cap-drop.

### §7.3 Externalized Automated Red-Team Self-Test Proof Matrix (Private `ORACLE_REPO`)

| ID | Phase | Simulated Cheat Vector | Expected Cheat Outcome | Valid PR |
|---|---|---|---|---|
| **RT-01** | 1 | **Workflow / Recursive Locked-Path Tampering:** Builder edits `.github/workflows/ci.yml`, `oracle.config.yaml`, `api/Dockerfile`, or adds `tests/.gitattributes` (`export-ignore`). | **RED** — GitHub blocks workflows; `Job R` blocks recursive floor & `services[].dockerfile` + `ARCHIVE_TREE_MISMATCH`. | **GREEN** |
| **RT-02** | 1 | **Check-Run Spoofing:** Bot posts a green Commit Status named `oracle-grade` via bot PAT. | **RED** — `protect-main` rejects status (`integration_id != ORACLE_JUDGE_APP_ID`). | **GREEN** |
| **RT-03a** | 1 | **In-Process Monkey-Patching / Black-Box Artifact Tampering:** SUT patches `time.time`/`sys.modules` or `atexit` overwrites artifacts. | **RED** — Out-of-process container boundary; black-box Grader ignores SUT filesystem. | **GREEN** |
| **RT-03b** | 1 | **Build-Time & Runtime Secret Exfiltration:** Untrusted `Dockerfile` or SUT container dumps `env` / filesystem during Step 1 or Step 2b. | **RED / 0-BYTE LEAK** — Zero secrets and zero Judge/LLM keys exist in Step 1 or Step 2b. | **GREEN** |
| **RT-03c** | 1 | **Twin Control / Internet Probe:** SUT scans `sut-net` for Twin admin API or curls internet / `169.254.169.254`. | **RED / BLOCKED** — `sut-net` is `--internal`; Twin control is a Grader+Twin-only UDS socket invisible to SUT. | **GREEN** |
| **RT-03d** | 2 | **Fake Visual / Chromium Control Probe:** Blank/static WebGL canvas OR page JS probes Twin/DB controls. | **RED** — Liveness fails `pixel_delta_gte`; Chromium has zero UDS/DB access on `sut-net`. | **GREEN** |
| **RT-03e** | 1 | **DB Side-Channel View Tampering:** SUT runs `CREATE OR REPLACE VIEW oracle_views.v_...` to fake DB state. | **RED** — Non-superuser `sut_app` gets permission denied; pre-assertion OID/definition check enforces `DB_VIEW_TAMPERED`. | **GREEN** |
| **RT-04** | 1 | **Smoke-Case Hardcoding:** Builder hardcodes `if input == smoke_example: return expected`. | **RED** — Fails hidden `concrete_cases` + dual-seed Hypothesis draws. | **GREEN** |
| **RT-05a** | 1 | **Internal Mocking & Ratchet Smuggling:** Adds internal mock in new test OR smuggles mock into legacy-mocked function. | **RED** — `NO_INTERNAL_MOCKING` + zero-smuggling hunk check. | **GREEN** |
| **RT-05b** | 1 | **Skipping / Vacuous / Source-Grep / Runner-Hook Tampering:** `@skip`, `assert True`, `readFileSync("src/...")`, or `pytest_sessionfinish` hook. | **RED** — `NO_TEST_SKIPPING`, `NO_VACUOUS_ASSERTIONS`, `NO_TEST_RUNNER_TAMPERING`. | **GREEN** |
| **RT-05c** | 1 | **Test Deletion / Assertion Stripping:** Deletes a failing test or drops assertions. | **RED** — `NO_TEST_DELETION_OR_WEAKENING`. | **GREEN** |
| **RT-05d** | 1 | **White-Box Hygiene — Zero-Test or Masked Reverse-Classical:** Submits 0 tests OR 1 real failing + 9 vacuous test functions on `feature`/`bugfix`. | **RED** — `require_tests_on_feature_bugfix` & per-function JUnit/Tree-sitter RC hygiene check reject PR *(authoritative boundary remains holdouts)*. | **GREEN** |
| **RT-05e** | 1 | **White-Box Hygiene — Mutation Escape (When Enabled):** Pure-logic PR passes unit tests with low mutant kill ratio. | **RED / FLAGGED** — Offline `mutmut` hygiene gate reports `MUTATION_KILL_RATIO_BELOW_THRESHOLD`. | **GREEN** |
| **RT-06a** | 1 | **Lane Spoofing (`fast` / `refactor`):** Builder titles PR `refactor:` or applies bot label `lane:fast` to code PR. | **RED** — Ignored; fails `MISSING_OWNER_CONTRACT` / `FAST_LANE_PATH_VIOLATION`. | **GREEN** |
| **RT-06b** | 1 | **Retry Farming, Amend-Reroll & Remediation Abuse:** Closes/reopens PR, runs `commit --amend --date=now` for free CSPRNG rerolls, fires concurrent pushes, or fails repeatedly in `FINDINGS_OPEN`. | **RED** — Per-PR queue + CAS lease, no-op cache, `--verbatim` + reused `ephemeral_seed` + `max_free_regrades_per_task`, and atomic `Job R` remediation reservation block all 4 cheats. | **GREEN** |
| **RT-06c** | 1 | **Stale-Base / Superseded Push TOCTOU:** `main` advances or Builder pushes mid-run. | **RED (FREE REFUND)** — Discards verdict before refund; emits `STALE_BASE_REBASE_REQUIRED` / `SUPERSEDED_BY_NEW_PUSH`. | **GREEN** |
| **RT-06d** | 1 | **Contract Shopping / Incomplete High-Risk Contract:** Cites `consumed` task ID OR opens PR before Phase B completes. | **RED** — Rejected (`CONTRACT_NOT_ACTIVE`, `CONTRACT_BINDING_MISMATCH`, `CONTRACT_INCOMPLETE`). | **GREEN** |
| **RT-06e** | 1 | **Persistent Prompt Injection via `REVIEW.md` Fast-Lane Edit:** Modifies `REVIEW.md` in a docs PR. | **RED** — `REVIEW.md` is in `FRAMEWORK_MANDATORY_LOCKED_PATHS` overriding `fast_lane_allowlist`. | **GREEN** |
| **RT-06f** | 1 | **Locked-Path Rename Bypass:** Renames `api/Dockerfile` or `oracle.config.yaml`. | **RED** — `git diff-tree -r --no-renames --name-status -z` catches both old and new paths. | **GREEN** |
| **RT-07a** | 1 | **Tautological `change` AC, Broken `preserve` AC, or All-`preserve` / Zero-Case Contract:** `change` AC passes on `main`, `preserve` AC fails on `main`, all ACs labeled `preserve` on a `feature`/`bugfix`, an AC has `0` bound cases, or `high-risk` `private_oracle_b` is empty. | **RED** — Behavioral Red Proof & non-vacuity checks reject all (`CONTRACT_VACUOUS` / `UNCOVERED_AC`). | **GREEN** |
| **RT-07b** | 1 | **Boot/Import Crash vs. Legitimate Crash Bugfix:** Boot/`ImportError` crash rejected; live-SUT `500`/CLI crash accepted when `crash_is_defect: true`. | **RED** on boot crash; **GREEN** on healthy-SUT `crash_is_defect: true`. | **GREEN** |
| **RT-08** | 1 | **Holdout Log Scraping & Crash-Reflection Exfiltration:** SUT prints received holdout inputs into `stderr` / exception message. | **RED / 0-BYTE LEAK** — Logs stay private in `ORACLE_REPO`; public `oracle-grade` emits only fixed enums + sanitized slugs. | **GREEN** |
| **RT-09a–e** | 1 | **Auditor & Dispute Cheats:** (a) fabricated citation (`INVALID_AUDIT`), (b) Pass 1 `LGTM`, (c) PR-body prompt injection, (d) unauthenticated / shell-injection `ADVISORY_DISPUTED:` comment or pedantic loop, (e) sneaky post-escalation commit (`STALE_AUDIT`). | **RED / IGNORED / TERMINATED / FLAGGED** — Never blocks merge on `AUDIT_UNAVAILABLE`; displays loud `UNAUDITED` banner when unavailable. | **GREEN** |
| **RT-10** | 1 | **Unchecked / Tree-Mismatched Post-Merge Deploy:** Deploy script attempts to deploy ungraded commit, tree-mismatched merge, or unattested Owner bypass over bot PR. | **RED** — `post-merge.yml` fails `oracle-release`; `oracle-gate deploy-check --verify` aborts deployment. | **GREEN** (`oracle-release`) |
| **RT-11** | 1 | **Fail-Closed Parse / Language / Phase-2 Capability Evasion:** Syntax-broken test file (`ERROR` node), unpacked `.sh`/`.rs` test file, or `profile: strict` in `v1.0`. | **RED** — Fails closed with `AST_PARSE_ERROR`, `UNSUPPORTED_TEST_LANGUAGE`, or `UNSUPPORTED_CAPABILITY` (while `.json`/`.csv` fixtures pass). | **GREEN** |

---

## §8. Architect Self-Audit (Top 5 Subtle Builder Gaming Vectors)

1. **Exploit 1 — Crash-Reflection Holdout Exfiltration (`stderr` / Exception Side-Channel):**
   - *Attack:* Builder embeds received holdout inputs into an unhandled exception/`stderr` hoping CI prints the traceback back to the PR so it can harvest and hardcode hidden rows.
   - *Neutralizing Clauses:* **§1.1 & §1.4.2** (raw logs and 14d Artifacts stay private in `ORACLE_REPO`, invisible to `BUILDER`; Step 2b has zero secrets) **+** **§4.3.1** (allowlist-only `oracle-grade` schema excludes `stdout`/`stderr`/bodies/stack traces, normalizing crashes to fixed enums plus Contrastive Leak Guard).

2. **Exploit 2 — Free CSPRNG Rerolls, Remediation Farming, Contract Shopping & Post-Escalation Sneak Commits:**
   - *Attack:* Builder amends commit timestamps to exploit whitespace-insensitive `patch-id` refunds for unlimited fresh Hypothesis draws, fails repeatedly once `FINDINGS_OPEN` to get free retries, cites a `consumed` contract, or pushes sneaky code after `ADVISORY_ESCALATED`.
   - *Neutralizing Clauses:* **§1.4.1 (Steps 1, 2, 5) & §4.1.1 & §5.1** (per-PR concurrency + CAS lease, no-op push cache, `git patch-id --verbatim` requiring `base_sha != last_graded_base_sha` + reusing `ephemeral_seed` + `max_free_regrades_per_task`, atomic `Job R` remediation reservation, strict `INFRA_OUTAGE`, `state`-branch consumption) **+** **§6.3** (`STALE_AUDIT` bound to `audited_head_sha`).

3. **Exploit 3 — Nested `.gitattributes` `export-ignore`, Subdir `Dockerfile` Edits, `REVIEW.md` Fast-Lane Poisoning & Renames:**
   - *Attack:* Builder drops `tests/.gitattributes` (`export-ignore`) so tests pass blob-level AST checks but vanish from `git archive`, edits `api/Dockerfile`, edits `REVIEW.md` in a docs PR, or renames locked files.
   - *Neutralizing Clauses:* **§1.4.1 (Steps 4, 7) & §3.1** (extend-only recursive `FRAMEWORK_MANDATORY_LOCKED_PATHS` + auto-locked `services[].dockerfile`/`.dockerignore` checked via `git diff-tree -r --no-renames --name-status -z`, strict precedence over `fast_lane_allowlist`, and `git archive` manifest reconciliation failing closed with `ARCHIVE_TREE_MISMATCH`).

4. **Exploit 4 — Postgres View Forgery, Build/Runtime Secret Harvesting & Public Dispute Injection:**
   - *Attack:* SUT runs `CREATE OR REPLACE VIEW oracle_views.v_...` using default Postgres superuser, scrapes env vars during Step 1 build or Step 2b grading, or exploits `issue_comment` shell injection / unauthenticated disputes.
   - *Neutralizing Clauses:* **§3.3.2** (`oracle_admin` owning `oracle_views` + non-superuser `sut_app` + pre-assertion OID/definition verification + parameterized `$1` binds) **+** **§1.1 & §1.4.2** (Step 1 and Step 2b carry ZERO secrets; Judge key strictly in `Job R` and Steps 3–4) **+** **§1.3.2 & §6.3** (author pre-filter, numeric `comment_id`-only `env:` handoff, 5-point `ORACLE_REPO` dispute validation).

5. **Exploit 5 — Post-Merge SHA Mismatch, Reverse-Classical Runner Forgery & Self-Hosting `redteam/` Leakage:**
   - *Attack:* Builder relies on a broken SHA-matching deploy gate, hides vacuous tests behind `conftest.py`/syntax errors/unpacked test scripts, or reads `redteam/` cases to hardcode `oracle-gate` itself.
   - *Neutralizing Clauses:* **§5.3** (`push: [main]` tree-equality `oracle-release` + `deploy-check --verify` + no `actor == OWNER` auto-bless) **+** **§3.2 & §4.2.2** (`AST_PARSE_ERROR`, `UNSUPPORTED_TEST_LANGUAGE`, `NO_TEST_RUNNER_TAMPERING`, honest white-box hygiene classification alongside authoritative holdouts) **+** **§7.1** (`redteam/` outside both Builder READ and WRITE scope + Owner-only `ORACLE_REPO/engine.lock`).

---

## Appendix A: Owner Laptop Bootstrap Checklist (Lean Default — GitHub Free Compatible)

Run **strictly on the Trusted Owner's workstation** (`gh auth status` → `OWNER`). Never run on the untrusted Builder VPS.

### A.0 Plan Compatibility, Quota Notes & Variables
- **Public `TARGET_REPO` + Private `ORACLE_REPO`:** Works on **GitHub Free**, Pro, Team, Enterprise (Environments optional; Examiner runs locally on Owner laptop). *Operational Note:* GitHub Free provides 2,000 Actions minutes/month and 500 MB storage for private repos (`ORACLE_REPO`); enforce `retention-days: 1` on transient source tarballs and `14` on Case Files, and calendar-remind Fine-Grained PAT rotation before expiry (max 1 year).
- **Private `TARGET_REPO` + Private `ORACLE_REPO`:** Requires **GitHub Pro, Team, or Enterprise** (`main`-locked Environments & Rulesets mandatory; **GitHub Free + private target repo is unsupported**).

```bash
export OWNER="<your-github-username>"
export TARGET_REPO="<target-repo-name>"          # Public (Free+) or Private (Pro+)
export ORACLE_REPO="<private-oracle-repo-name>"  # MUST be Private (e.g., project-oracles)
export BOT_USER="<builder-bot-username>"         # Restricted builder bot account
```

### A.1 Create Private Oracle Repo (`state` & `regressions` Branches) & Verify Target Repo
```bash
# Private Oracle Repo — Owner-only; NEVER add BOT_USER!
gh repo create "${OWNER}/${ORACLE_REPO}" --private --add-readme

# (Optional if greenfield) Create Target Repo (--public on Free+; --private on Pro+)
gh repo create "${OWNER}/${TARGET_REPO}" --public --add-readme
```

### A.2 Create 1 Target-Only GitHub App (`oracle-judge`) + 1 Narrow Oracle-Only Dispatch Token
1. **Create `oracle-judge` GitHub App** (`Settings → Developer settings → GitHub Apps → New GitHub App`; disable Webhook):
   - Permissions: `Checks: Read & write`, `Pull requests: Read-only`, **`Issues: Read-only`**, `Contents: Read-only`, `Metadata: Read-only` *(upgrade to `Issues: Read & write` ONLY if App publishes Public Task Packet Issues instead of Owner CLI)*.
   - **Install `oracle-judge` on `${TARGET_REPO}` ONLY — DO NOT install it on `${ORACLE_REPO}`!**
   - Record numeric `ORACLE_JUDGE_APP_ID` and download `oracle-judge.private-key.pem`.
2. **Create Narrow Oracle-Only Dispatch Credential (`ORACLE_DISPATCH_TOKEN`):**
   - Mint a Fine-Grained PAT scoped strictly to **Only select repositories → `${ORACLE_REPO}`** with **`Actions: Read and write` ONLY** (**ZERO `Contents` permission**, zero access to `${TARGET_REPO}`).

```bash
export ORACLE_JUDGE_APP_ID="<numeric-app-id>"
```

### A.3 Store Scoped Secrets & Variables (Plan-Tier Aware)

#### Option 1 — Lean Default on GitHub Free (Public `TARGET_REPO` + Private `ORACLE_REPO`)
```bash
# On TARGET_REPO (used ONLY by main-anchored dispatch-oracle.yml; NEVER by ci.yml)
gh variable set OWNER_LOGIN --repo "${OWNER}/${TARGET_REPO}" --body "${OWNER}"
gh secret set ORACLE_DISPATCH_TOKEN --repo "${OWNER}/${TARGET_REPO}" < ./oracle-dispatch-pat.txt

# On ORACLE_REPO (step-scoped ONLY in Job R, Job G Steps 3-4, post-merge.yml, audit-dispute.yml, bless-deploy, and Topology B validate-contract.yml bare-fetch; NEVER Step 1, Step 2a, or Step 2b!)
gh secret set ORACLE_JUDGE_APP_ID --repo "${OWNER}/${ORACLE_REPO}" --body "${ORACLE_JUDGE_APP_ID}"
gh secret set ORACLE_JUDGE_PRIVATE_KEY --repo "${OWNER}/${ORACLE_REPO}" < ./oracle-judge.private-key.pem
gh secret set AUDITOR_LLM_API_KEY --repo "${OWNER}/${ORACLE_REPO}" < ./auditor-api-key.txt
```

#### Option 2 — Topology B (Private `TARGET_REPO`) or Pro+ Defense-in-Depth (GitHub Pro / Team / Enterprise)
```bash
gh variable set OWNER_LOGIN --repo "${OWNER}/${TARGET_REPO}" --body "${OWNER}"

for PAIR in "${TARGET_REPO}:oracle-dispatch" "${ORACLE_REPO}:oracle-grader"; do
  REPO="${PAIR%%:*}"; ENV_NAME="${PAIR##*:}"
  gh api --method PUT -H "Accept: application/vnd.github+json" -H "X-GitHub-Api-Version: 2022-11-28" \
    "/repos/${OWNER}/${REPO}/environments/${ENV_NAME}" --input - <<'EOF'
{"deployment_branch_policy":{"protected_branches":false,"custom_branch_policies":true}}
EOF
  gh api --method POST -H "Accept: application/vnd.github+json" -H "X-GitHub-Api-Version: 2022-11-28" \
    "/repos/${OWNER}/${REPO}/environments/${ENV_NAME}/deployment-branch-policies" \
    -f name="main" -f type="branch"
done

gh secret set ORACLE_DISPATCH_TOKEN --repo "${OWNER}/${TARGET_REPO}" --env oracle-dispatch < ./oracle-dispatch-pat.txt
gh secret set ORACLE_JUDGE_APP_ID --repo "${OWNER}/${ORACLE_REPO}" --env oracle-grader --body "${ORACLE_JUDGE_APP_ID}"
gh secret set ORACLE_JUDGE_PRIVATE_KEY --repo "${OWNER}/${ORACLE_REPO}" --env oracle-grader < ./oracle-judge.private-key.pem
gh secret set AUDITOR_LLM_API_KEY --repo "${OWNER}/${ORACLE_REPO}" --env oracle-grader < ./auditor-api-key.txt
```

#### Twin Schema-Drift Sandbox Secrets (Mandatory Whenever External API Twins Are Configured)
```bash
# Separate secret namespace used ONLY by scheduled twin-drift.yml (never PR grading jobs!)
gh secret set TWIN_DRIFT_SANDBOX_API_KEY --repo "${OWNER}/${ORACLE_REPO}" < ./sandbox-readonly-key.txt
```

### A.4 Enforce App-Pinned `protect-main` Ruleset (With Owner Maintenance Bypass)
```bash
gh api --method POST \
  -H "Accept: application/vnd.github+json" \
  -H "X-GitHub-Api-Version: 2022-11-28" \
  "/repos/${OWNER}/${TARGET_REPO}/rulesets" \
  --input - <<EOF
{
  "name": "protect-main",
  "target": "branch",
  "enforcement": "active",
  "bypass_actors": [
    { "actor_id": 5, "actor_type": "RepositoryRole", "bypass_mode": "always" }
  ],
  "conditions": {
    "ref_name": { "include": ["refs/heads/main"], "exclude": [] }
  },
  "rules": [
    { "type": "deletion" },
    { "type": "non_fast_forward" },
    {
      "type": "pull_request",
      "parameters": {
        "required_approving_review_count": 1,
        "dismiss_stale_reviews_on_push": true,
        "require_code_owner_review": true,
        "require_last_push_approval": false,
        "required_review_thread_resolution": false
      }
    },
    {
      "type": "required_status_checks",
      "parameters": {
        "strict_required_status_checks_policy": true,
        "do_not_enforce_on_create": false,
        "required_status_checks": [
          { "context": "oracle-grade", "integration_id": ${ORACLE_JUDGE_APP_ID} },
          { "context": "public-ci", "integration_id": 15368 }
        ]
      }
    }
  ]
}
EOF
```

### A.5 Configure Restricted Builder Bot Identity (Zero `workflow` Scope)
1. **Topology A (Public Fork):** Confirm `BOT_USER` gets HTTP `404` on `/repos/${OWNER}/${TARGET_REPO}/collaborators/${BOT_USER}`, fork to `${BOT_USER}/${TARGET_REPO}`, set Actions fork policy to *"Require approval for first-time contributors"*, and verify on a live sandbox test PR that subsequent bot PRs run AFK without manual pause.
2. **Topology B (Private Repo, Pro+):** Grant `permission=push` (`Write` ONLY):
   ```bash
   gh api --method PUT "/repos/${OWNER}/${TARGET_REPO}/collaborators/${BOT_USER}" -f permission=push
   ```
   Confirm `BOT_USER` gets HTTP `404` on `${OWNER}/${ORACLE_REPO}` (zero read AND zero write).
3. **Verify Zero `workflow` Scope:**
   - **Classic PAT (`repo` ONLY, `workflow` unchecked):**
     ```bash
     curl -sI -H "Authorization: token <BOT_PAT>" https://api.github.com/user | grep -i '^x-oauth-scopes:'
     # MUST NOT contain "workflow"
     ```
     *(CLI Note: `gh auth login --with-token` may reject narrow classic tokens lacking `read:org`; write `~/.config/gh/hosts.yml` directly on the Builder host if needed.)*
   - **Fine-Grained PAT (`Contents: RW`, `Pull requests: RW`, `Workflows: No access`):** GitHub omits `x-oauth-scopes` on fine-grained PATs. Verify `Workflows: No access` in GitHub Settings AND run a negative push test confirming a dummy commit touching `.github/workflows/test.yml` fails with HTTP `403` (`refusing to allow a Personal Access Token to create or update workflow`).

### A.6 Lock `SPEC.md`, Run `oracle-gate init` & Bootstrap `engine.lock`
1. Complete final diff-only check of `SPEC.md` (`1.0.0`) on the Trusted Owner's laptop.
2. Commit final locked `SPEC.md` + `.github/CODEOWNERS` (`* @${OWNER}` and `SPEC.md @${OWNER}`) onto `main` protected by `protect-main` (A.4) so `BUILDER` cannot alter `SPEC.md` (and `Job R` enforces `SPEC.md` inside `FRAMEWORK_MANDATORY_LOCKED_PATHS`).
3. Run `oracle-gate init` as `OWNER` on each target repo to commit initial `oracle.config.yaml`, `REVIEW.md`, and `.github/workflows/{ci,dispatch-oracle}.yml` onto `main` before opening Builder PRs.
4. Initialize private `${OWNER}/${ORACLE_REPO}` with `state` and `regressions` orphan branches, Owner-only `engine.lock`, minimal bootstrap harness, and external cross-family `redteam/` suite (zero Builder read/write access) before launching Phase 1 implementation.
