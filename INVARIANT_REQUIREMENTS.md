# INVARIANT REQUIREMENTS (OWNER-LOCKED -- NO AGENT MAY EDIT OR SHRINK)
- REQ-01 (Domain-Agnostic Core): Zero hardcoded project names, stacks, or domain enums in core.
- REQ-02 (Physical Custody Wall): Untrusted Builder isolated on Fork PR, HTTP 404 Vault, 0 workflow scope, read-only test/CI FS.
- REQ-03 (Upstream Spec Audit): Every task starts with a 1-page Contract audited by blank-slate Goldfish against original user ask (no impl bodies).
- REQ-04 (Case-by-Case Examiner + QA): Per-task verify.sh + additive review.yaml frozen in Phase A, passing Lean Oracle QA (V0-V4, V6).
- REQ-05 (MANDATORY Dynamic Live Test & UAT / Q-LLM): Live test & UAT is MANDATORY on every feature/bugfix PR (NEVER optional; NEVER hardcoded to screenshots; skipping requires explicit Owner signature). Dynamically matches whatever real world the project touches via Job 1B: live internet/real APIs (Phase B scoped broker), capped test LLM API keys, interactive driving-sim/UI video + CaMeL-quarantined Q-LLM, or physical hardware/robot bench runs (e.g., cooking robot executes 1 real cook cycle) -- strictly 0 Vault/Judge signing keys, causal state/render/sensor deltas, deterministic bug replay, honest verified_at rung.
- REQ-06 (Anti-Reward-Hacking Core): Loud camera-log deterrence, pre-step rule push, E_strict scrubbed runner, auto-stop escalate_to_human, loud failure laws.
- REQ-07 (Hardened RAG Split): Pushed core rules; deterministic SHA-pinned Docs Pack for Builder; manifest-locked Reference RAG A + curated enumerated RAG B (<=40 cards, 90d expiry, holdout-tested, contagion audit).
- REQ-08 (Calibrated Blind Panel + Notary): Job 2 calibrated on 20/10 train/holdout, blind to Job 1A PASS, locks verdict pre-confession, split -> Owner; Job 3 5s Notary pins exact tree hash (no green badge).
- REQ-09 (Risk-Tiered Human-First + Scale): Human-First merge on Med/High risk, 10-20% sample audit on Low risk, 1-line swap to private GPU/gVisor runner when needed.
