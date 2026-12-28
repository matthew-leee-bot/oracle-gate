# AGENTS.md (Keep <=150 lines; repo code & Verification Contract ALWAYS take precedence)
- Priority order: (1) Signed Verification Contract -> (2) Existing working repo code -> (3) This file.
- Never hardcode answers to spec examples; implement the general rule.
- Fail loudly on external/IO errors (typed errors, no silent fallbacks or swallowed exceptions).
- Never modify locked test paths, fixtures, CI configs, or dependency lockfiles.
- If blocked by missing info or an impossible constraint, call escalate_to_human immediately.
