import hashlib, pathlib, sys
req = pathlib.Path("INVARIANT_REQUIREMENTS.md")
if not req.exists(): sys.exit("FAIL: INVARIANT_REQUIREMENTS.md missing!")
raw = req.read_text(encoding="utf-8")
sha = hashlib.sha256(raw.encode("utf-8")).hexdigest()
lock = pathlib.Path(".invariant.sha256")
if not lock.exists(): lock.write_text(sha + "\n", encoding="utf-8")
elif lock.read_text(encoding="utf-8").strip() != sha:
    sys.exit("FAIL: INVARIANT_REQUIREMENTS.md hash mismatch (tampered!)")
missing = [f"REQ-0{i}" for i in range(1, 10) if f"REQ-0{i}" not in raw]
if missing: sys.exit(f"FAIL: missing invariants {missing}")
spec = pathlib.Path("SPEC-V2.md")
if spec.exists():
    stxt = spec.read_text(encoding="utf-8")
    for kw in ["E_strict", "Job 1B", "Q-LLM", "verified_at", "V0", "escalate_to_human", "RAG B", "tree hash"]:
        if kw.lower() not in stxt.lower():
            sys.exit(f"FAIL: SPEC-V2.md dropped required capability '{kw}'!")
print(f"SCOPE LOCK PASS (SHA-256={sha[:12]}... · 9/9 REQ invariants present)")
