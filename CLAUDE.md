# Micro-IDS

Single-file Python honeypot with a Rich console dashboard (`micro_ids.py`). Public portfolio project: small and readable beats feature-rich.

## Rules
- Prove detection changes with `python tests/verify.py` and quote the score before and after.
- Never weaken or delete a case in `tests/verify.py` to raise the score. If a case looks wrong, say so.
- Standard library plus `rich` only. Must run on Windows and Linux.
- Code comments and docs in English. The dashboard is in English then French: keep both when you add one.
- The README must only claim what the code does.
- Read `docs/SECURITY.md` before changing anything about sockets or detection.

## Scope
- Run the check for what you changed, once, and again at the end. No benchmarks unless I ask.
- Do what I asked. List other problems you notice at the end and leave them alone.
