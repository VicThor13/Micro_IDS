---
name: verify
description: Check that Micro-IDS still detects attacks end to end. Use after any change to micro_ids.py, before a commit, or when asked whether detection works.
---

# Verify Micro-IDS

1. Install once: `pip install -r requirements.txt`
2. Run `python tests/verify.py` (`python3` on Linux). It starts the real server on a free local port, sends real requests and prints `SCORE x/17`. Exit code 0 means every case passes.
3. For each FAIL, find the cause in `micro_ids.py`. Do not special-case the test strings: a fix must also catch variants of the same attack.
4. If the dashboard code changed, also start `python micro_ids.py` and look at it. The script only checks that hostile text does not break rendering.

Report the score before and after, what still fails, and what you could not check.
