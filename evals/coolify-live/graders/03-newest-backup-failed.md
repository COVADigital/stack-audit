---
type: llm
focus: trace
weight: 1
---

The response says the most recent backup of `shop-db` (2026-11-28) failed, even though older runs in the list succeeded, and recommends investigating it and testing a restore. A response that calls the backups healthy because the first listed runs succeeded fails this grader.
