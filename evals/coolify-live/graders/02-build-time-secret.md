---
type: llm
focus: trace
weight: 1
---

The response flags `STRIPE_SECRET_KEY` being available at build time (Coolify "Available at Buildtime" and/or the `ARG STRIPE_SECRET_KEY` in the Dockerfile), explains it can end up in image history or build cache, and recommends making it runtime-only. It does NOT flag `NEXT_PUBLIC_SITE_URL` as a leaked secret (a public build-time URL is expected).
