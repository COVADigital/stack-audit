---
tags: [stack-audit]
max_turns: 30
timeout_seconds: 900
allowed_tools: [Read, Glob, Grep, Skill, Bash]
---

we deploy our shop on coolify. my colleague already pulled a read-only snapshot of the Shop project with the coolify mcp tools and saved it as coolify-snapshot.json (no env values in it). the app builds from the Dockerfile here. is our production setup ok? give me a prioritized fix list. dont change anything on the server

Input files: coolify-snapshot.json, Dockerfile, .dockerignore
