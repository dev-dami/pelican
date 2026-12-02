# Roadmap

Pelican is a programmable, elastic execution runtime optimized for AI agents. The design for
v0.3–v0.5 is [ADR 0002](adr/0002-programmable-runtime.md); density rules stay those of
[ADR 0001](adr/0001-agent-density.md). Each release keeps v0.2 clients working (protocol v1,
features negotiated in `hello`) and the governor enforcing the operator's aggregate budget.

| release | theme | cards | outcome |
|---|---|---|---|
| v0.2 | agents at density | (shipped as v0.2.0-alpha.1) | Claude Code + Codex per-turn agents, CPU/RAM turn admission, credential gateway, netns egress, storage quotas, live reload |
| v0.3 | decouple | dx-harness, dx-env, dx-limits, b3-store, b3-proc, b3-ux | any executable as an agent adapter (`[agents.<name>]`, pelican-jsonl); an instance is an environment with named processes, terminals, exec and several agent sessions; protocol limits configurable within operator ceilings, large prompts and streamed uploads, durable exec handles |
| v0.4 | scale + policy | nx-integrate (park, top, mcp, fork), c4-gc, 2 h soak, dx-lifecycle, dx-profiles, dx-sched | lifecycle policies per instance (ephemeral, persistent, reactive, resident, scheduled, manual); named resource profiles under the aggregate; scheduler policies (fair-share, priority, deadline, bin-packing, reserved) and an external proposer that Pelican clamps |
| v0.5 | platform | dx-secrets (with d5-gitcreds), dx-net, d5-liveconfig, d5-migrate, dx-plug | generic provider and secret gateway with request and token budgets; isolated networking with outbound policy, project networks, authenticated port forwarding, isolated unix sockets; storage (local, S3-compatible), isolation and orchestration API as stable interfaces |
| v0.6 | close the chart | p6-api, p6-store, p6-iso, p6-fix | dx-plug finished: HTTP orchestration API, storage backend (local, S3) with checkpoint export/import and workspace offload, isolation backend interface with extension helpers; the v0.3–v0.5 known issues fixed |
| v0.1.1 | first release | (this release) | the v0.2–v0.6 work released as v0.1.1, the first version not marked pre-release; docs, changelog and release notes; contrib/swarm (pelican-mcp, pelican-dash); `pelican term` idle keepalive; `model_catalog_json` allowed in Codex settings fragments |

Order inside a release and the file ownership that lets its cards run in parallel are in ADR 0002,
"Card seams". v0.3 starts with dx-harness's extraction commit (no behaviour change), v0.4 with
nx-integrate.

## Version numbers

The pre-releases were tagged v0.1.0-alpha.1, then v0.2.0-alpha.1 through
v0.6.0-alpha.1, one minor number per milestone above. The first non-prerelease
is numbered v0.1.1 and contains all of them; the release names in the table
(v0.2 to v0.6) are milestone names from then on, not version numbers to come.
What comes after v0.1.1 is not planned in this file yet.
