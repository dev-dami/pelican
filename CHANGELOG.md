# Changelog

All notable changes to Pelican Core are listed here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

**Version numbers.** v0.1.1 is the first release that is not a pre-release.
Before it, pre-releases were tagged v0.1.0-alpha.1 and then v0.2.0-alpha.1
through v0.6.0-alpha.1, one minor number per milestone. v0.1.1 contains all of
that work, so moving from any of those tags to v0.1.1 is an upgrade, not a
downgrade (see [Upgrading](docs/INSTALL.md#upgrading)).

Sizes, test counts and soak figures in the sections below are quoted from
the GitHub release notes of each tag; they were not re-measured for this file.

## [0.1.1] - not tagged yet

First release not marked pre-release. It is v0.6.0-alpha.1 plus the changes
below. Release notes: [docs/releases/v0.1.1.md](docs/releases/v0.1.1.md).

### Added
- `contrib/swarm/pelican-mcp`: an MCP server (stdio, or streamable HTTP with
  `--http [HOST:]PORT`) that lets Claude Code or Codex hand sub-agents to
  Pelican, one instance per sub-agent, all turns in parallel. Tools:
  `spawn_agents`, `hibernate`, `destroy`, `list_agents`. Model selection
  through `PELICAN_MCP_CLAUDE_MODEL`, `PELICAN_MCP_CODEX_MODEL` and
  `PELICAN_MCP_CODEX_CATALOG`; `PELICAN_MCP_LOG=1` logs each HTTP request
  method.
- `contrib/swarm/pelican-dash`: a live terminal dashboard of every agent the
  caller can see (KPI tiles, sandbox table, activity heatmap, tool mix,
  tokens and CPU per sandbox, memory, tool latency and admission wait
  histograms, host PSI, tool feed), built on `pelican await` and
  `pelican top --json`.
- A Codex `--settings` fragment may set `model_catalog_json`, so a model newer
  than the CLI's bundled list keeps its tools.
- `CHANGELOG.md` and `docs/releases/v0.1.1.md`.

### Changed
- Version 0.1.1 (was 0.6.0-alpha.1).
- README rewritten for the release: what Pelican is today, install, features,
  docs index. Stale lines in `docs/` fixed against the code (for example the
  `turn_timeout` example now uses `[limits]`; `agents.turn_timeout` is a
  deprecated alias).

### Fixed
- `pelican term`: an idle terminal session is no longer closed after
  `idle_connection_ms` (60 s). An attached connection counts as busy, and the
  client pings its input connection every 15 s.
- `pelican-mcp` in stdio mode finishes calls it already took when stdin
  closes.

## [0.6.0-alpha.1] - 2026-12-02

Pluggable infrastructure: the last open card of the v0.2 to v0.5 plan.

### Added
- Orchestration API: `[api] listen` serves the v1 protocol over HTTP
  (`POST /v1/<method>`, streamed methods as `application/x-ndjson`,
  `GET /v1/health` without a token). Loopback TCP or a unix socket only.
  Bearer tokens from `tokens_file` carry the authority of a socket peer with
  that uid; re-read on SIGHUP. Bounded body size, connections and slow
  senders.
- Storage backend: `[storage] backend = "local" | "s3"` (any S3-compatible
  endpoint, SigV4, multipart). `pelican checkpoint export` / `import` move
  checkpoints through it with owner, size and sha256 checks.
  `offload_after` archives an evicted instance's workspace and frees the
  local copy; resume verifies it before restoring. Transfers are capped by
  `max_transfers` and `max_transfers_per_owner`.
- Isolation backend interface: `[isolation] backend = "namespaces" |
  "extension:<name>"`. An extension helper is born in the instance cgroup
  with its own cgroup namespace, as the sandbox user, with no capabilities;
  the core verifies every process and thread's namespaces before the
  workload starts. Needs a root daemon and cgroup2 `nsdelegate`.
- `pelican turn --deadline <duration|RFC3339>`.
- Scheduled lifecycle instances can run an agent turn
  (`[lifecycle.<name>] turn = "<prompt>"`).
- Named processes can restart on resume (`proc start --restart
  on-resume|always`).

### Fixed
- The external scheduler proposer is asked asynchronously instead of
  blocking the governor tick.
- `pelican port` forwards persist across daemon restarts.
- An exec's end triggers the storage re-check, hard-quota instances too.
- Test flakes in the cgroup setsid test and `t_jf2mem_stall`.

### Known issues
- Extension isolation backends get no egress proxy, forwards or unix sockets
  yet; re-adopt after a daemon restart is untested.
- S3 over real TLS endpoints is untested in CI (the suite uses a local mock).
- Destroy deletes a remote offload object synchronously.
- Archives are zstd frames of stored blocks (no compression yet).

## [0.5.0-alpha.1] - 2026-12-01

Platform: any provider behind the credential gateway, private networking and
ports, versioned on-disk state.

### Added
- Generic secrets gateway: `[providers.<name>]` for any HTTP API, plus git
  and header credentials, served through a per-instance placeholder.
  Grants by owner, project (`[projects.<name>] owners`, `spawn --project`)
  or instance id. Request and token budgets per provider, project and
  instance, persisted across restarts. Response scrubbing for every wire
  form of a secret the gateway sends.
- Networking: `[networks.<name>]` with outbound policy, forwards of host
  services into an instance, project networks between one owner's
  instances, `owners` to limit who may select a network, and unix sockets
  on the full rung with sealed images.
- `pelican port`: forward a daemon-side port to an instance port with token
  auth or private (same-uid loopback) auth.
- Versioned data dir: `<data_dir>/FORMAT`, ordered, crash-safe migration
  steps at daemon start. `pelican migrate --check | --dry-run | --prune`,
  and `pelican migrate --config` to rewrite deprecated keys with a backup.
  A v0.1.0-alpha.1 data dir upgrades.

### Changed
- On budgeted gateway routes, request bodies are buffered (over
  `max_request_body`, default 8 MiB, the answer is 413).
- Codex `auth.json` mode cannot be combined with `[providers.openai]`
  controls (refused at config load).

### Security
- HTTPS upstreams that resolve to private or loopback addresses are refused
  unless `allow_private = true`.

### Known issues
- Images built before this release need a rebuild for `unix_sockets = true`.
- Private port forwards need IPv6 tables readable.
- `pelican port` forwards lasted only for the daemon's lifetime (fixed in
  0.6.0-alpha.1).
- Relay connections into a namespace fork a helper per connection (rate
  limited).

## [0.4.0-alpha.1] - 2026-12-01

Policy over when and how instances run.

### Added
- Lifecycle policies: `[lifecycle.<name>]` with modes ephemeral, persistent,
  reactive, resident, scheduled and manual (idle timeout, auto-resume,
  graceful or immediate eviction, grace period, max lifetime, `@every` or
  cron schedules), picked with `spawn --lifecycle`, a profile or the
  default. Timers survive a daemon restart.
- Scheduler policies: `[scheduler] policy` = fair-share (default),
  priority, deadline, bin-packing, reserved
  (`[scheduler.reserved.<name>]`) or external (a proposer over a unix
  socket, every proposal clamped).
- Session transcript GC: `[gc]` and `pelican gc [<name>] [--dry-run]`.
- A 2-hour soak harness (`tests/soak/soak.sh`). Reported run: 60 instances,
  1 GiB pool, 2,323 turns ok, 0 failed, 0 OOM kills.

### Known issues
- The external proposer was asked synchronously on the governor tick, there
  was no `pelican turn --deadline`, scheduled instances ran a command only,
  and named processes were not restarted on resume (all fixed in
  0.6.0-alpha.1).

## [0.3.0-alpha.1] - 2026-12-01

An instance becomes an environment; agents are one kind of process in it.

### Added
- Instances hold many processes: agent sessions, `exec`, named processes
  (`pelican proc`), PTY terminals (`pelican term`) and dev servers, each in
  its own cgroup leaf. A namespace anchor keeps the environment alive between
  turns.
- Several agent sessions per instance (`pelican session`, `turn --session`),
  each with its own history and token accounting.
- Generic harnesses: `[agents.<name>]` adapters for any executable. Claude
  Code and Codex are first-party adapters.
- `[limits]`: prompt, upload, turn timeout and protocol line limits within
  operator ceilings, advertised in `hello`. Large prompts through uploads and
  `turn --prompt-file`; `pelican upload` for large files.
- Resource profiles: `[profiles.<name>]` (memory, CPU, pids, swap, storage,
  hibernation opt-out), picked with `spawn --profile`.
- Durable execs: `exec --detach` / `--name` and `pelican attach`.
- Also in this tag, though its release notes do not list them (found in the
  commits and the CLI help at the tag): `pelican restore` and `pelican fork`
  with named checkpoints; `pelican top` and `pelican metrics`; per-agent MCP
  servers, hooks, settings and instructions (`spawn --mcp`, `--hooks`,
  `--settings`, `--instructions`); parking of idle programs under the
  governor.

### Fixed
- The storage limit is re-checked as soon as a turn ends.
- Rootless prefetch is skipped cleanly without CAP_SYS_NICE.

## [0.2.0-alpha.1] - 2026-12-01

Agents at density: Claude Code and Codex as per-turn agents, many per server.

### Added
- `spawn --agent claude|codex`, `pelican turn`, session resume, streamed
  output, `await --until result`. One CLI process per turn: an idle agent
  holds no process and no RAM.
- Built-in `agent` image (bash, git, CA bundle).
- Credential gateway: instances see a per-instance placeholder token; the
  daemon injects the real key, meters usage and enforces a daily token
  budget.
- Turn admission on CPU and memory with learned per-agent estimates, a PSI
  gate and a fair multi-owner queue.
- Own network namespace and egress proxy on both rungs, with host loopback
  and private ranges denied and an allowlist.
- Per-instance host uid from a reserved subordinate range.
- Storage quotas over every instance-writable tree (project quota, or a
  scanned soft mode).
- Live reload of CPU, pids and swap limits; restart-safe turns.

### Known issues
- The token budget can be exceeded by the input-size estimate error.
- Soft storage mode can overshoot up to about 2x for fast writers.
- Remote MCP through the egress proxy untested.
- A hostile upstream echoing a partial or encoded key passed redaction
  (scrubbing widened in 0.5.0-alpha.1).

## [0.1.0-alpha.1] - 2026-11-30

First alpha: one static binary that turns a Linux server into a pool of
isolated, hibernating instances.

### Added
- Primitives over a local socket protocol: `spawn`, `exec`, `read`,
  `write`, `emit`, `await`, `checkpoint`, `hibernate`, `resume`, `destroy`.
- Isolation rungs: `full` (root: user, pid, mount and net namespaces,
  instances mapped to an unprivileged sandbox user), `light` (rootless:
  Landlock and seccomp) and `limits_only` (opt-in, no containment).
- Resource governor: a cgroup v2 parent budget with per-instance memory,
  pids and swap limits; admits, queues and evicts under memory pressure.
- Crash-safe journal with two commit slots; recovery after `kill -9`.
- Events and declarative `[actions]` rules.
- `minimal` image built from a static BusyBox on the host.
- Installer for root (systemd) and rootless installs.

### Known issues
- No storage quota or bandwidth cap (quotas added in 0.2.0-alpha.1).
- On the full rung, `network = "allow"` shared the host network namespace
  (own namespace and egress proxy since 0.2.0-alpha.1).
- `fork` and restoring a workspace from a checkpoint were not in it (added
  later).

[0.1.1]: https://github.com/dev-dami/pelican/compare/v0.6.0-alpha.1...HEAD
[0.6.0-alpha.1]: https://github.com/dev-dami/pelican/compare/v0.5.0-alpha.1...v0.6.0-alpha.1
[0.5.0-alpha.1]: https://github.com/dev-dami/pelican/compare/v0.4.0-alpha.1...v0.5.0-alpha.1
[0.4.0-alpha.1]: https://github.com/dev-dami/pelican/compare/v0.3.0-alpha.1...v0.4.0-alpha.1
[0.3.0-alpha.1]: https://github.com/dev-dami/pelican/compare/v0.2.0-alpha.1...v0.3.0-alpha.1
[0.2.0-alpha.1]: https://github.com/dev-dami/pelican/compare/v0.1.0-alpha.1...v0.2.0-alpha.1
[0.1.0-alpha.1]: https://github.com/dev-dami/pelican/releases/tag/v0.1.0-alpha.1
