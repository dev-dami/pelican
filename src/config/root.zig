//! config: pelican.toml schema (ARCHITECTURE.md §2 and §5), loading, and the
//! `config get` / `config set` / `config init` commands. `config reload` is a
//! daemon request; the daemon uses `diff` to see which sections changed.
//! After parsing: sizes are bytes, rates are bits/s, durations are
//! milliseconds (field names end in `_ms`; the TOML key drops the suffix).
//! File: root /etc/pelican/pelican.toml, rootless
//! $XDG_CONFIG_HOME/pelican/pelican.toml (platform.resolvePaths), or
//! `--config PATH`.
const std = @import("std");
const Ctx = @import("../ctx.zig").Ctx;
const exit = @import("../ctx.zig").exit;
const platform = @import("../platform/root.zig");
pub const toml = @import("toml.zig");
pub const units = @import("units.zig");
pub const listen = @import("listen.zig");
/// dx-net: [networks.<name>], [instance.network], [instance.ports], [network].
pub const net = @import("net.zig");
pub const edit = @import("edit.zig");
const cli_help = @import("../cli/root.zig").help;
const egress_policy = @import("../egress/policy.zig");
const egress_gateway = @import("../egress/gateway.zig");
const egress_secrets = @import("../egress/secrets.zig");
const agents_adapter = @import("../agents/adapter.zig");
const agents_native = @import("../agents/root.zig").native;

const KiB: u64 = 1024;
const MiB: u64 = 1024 * KiB;
const GiB: u64 = 1024 * MiB;

pub const file_name = "pelican.toml";
/// Larger config files are rejected.
pub const max_file_bytes = 1 << 20;

pub const Host = struct {
    memory: u64 = 6 * GiB,
    cpu: f64 = 3.0,
    storage: u64 = 60 * GiB,
    swap: u64 = 2 * GiB,
    /// cgroup pids.max of the whole pelican tree. 0 = no host-wide cap
    /// (each instance still has instance.pids_max).
    pids_max: u32 = 0,
    /// Bits per second, per instance and direction, enforced by the egress
    /// proxy (network = "allow"). 0 = unlimited.
    network_bandwidth: u64 = 100_000_000,
};

pub const Runtime = struct {
    max_instances: u32 = 1000,
    max_active_instances: u32 = 64,
    max_pending_events: u32 = 100_000,
    /// Empty = platform default (root: /var/lib/pelican, rootless: XDG data).
    data_dir: []const u8 = "",
};

pub const Instance = struct {
    memory_default: u64 = 1 * GiB,
    memory_min: u64 = 32 * MiB,
    memory_max: u64 = 4 * GiB,
    memory_elastic: bool = true,
    cpu_weight: u32 = 100,
    storage_max: u64 = 5 * GiB,
    /// Files, dirs and links per instance (workspace + upper): the project
    /// quota's inode limit (hard) or the scan's budget (soft). 0 = no limit.
    inodes_max: u64 = 1_000_000,
    /// cgroup pids.max per instance: a fork bomb stops at this many tasks
    /// instead of exhausting the operator's TasksMax.
    pids_max: u32 = 4096,
    /// cgroup memory.swap.max per instance. 0 = no swap: an instance over
    /// its memory cap is OOM-killed instead of thrashing the host's swap.
    swap_max: u64 = 0,
    /// dx-profiles: the [profiles.<name>] a spawn without --profile uses;
    /// "" = none (the values above).
    profile: []const u8 = "",
    /// dx-lifecycle: the lifecycle policy a spawn uses when neither
    /// --lifecycle nor its profile names one: a [lifecycle.<name>] table or
    /// a built-in mode name; "" = persistent (v0.2 behaviour).
    lifecycle: []const u8 = "",
};

/// One `[lifecycle.<name>]` table (card dx-lifecycle, ADR 0002 §3). The
/// six mode names are also built-in policies with these defaults; a table
/// of the same name overrides them. Unknown keys are refused; modes,
/// eviction and schedule are validated by daemon/lifecycle.zig.
pub const LifecyclePolicy = struct {
    name: []const u8,
    /// ephemeral | persistent | reactive | resident | scheduled | manual;
    /// "" = the table's name when it is a mode, else persistent.
    mode: []const u8 = "",
    /// Idle this long -> hibernate (ephemeral: destroy); null =
    /// hibernation.idle_timeout.
    idle_timeout_ms: ?u64 = null,
    /// A turn/exec on a hibernated instance resumes it first; null = the
    /// mode's default (reactive: true, manual: always false, else
    /// limits.auto_wake).
    auto_resume: ?bool = null,
    /// graceful (SIGTERM, wait `grace`, then kill) | immediate (kill).
    eviction: []const u8 = "",
    grace_ms: ?u64 = null,
    /// scheduled: "@every <duration>" or a 5-field cron line (UTC).
    schedule: []const u8 = "",
    /// scheduled, agent instances: the prompt each schedule tick runs as an
    /// agent turn (a program instance's tick relaunches its command).
    turn: []const u8 = "",
    /// ephemeral: destroyed this long after spawn even if still running.
    max_lifetime_ms: ?u64 = null,
    /// ephemeral: hibernate (keep the workspace) instead of destroying.
    keep_workspace: bool = false,
};

/// One `[profiles.<name>]` table (card dx-profiles, ADR 0002 §4): named
/// per-instance resource values. A key left out takes the [instance]
/// value; every value is clamped to the operator ceilings ([instance]
/// maxima, host.cpu) when it is resolved (daemon/profiles.zig). Unknown
/// keys are refused. `lifecycle` and `network` are names their owning
/// cards validate; stored as given.
pub const Profile = struct {
    name: []const u8,
    memory_min: ?u64 = null,
    memory_max: ?u64 = null,
    storage_max: ?u64 = null,
    cpu_weight: ?u32 = null,
    /// cgroup cpu.max in CPUs; 0 = none.
    cpu_max: ?f64 = null,
    pids_max: ?u32 = null,
    swap_max: ?u64 = null,
    /// false: the governor never evicts it (it still counts against the
    /// budget; a spawn whose non-evictable floors exceed the pool is refused).
    hibernate: bool = true,
    /// dx-sched: the governor priority of its instances (-128..127), read
    /// live by the `priority` policy (and fair-share weights); null = 0.
    priority: ?i8 = null,
    lifecycle: []const u8 = "",
    network: []const u8 = "",
};

/// [scheduler] policy (dx-sched, ADR 0002 §5): fair-share is v0.2.
pub const Policy = enum { @"fair-share", priority, deadline, @"bin-packing", reserved, external };

/// One `[scheduler.reserved.<name>]` table (dx-sched): memory and a CPU
/// weight guaranteed to the instances of one owner (uid) or profile. With
/// neither `owner` nor `profile`, the table name is the profile name.
pub const SchedReserved = struct {
    name: []const u8,
    memory: u64 = 0,
    cpu_weight: u32 = 0,
    owner: ?u32 = null,
    profile: []const u8 = "",
};

/// How the governor sets each instance's memory.max (hard cap).
pub const HardLimitMode = enum {
    /// sum(memory.max) may exceed the pool; memory.oom.group makes any OOM
    /// kill exactly one whole instance, which the governor accounts.
    overcommit,
    /// sum(memory.max) <= pool minus a reserve, always: the parent cannot
    /// OOM, at the cost of idle headroom other agents cannot use.
    strict,
};

/// Defaults suit one VPS running about 20 active agents (the default host
/// share is 6 GiB, 3 CPUs). Agents are bursty, mostly idle or waiting on a
/// model, and a turn runs from seconds to a few minutes.
pub const Scheduler = struct {
    policy: Policy = .@"fair-share",
    /// policy = "external": the proposer's unix socket (absolute path; the
    /// operator runs the proposer). TOML `external.socket` under
    /// [scheduler], i.e. a [scheduler.external] table with `socket`.
    @"external.socket": []const u8 = "",
    /// No valid proposal within this long: fair-share for that tick.
    @"external.timeout_ms": u64 = 200,
    memory_high_watermark: f64 = 0.85,
    memory_low_watermark: f64 = 0.65,
    /// Off: a preempted agent loses a turn in progress (work and model
    /// tokens). With ~20 agents, hibernating idle ones frees room instead.
    preemption: bool = false,
    /// Off: preemption (when on) only evicts instances of the requester's
    /// own uid, so one user cannot stop another user's running work.
    cross_owner_preemption: bool = false,
    /// overcommit: 20 agents rarely peak together, so letting one use idle
    /// headroom beats reserving every cap; a rare OOM kills one instance.
    hard_limit_mode: HardLimitMode = .overcommit,
    /// Per instance: no limit decrease within this long of its last change,
    /// and no pressure/slot eviction within this long of admission (TOML
    /// "cooldown"). 10 s spans a few governor ticks, damping flapping.
    cooldown_ms: u64 = 10_000,
    /// Fraction of the pool the elastic split leaves unallocated (0 <= x
    /// < 1): 10% of 6 GiB keeps ~600 MiB so an arriving or resuming agent
    /// fits without forcing other limits down inside their cooldown.
    lend_reserve: f64 = 0.10,
    /// While the head request is blocked, smaller later ones may pass it
    /// until it has waited this long; then capacity is reserved for it
    /// (TOML "backfill_window"). 60 s is about one short agent turn, so
    /// small work keeps flowing but the head is not starved.
    backfill_window_ms: u64 = 60_000,
    /// A blocked head that has waited this long may preempt (preemption on)
    /// or is rejected; 0 = never (TOML "head_timeout"). 3 min covers a long
    /// agent turn finishing and freeing room, before giving up on it.
    /// Must be 0 or at least backfill_window.
    head_timeout_ms: u64 = 180_000,
    /// An instance evicted for pressure may not resume within this long,
    /// doubling per repeated cycle (TOML "resume_backoff"). 30 s lets the
    /// pressure ease without parking an agent for long; it stops thrash.
    resume_backoff_ms: u64 = 30_000,
    /// Consecutive calm samples after an eviction (pressure and usage back
    /// under the low marks) that waive the resume backoff. 3 rides out one
    /// noisy reading without flapping.
    calm_ticks: u32 = 3,
};

pub const Compression = enum { none, lz4 };

/// `[gc]` (card c4-gc): disk GC of agent CLI session transcripts. All
/// values are operator ceilings, read live (a reload applies at the next
/// run). Only transcripts the CLI would resume from are ever removed, and
/// only whole (never compressed); a live session's current one never.
pub const Gc = struct {
    /// false: no periodic run (`pelican gc` still works).
    enabled: bool = true,
    /// Transcripts of no live session older than this go (0 = keep none
    /// beyond the closed-session rule and the byte cap).
    transcript_keep_days: u32 = 30,
    /// Per instance: transcripts together above this lose their oldest
    /// non-live files first (0 = no cap).
    transcript_max_bytes_per_instance: u64 = 256 * 1024 * 1024,
    /// Transcripts of a closed session go after this many days.
    closed_session_keep_days: u32 = 7,
    /// How often the periodic run starts (it works through the instances
    /// a few per governor tick).
    interval_ms: u64 = 60 * 60_000,
};

pub const Hibernation = struct {
    enabled: bool = true,
    /// An instance with no CPU or IO activity for this long is hibernated.
    /// 5 min rides out a model call or a slow test run.
    idle_timeout_ms: u64 = 5 * 60_000,
    hibernate_on_await: bool = true,
    compression: Compression = .lz4,
    lazy_restore: bool = true,
    /// Freeze (cgroup freezer) idle instances in memory as a cheap first
    /// step before a full hibernate. Off until the governor uses it.
    suspend_enabled: bool = false,
};

/// deny: no network (own net namespace, loopback only).
/// allow: full and light rungs keep their own net namespace and reach out
///   only through the daemon's egress proxy (HTTPS_PROXY), filtered by
///   egress_allow and the private-address policy. A light host that cannot
///   create a net namespace refuses it (choose "host" explicitly).
/// host: legacy, NOT isolated: the instance shares the host network
///   namespace (host loopback services and abstract unix sockets).
pub const Network = enum { deny, allow, host };

pub const Security = struct {
    network: Network = .deny,
    /// network = "allow" (full and light rungs): hosts the egress proxy may reach.
    /// Empty = any public host. Entries: "api.anthropic.com" (exact),
    /// "*.openai.com" (any subdomain), "*", or an IP literal. Loopback,
    /// link-local (metadata 169.254.169.254), private (RFC 1918/ULA) and
    /// host addresses are refused unless an exact entry names the host.
    egress_allow: []const []const u8 = &.{},
    /// Proxied connections open at once across all instances (each
    /// instance is also capped at 64). Past it the proxy answers 503.
    egress_max_connections: u32 = 512,
    privileged: bool = false,
    /// On a host with no isolation (rung limits_only), let root or the
    /// daemon's own uid run `exec` on the host anyway. Not a sandbox.
    allow_host_exec: bool = false,
    /// Unprivileged account sandboxed commands run as (root mode).
    sandbox_user: []const u8 = "pelican-sandbox",
    /// Root, rung full: host ids reserved for instances, "<start>:<count>".
    /// Each instance gets its own uid (and the gid of the same number),
    /// the owner of its user namespace; the last one is kept for the
    /// daemon's startup probe. "" = the `pelican` entry of /etc/subuid and
    /// /etc/subgid, else every instance shares sandbox_user (warned).
    uid_range: []const u8 = "",
    /// Group allowed to connect to the daemon socket. null = only root and
    /// the daemon's own uid (TOML: leave the key out).
    socket_group: ?[]const u8 = null,
};

/// `[agents]`: Claude Code / Codex per-turn agents (card a2-turn). The
/// binary paths and base URLs are trusted operator config: the CLI sends the
/// API key to the base URL. `creds.*` keys may also be written as an
/// `[agents.creds]` table.
pub const Agents = struct {
    /// Path of the `claude` binary; "" = look it up in the daemon's PATH.
    /// Symlinks are resolved (claude lives at ~/.local/share/claude/versions/<v>).
    claude: []const u8 = "",
    /// Path of the native `codex` binary; "" = PATH. An npm wrapper
    /// (codex.js) is resolved to the vendored musl binary next to it.
    codex: []const u8 = "",
    /// API base URL override (a proxy, or a test mock); "" = the CLI default.
    claude_base_url: []const u8 = "",
    codex_base_url: []const u8 = "",
    /// Default per-turn timeout; the whole turn's process tree is killed then.
    turn_timeout_ms: u64 = 600_000,
    /// Files holding the API keys, read by the daemon at turn time. Must be
    /// regular files owned by the daemon user, mode 0600 or stricter.
    @"creds.claude_api_key_file": []const u8 = "",
    @"creds.openai_api_key_file": []const u8 = "",
    /// Claude: an OAuth token (`CLAUDE_CODE_OAUTH_TOKEN` form) instead of an
    /// API key; same file rules. Like the key, it stays in the daemon.
    @"creds.claude_oauth_token_file": []const u8 = "",
    /// Codex: a ChatGPT login (auth.json). It cannot go through the
    /// gateway, so it is copied into the agent home: the instance CAN read
    /// it (status and doctor warn). Off by default; an API key wins.
    @"creds.codex_auth_json_file": []const u8 = "",
    /// Credential gateway (card a2-creds) upstreams, in base-URL form ("" =
    /// claude_base_url / codex_base_url, else the public API). https only;
    /// http:// only to a loopback host with allow_http_loopback (tests).
    @"gateway.anthropic_upstream": []const u8 = "",
    @"gateway.openai_upstream": []const u8 = "",
    @"gateway.allow_http_loopback": bool = false,
    /// More API calls the gateway forwards, beyond the built-in list
    /// (Claude Code / codex calls): "METHOD /anthropic/<path>" or
    /// "METHOD /openai/v1/<path>", matched exactly. Everything else: 403.
    @"gateway.extra_paths": []const []const u8 = &.{},
    /// Largest request body the gateway buffers to rewrite with its new
    /// Content-Length (an OpenAI body under max_tokens_per_day, which may
    /// get max_output_tokens inserted); larger ones get 413.
    @"gateway.max_request_body": u64 = egress_gateway.default_max_request_body,
    /// Per instance, input + output tokens per UTC day counted at the
    /// gateway; past it requests get 429. 0 = no budget.
    max_tokens_per_day: u64 = 0,
    /// d5-mcp: a hooks file (JSON, Claude Code hooks schema, which codex
    /// shares) applied to every agent instance; a spawn's `--hooks` wins.
    /// Read at turn time: a regular file owned by root or the daemon user,
    /// not group/other-writable, at most 16 KiB. The hooks run inside the
    /// instance. "" = none.
    hooks_file: []const u8 = "",
};

/// d5-mcp: one `[agents.mcp.<name>]` table, an MCP server every agent
/// instance gets (a spawn's `--mcp <name>=...` of the same name wins).
/// `command` (+ `args`, `env` as "KEY=value") runs it inside the instance
/// over stdio; `url` (+ `headers` as "Name: value") is a remote
/// streamable-HTTP server reached through the instance's network policy.
pub const AgentMcp = struct {
    name: []const u8,
    command: []const u8 = "",
    args: []const []const u8 = &.{},
    env: []const []const u8 = &.{},
    url: []const u8 = "",
    headers: []const []const u8 = &.{},
};

/// `[governor]`: turn admission (card a2-admit, ADR 0001). Only K agent
/// turns run at once; the rest wait in a fair, bounded queue.
pub const Governor = struct {
    /// Turns running at once; 0 = auto: min(pool / m_live, CPUs x T_turn /
    /// c_turn), learned from finished turns.
    max_live_turns: u32 = 0,
    /// Live memory one turn needs (the learner's prior); 0 = per agent
    /// (claude 128 MiB, codex 40 MiB, from the density spike).
    turn_memory_estimate: u64 = 0,
    /// PSI some avg10 (%) of the Pelican cgroup at or above which queued
    /// turns wait (resume under 3/4 of it); 0 = gate off.
    cpu_pressure_max: f64 = 40,
    memory_pressure_max: f64 = 20,
    /// Turns waiting at once; past it `turn` is refused (limit_reached).
    max_queued_turns: u32 = 10_000,
    /// A turn queued this long fails with `timeout` (0 = never).
    queue_timeout_ms: u64 = 600_000,

    // Park ladder (card c4-park, ADR 0001) for instances with a live
    // program (a dev server, an interactive session). Per-turn agents have
    // no process between turns and are never parked mid-turn.
    /// No CPU or IO activity this long -> parked (cgroup.freeze; thaw in
    /// ms). 0 = parking off. Must be shorter than hibernation.idle_timeout
    /// (when hibernation is on), which a parked instance is then exempt from.
    park_after_ms: u64 = 0,
    /// Idle this long -> its memory is pushed to swap (memory.reclaim) while
    /// parked. 0 = never. Needs swap: host swap free and instance.swap_max
    /// above 0, else skipped. Must be 0 or at least park_after.
    reclaim_after_ms: u64 = 0,
    /// On wake, read a reclaimed instance's private memory back in
    /// (process_madvise MADV_WILLNEED) while it is still frozen, then thaw.
    prefetch: bool = true,
    /// Instances never parked: exact names, or a prefix ending in '*'.
    no_park: []const []const u8 = &.{},
};

/// `[storage]` (card p6-store, ADR 0002 §9): the StorageBackend that
/// checkpoint exports and offloaded workspaces go to. Read at daemon start.
pub const Storage = struct {
    /// local (a dir under the data dir: <data_dir>/store) | s3.
    backend: []const u8 = "local",
    /// An instance evicted (hibernated) this long has its workspace
    /// archived to the backend and the local copy freed; a resume
    /// downloads it first. 0 = never.
    offload_after_ms: u64 = 0,
    /// Storage transfers (offload, resume download, checkpoint export /
    /// import) running at once, daemon-wide; one more is refused (busy)
    /// before any work. Read at daemon start.
    max_transfers: u32 = 4,
    /// The same per instance owner (uid); admins are exempt.
    max_transfers_per_owner: u32 = 2,
    /// `[storage.s3]`: any S3-compatible endpoint (AWS, MinIO, R2, ...).
    /// https://host[:port]; http:// only to a loopback address (a local MinIO, tests).
    @"s3.endpoint": []const u8 = "",
    @"s3.bucket": []const u8 = "",
    @"s3.region": []const u8 = "us-east-1",
    /// Prepended to every key ("host-a/").
    @"s3.prefix": []const u8 = "",
    /// A `[secrets.<name>]` with kind = "aws-keys" (value "<key id>:<secret key>").
    @"s3.credentials": []const u8 = "",
    /// Or: an AWS shared-credentials file ([default] aws_access_key_id /
    /// aws_secret_access_key), absolute, 0600, owned by the daemon user.
    @"s3.credentials_file": []const u8 = "",
    /// true: https://endpoint/bucket/key (MinIO); false: https://bucket.endpoint/key.
    @"s3.path_style": bool = false,
    /// Objects larger than this go up as a multipart upload in parts of
    /// this size (5MiB..5GiB).
    @"s3.part_size": u64 = 64 * 1024 * 1024,
};

/// `[metrics]` (card c4-top): the optional Prometheus text endpoint.
/// `[isolation]` (card p6-iso, ADR 0002 §9): which IsolationBackend starts
/// every instance process. Read at daemon start.
pub const Isolation = struct {
    /// "namespaces" (the v0.2 rungs) or "extension:<name>" (a portable
    /// extension in [extensions.<name>] with the capability "isolation").
    backend: []const u8 = "namespaces",
};

/// The `[extensions.<name>]` an `[isolation] backend` names, or null for
/// "namespaces" (or anything else, which validation refuses).
pub fn isolationExtension(backend: []const u8) ?[]const u8 {
    if (!std.mem.startsWith(u8, backend, "extension:")) return null;
    return backend["extension:".len..];
}

pub const Metrics = struct {
    /// "host:port" (numeric); "" = off. Loopback unless explicitly set
    /// otherwise (`pelican doctor` warns). Read at daemon start.
    listen: []const u8 = "",
    /// Add instance/owner labelled series (one per instance each). On the
    /// HTTP endpoint only with `token_file` (refused at validation without
    /// one); `pelican metrics` over the socket shows a caller its own.
    per_instance: bool = false,
    /// Absolute path of a file holding the bearer token the endpoint
    /// requires (0600, owned by the daemon user); "" = no token. Read at
    /// daemon start.
    token_file: []const u8 = "",
    /// false: non-admin callers of `metrics` / `pelican top` get only their
    /// own instances' totals, not the host-wide ones (other owners'
    /// instance counts, turn counters, queue waits, pool memory).
    host_totals_for_owners: bool = true,
};

/// `[api]` (card p6-api, ADR 0002 section 9): the Orchestration API, the v1
/// protocol over HTTP/1.1 for an external control plane.
pub const Api = struct {
    /// "" = off; "127.0.0.1:PORT", "[::1]:PORT" or "unix:/abs/path". A
    /// non-loopback TCP address is refused (no TLS in the daemon: put a
    /// TLS-terminating proxy in front). Read at daemon start.
    listen: []const u8 = "",
    /// "<sha256 hex of token> <uid> [admin]" per line; must be a regular
    /// file owned by the daemon user, mode 0600. Re-read on SIGHUP.
    tokens_file: []const u8 = "/etc/pelican/api-tokens",
    /// API connections open at once (each request is one connection).
    max_connections: u32 = 64,
};

/// One `[agents.<name>]` table (card dx-harness, ADR 0002 §2): a harness
/// adapter. Strings are checked by `problem` (agents/adapter.zig parses
/// them at turn time). On `claude` / `codex` only `command` is allowed
/// (it is the v0.2 `agents.claude` / `agents.codex` path).
pub const AgentAdapter = struct {
    name: []const u8,
    command: []const u8 = "",
    args: []const []const u8 = &.{},
    resume_args: []const []const u8 = &.{},
    env: []const []const u8 = &.{},
    protocol: []const u8 = "pelican-jsonl",
    session: []const u8 = "per-turn",
    prompt: []const u8 = "argv",
    session_id: []const u8 = "event",
    result: []const u8 = "event",
    provider: []const u8 = "none",
    key_env: []const u8 = "",
    base_url_env: []const u8 = "",
    home_template: []const u8 = "",
    max_line: u64 = 256 * 1024,
    idle_exit_ms: u64 = 600_000,
};

/// `[limits]` (card dx-limits, ADR 0002 §7): protocol limits as operator
/// ceilings. Each v0.2 constant is the default of a key here, so the
/// defaults reproduce v0.2; a client asks per connection in `hello.limits`
/// and gets `min(asked, ceiling)`. Read live on every request (a reload
/// applies to new requests; requests in flight keep what they started with).
pub const Limits = struct {
    /// Daemon connections open at once.
    max_connections: u32 = 4096,
    /// Ceiling of running execs/turns per connection; a client asks up to
    /// it with hello.limits.max_execs (default 16, the v0.2 value).
    max_execs_per_connection: u32 = 16,
    /// A connection with no input and nothing streaming is closed after this.
    idle_connection_ms: u64 = 60_000,
    /// Inline `turn.prompt` on the wire (one argv element, under the kernel's
    /// 128 KiB MAX_ARG_STRLEN). Larger prompts go by `upload.*`.
    max_prompt: u64 = 124 * KiB,
    /// A prompt sent by upload (delivered to the agent on stdin).
    max_prompt_upload: u64 = 8 * MiB,
    /// Prompt bytes the daemon holds for queued turns and prompt uploads.
    max_queued_prompts: u64 = 64 * MiB,
    /// One-shot `write` with raw_len (v0.2 max_raw).
    max_raw_write: u64 = 16 * MiB,
    /// One streamed upload (`upload.begin` size).
    max_upload: u64 = 4 * GiB,
    /// Uploads open at once per connection.
    max_uploads: u32 = 8,
    /// An upload whose connection dropped is kept this long for
    /// `upload.begin {resume}` from a new connection, then removed.
    upload_resume_ms: u64 = 600_000,
    /// Default turn timeout ("10m" = agents.turn_timeout, which stays an
    /// alias: a non-default agents.turn_timeout wins while this is "10m").
    turn_timeout_ms: u64 = 600_000,
    /// Ceiling for turn.timeout_s.
    max_turn_timeout_ms: u64 = 6 * 3600_000,
    /// What a disconnect does to the connection's attached execs: "cancel"
    /// kills them (v0.2), "detach" keeps them running as durable processes
    /// (re-attach with proc.attach). Turns keep their own `detach` flag.
    on_disconnect: OnDisconnect = .cancel,
    /// Output kept per durable process for proc.attach replay (ceiling 16MiB).
    proc_ring: u64 = 1 * MiB,
    /// Durable processes (exec detach) per instance, running or not re-attached.
    max_durable_procs: u32 = 32,
    /// A turn or exec on a hibernated instance resumes it first (v0.2:
    /// false, explicit `pelican resume`). A request may ask per call (`wake`).
    auto_wake: bool = false,
};

pub const OnDisconnect = enum { cancel, detach };

pub fn effectiveTurnTimeoutMs(c: *const Config) u64 {
    if (c.limits.turn_timeout_ms == 600_000) return c.agents.turn_timeout_ms;
    return c.limits.turn_timeout_ms;
}

/// One `[actions.<name>]` table (§5).
pub const Action = struct {
    name: []const u8,
    /// Event topic, e.g. "github.pull_request.opened".
    on: []const u8,
    instance: []const u8,
    command: []const []const u8,
    hibernate_after: bool = false,
    /// Per-action override of instance.memory_max. null = inherit.
    memory_max: ?u64 = null,
    /// Per-action override of instance.cpu_weight. null = inherit.
    cpu_weight: ?u32 = null,
    /// Allow a templated operand in `command` without a literal "--" before
    /// it (payload text starting with '-' would be read as an option). Off:
    /// such a rule is refused when actions are compiled; on: a warning.
    allow_unsafe_operands: bool = false,
};

pub const Config = struct {
    host: Host = .{},
    runtime: Runtime = .{},
    instance: Instance = .{},
    scheduler: Scheduler = .{},
    hibernation: Hibernation = .{},
    gc: Gc = .{},
    security: Security = .{},
    agents: Agents = .{},
    governor: Governor = .{},
    limits: Limits = .{},
    metrics: Metrics = .{},
    storage: Storage = .{},
    isolation: Isolation = .{},
    api: Api = .{},
    actions: []const Action = &.{},
    /// `[agents.<name>]` tables (dx-harness), in file order.
    agent_adapters: []const AgentAdapter = &.{},
    /// d5-mcp: `[agents.mcp.<name>]` tables (not settable with `config set`).
    agent_mcp: []const AgentMcp = &.{},
    /// dx-secrets: `[providers.<name>]` tables, in file order.
    providers: []const ProviderCfg = &.{},
    /// dx-secrets: `[secrets.<name>]` tables, in file order.
    secrets: []const SecretCfg = &.{},
    /// dx-profiles: `[profiles.<name>]` tables, in file order.
    profiles: []const Profile = &.{},
    /// dx-net: network policies, port forwarding, operator caps (net.zig).
    net: net.Net = .{},
    /// dx-lifecycle: `[lifecycle.<name>]` tables, in file order.
    lifecycles: []const LifecyclePolicy = &.{},
    /// dx-sched: `[scheduler.reserved.<name>]` tables, in file order.
    scheduler_reserved: []const SchedReserved = &.{},
    /// dx-secrets: `[projects.<name>]` tables (who may spawn into a project).
    projects: []const ProjectCfg = &.{},
};

/// One `[projects.<name>]` table (dx-secrets r1): the operator-declared
/// owners who may `spawn --project <name>`. The project is recorded in the
/// instance's launch record and `project:<name>` grants match only that
/// recorded field (never a name prefix).
pub const ProjectCfg = struct {
    name: []const u8,
    /// uids ("1000") or user names ("alice", looked up in /etc/passwd).
    owners: []const []const u8 = &.{},
};

/// One `[providers.<name>]` table (card dx-secrets, ADR 0002 §8): an API
/// the credential gateway serves at `/p/<name>/`. Checked by
/// `providerProblem`; egress/secrets.zig applies the preset and builds the
/// gateway route at turn time.
pub const ProviderCfg = struct {
    name: []const u8,
    /// openrouter | gemini | glm | local | "" (defaults for the keys below).
    preset: []const u8 = "",
    upstream: []const u8 = "",
    /// bearer | x-api-key | header:<Name> | query:<param> | none.
    auth: []const u8 = "",
    /// The `[secrets.<name>]` holding the key (kind = "api-key").
    secret: []const u8 = "",
    /// anthropic | openai | openai-chat | any.
    calls: []const u8 = "",
    /// More calls: "METHOD /path" after the upstream root, exact.
    extra_calls: []const []const u8 = &.{},
    /// Token usage dialect: tokens (input/output or prompt/completion
    /// tokens in the response) | none.
    usage: []const u8 = "",
    /// The request's top-level output-limit field ("" = the preset's;
    /// "none" = no cap the gateway may rewrite).
    output_field: []const u8 = "",
    /// Insert the output field under a budget when the body has none (the
    /// provider's default is the model's maximum). "" = the preset's.
    output_insert: []const u8 = "",
    /// Allowed top-level "model" values (empty = any).
    models: []const []const u8 = &.{},
    /// Non-secret request headers, "Name: value".
    headers: []const []const u8 = &.{},
    /// Who may use it: * | owner:<uid> | project:<p> | instance:<id> | agent:<adapter> (narrows only).
    grant: []const []const u8 = &.{"*"},
    budget_tokens_per_day: u64 = 0,
    budget_requests_per_day: u64 = 0,
    project_tokens_per_day: u64 = 0,
    project_requests_per_day: u64 = 0,
    instance_tokens_per_day: u64 = 0,
    instance_requests_per_day: u64 = 0,
    /// https upstreams: allow one that resolves to a loopback, private or
    /// link-local address (operator config; refused by default).
    allow_private: bool = false,
};

/// One `[secrets.<name>]` table (card dx-secrets): a value the daemon reads
/// from a file or its own environment and never places inside an instance
/// (the gateway injects it).
pub const SecretCfg = struct {
    name: []const u8,
    /// api-key (a provider's key) | git-token (git over HTTPS) | header (an API host).
    kind: []const u8 = "api-key",
    /// 0600, owned by the daemon user, one line (the v0.2 key file rules).
    file: []const u8 = "",
    /// A variable of the daemon's own environment.
    from_env: []const u8 = "",
    /// git-token / header: `host[:port]` the secret is sent to.
    hosts: []const []const u8 = &.{},
    /// git-token / header: https, or http to a loopback host with
    /// agents.gateway.allow_http_loopback (tests).
    scheme: []const u8 = "https",
    /// header kind: bearer | x-api-key | header:<Name> (default bearer).
    auth: []const u8 = "",
    /// git-token: the Basic auth user name.
    user: []const u8 = "x-access-token",
    /// git-token / header over https: allow a host resolving to a
    /// loopback, private or link-local address (refused by default).
    allow_private: bool = false,
    /// Who may use it (required): * | owner:<uid> | project:<p> | instance:<id> | agent:<adapter> (narrows only).
    grant: []const []const u8 = &.{},
};

/// UntrustedConfig: as root, the config file or a directory on its path is
/// a symlink or writable by someone else (see loadFile).
pub const Error = error{ NotImplemented, OutOfMemory, InvalidConfig, UnknownKey, WriteFailed, UntrustedConfig };

/// Why parse/validate/set failed, and the unknown-key warnings. Strings live
/// in the arena passed to the call. line == 0 means no source position.
pub const Diag = struct {
    line: u32 = 0,
    col: u32 = 0,
    msg: []const u8 = "",
    warnings: []const []const u8 = &.{},

    /// "<file>:<line>:<col>: <msg>" (or "<file>: <msg>" without a position).
    pub fn print(d: Diag, w: *std.Io.Writer, file: []const u8) std.Io.Writer.Error!void {
        if (d.line > 0) try w.print("{s}:{d}:{d}: {s}\n", .{ file, d.line, d.col, d.msg }) else try w.print("{s}: {s}\n", .{ file, d.msg });
    }
};

// ------------------------------------------------------------ field schema

const Kind = enum { plain, size, rate, duration_ms };

fn kindOf(comptime field: []const u8) Kind {
    @setEvalBranchQuota(10_000);
    if (comptime std.mem.endsWith(u8, field, "_ms")) return .duration_ms;
    if (comptime std.mem.eql(u8, field, "network_bandwidth")) return .rate;
    inline for (.{ "memory", "storage", "swap", "memory_default", "memory_min", "memory_max", "storage_max", "swap_max", "turn_memory_estimate", "gateway.max_request_body", "max_prompt", "max_prompt_upload", "max_queued_prompts", "max_raw_write", "max_upload", "proc_ring", "max_line", "transcript_max_bytes_per_instance", "s3.part_size" }) |n| {
        if (comptime std.mem.eql(u8, field, n)) return .size;
    }
    return .plain;
}

/// TOML key for a struct field: `idle_timeout_ms` is written `idle_timeout`.
fn keyName(comptime field: []const u8) []const u8 {
    return if (comptime std.mem.endsWith(u8, field, "_ms")) field[0 .. field.len - 3] else field;
}

fn Base(comptime T: type) type {
    return switch (@typeInfo(T)) {
        .optional => |o| o.child,
        else => T,
    };
}

fn what(comptime T: type, comptime kind: Kind) []const u8 {
    const B = Base(T);
    return switch (kind) {
        .size => "a size like \"6GiB\" (B, KiB/MiB/GiB/TiB, K/M/G/T, KB/MB/GB/TB)",
        .rate => "a rate like \"100Mbps\" (bps, Kbps, Mbps, Gbps)",
        .duration_ms => "a whole-millisecond duration like \"15s\" (ms, s, m, h)",
        .plain => switch (@typeInfo(B)) {
            .int => "a non-negative integer that fits in " ++ @typeName(B),
            .float => "a number",
            .bool => "true or false",
            .@"enum" => comptime blk: {
                var s: []const u8 = "one of:";
                for (std.meta.fieldNames(B)) |n| s = s ++ " \"" ++ n ++ "\"";
                break :blk s;
            },
            .pointer => if (B == []const u8) "a string" else "an array of strings",
            else => @compileError("unsupported field type"),
        },
    };
}

const FieldErr = error{ Bad, OutOfMemory };

fn fromUnits(comptime kind: Kind, s: []const u8) FieldErr!u64 {
    return switch (kind) {
        .size => units.parseSize(s) catch error.Bad,
        .rate => units.parseRate(s) catch error.Bad,
        .duration_ms => blk: {
            const ns = units.parseDuration(s) catch return error.Bad;
            if (ns % std.time.ns_per_ms != 0) return error.Bad;
            break :blk ns / std.time.ns_per_ms;
        },
        .plain => unreachable,
    };
}

fn fromToml(comptime T: type, comptime kind: Kind, v: toml.Value) FieldErr!Base(T) {
    const B = Base(T);
    if (kind != .plain) {
        return switch (v) {
            .string => |s| std.math.cast(B, try fromUnits(kind, s)) orelse error.Bad,
            // A bare integer is bytes / bits per second. Durations need a unit.
            .int => |i| if (kind == .duration_ms) error.Bad else std.math.cast(B, i) orelse error.Bad,
            else => error.Bad,
        };
    }
    switch (@typeInfo(B)) {
        .int => return if (v == .int) std.math.cast(B, v.int) orelse error.Bad else error.Bad,
        .float => return switch (v) {
            .float => |f| f,
            .int => |i| @floatFromInt(i),
            else => error.Bad,
        },
        .bool => return if (v == .boolean) v.boolean else error.Bad,
        .@"enum" => return if (v == .string) std.meta.stringToEnum(B, v.string) orelse error.Bad else error.Bad,
        .pointer => {
            if (B == []const u8) return if (v == .string) v.string else error.Bad;
            return if (v == .string_array) v.string_array else error.Bad;
        },
        else => @compileError("unsupported field type"),
    }
}

/// A string value as typed on `config set`: a TOML string literal
/// ('""', '"a b"', "'x'") is read as TOML (so 'k=""' sets the empty
/// string, not two quote characters); anything else is taken as is.
fn unquoted(arena: std.mem.Allocator, s: []const u8) FieldErr![]const u8 {
    const quoted = s.len >= 2 and (s[0] == '"' or s[0] == '\'') and s[s.len - 1] == s[0];
    if (!quoted) return try arena.dupe(u8, s);
    const text = try std.fmt.allocPrint(arena, "v = {s}\n", .{s});
    var d: toml.Diag = .{};
    const doc = toml.parse(arena, text, &d) catch |e| return if (e == error.OutOfMemory) error.OutOfMemory else error.Bad;
    if (doc.entries.len != 1 or doc.entries[0].value != .string) return error.Bad;
    return doc.entries[0].value.string;
}

fn fromString(arena: std.mem.Allocator, comptime T: type, comptime kind: Kind, s: []const u8) FieldErr!Base(T) {
    const B = Base(T);
    if (kind != .plain) return std.math.cast(B, try fromUnits(kind, s)) orelse error.Bad;
    switch (@typeInfo(B)) {
        .int => return std.fmt.parseInt(B, s, 10) catch error.Bad,
        .float => return std.fmt.parseFloat(f64, s) catch error.Bad,
        .bool => return if (std.mem.eql(u8, s, "true")) true else if (std.mem.eql(u8, s, "false")) false else error.Bad,
        .@"enum" => return std.meta.stringToEnum(B, s) orelse error.Bad,
        .pointer => {
            if (B == []const u8) return try unquoted(arena, s);
            // An array is given in TOML syntax: '["make", "test"]'.
            const text = try std.fmt.allocPrint(arena, "v = {s}\n", .{s});
            var d: toml.Diag = .{};
            const doc = toml.parse(arena, text, &d) catch |e| return if (e == error.OutOfMemory) error.OutOfMemory else error.Bad;
            if (doc.entries.len != 1 or doc.entries[0].value != .string_array) return error.Bad;
            return doc.entries[0].value.string_array;
        },
        else => @compileError("unsupported field type"),
    }
}

fn writeString(w: *std.Io.Writer, s: []const u8) std.Io.Writer.Error!void {
    try w.writeByte('"');
    for (s) |c| switch (c) {
        '"' => try w.writeAll("\\\""),
        '\\' => try w.writeAll("\\\\"),
        '\n' => try w.writeAll("\\n"),
        '\t' => try w.writeAll("\\t"),
        '\r' => try w.writeAll("\\r"),
        0...8, 11, 12, 14...0x1f, 0x7f => try w.print("\\u{x:0>4}", .{c}),
        else => try w.writeByte(c),
    };
    try w.writeByte('"');
}

/// Write a value. `literal` = TOML syntax (quoted strings); otherwise the
/// human form `config get` prints. A null optional writes nothing.
fn writeValue(w: *std.Io.Writer, comptime T: type, comptime kind: Kind, v: T, literal: bool) std.Io.Writer.Error!void {
    if (@typeInfo(T) == .optional) {
        if (v) |x| return writeValue(w, Base(T), kind, x, literal);
        return;
    }
    if (kind != .plain) {
        if (literal) try w.writeByte('"');
        switch (kind) {
            .size => try units.formatSize(w, v),
            .rate => try units.formatRate(w, v),
            .duration_ms => try units.formatDuration(w, v * std.time.ns_per_ms),
            .plain => unreachable,
        }
        if (literal) try w.writeByte('"');
        return;
    }
    switch (@typeInfo(T)) {
        .int => try w.print("{d}", .{v}),
        .float => {
            var buf: [64]u8 = undefined;
            const s = std.fmt.bufPrint(&buf, "{d}", .{v}) catch unreachable;
            try w.writeAll(s);
            if (std.mem.indexOfAny(u8, s, ".eEna") == null) try w.writeAll(".0");
        },
        .bool => try w.writeAll(if (v) "true" else "false"),
        .@"enum" => if (literal) try writeString(w, @tagName(v)) else try w.writeAll(@tagName(v)),
        .pointer => {
            if (T == []const u8) return if (literal) writeString(w, v) else w.writeAll(v);
            try w.writeByte('[');
            for (v, 0..) |item, i| {
                if (i > 0) try w.writeAll(", ");
                try writeString(w, item);
            }
            try w.writeByte(']');
        },
        else => @compileError("unsupported field type"),
    }
}

/// Find the field for dotted `key` and call `visitor.visit(T, kind, ptr)`.
/// Returns false when the key is not in the schema (or names a missing action).
fn withField(cfg: *Config, key: []const u8, visitor: anytype) FieldErr!bool {
    const dot = std.mem.indexOfScalar(u8, key, '.') orelse return false;
    const sec = key[0..dot];
    const rest = key[dot + 1 ..];
    inline for (std.meta.fields(Config)) |sf| {
        if (comptime std.mem.eql(u8, sf.name, "actions") or std.mem.eql(u8, sf.name, "agent_adapters") or std.mem.eql(u8, sf.name, "agent_mcp") or std.mem.eql(u8, sf.name, "providers") or std.mem.eql(u8, sf.name, "secrets") or std.mem.eql(u8, sf.name, "profiles") or std.mem.eql(u8, sf.name, "lifecycles") or std.mem.eql(u8, sf.name, "scheduler_reserved") or std.mem.eql(u8, sf.name, "projects") or std.mem.eql(u8, sf.name, "net")) continue;
        if (std.mem.eql(u8, sec, sf.name)) {
            inline for (std.meta.fields(sf.type)) |ff| {
                if (std.mem.eql(u8, rest, comptime keyName(ff.name))) {
                    try visitor.visit(ff.type, comptime kindOf(ff.name), &@field(@field(cfg.*, sf.name), ff.name));
                    return true;
                }
            }
            return false;
        }
    }
    if (!std.mem.eql(u8, sec, "actions")) return false;
    const d2 = std.mem.lastIndexOfScalar(u8, rest, '.') orelse return false;
    const name = rest[0..d2];
    const field = rest[d2 + 1 ..];
    // Callers that write go through ownActions first, so the slice is ours.
    const acts: []Action = @constCast(cfg.actions);
    for (acts) |*a| {
        if (std.mem.eql(u8, a.name, name)) return actionField(a, field, visitor);
    }
    return false;
}

/// `withField` for one action's own field name ("on", "memory_max", ...).
fn isBuiltin(name: []const u8) bool {
    return std.mem.eql(u8, name, "claude") or std.mem.eql(u8, name, "codex");
}

/// `agents.<name>.<key>` with <name> not a `[agents]` subtable.
fn adapterKey(path: []const u8) ?struct { name: []const u8, field: []const u8 } {
    if (!std.mem.startsWith(u8, path, "agents.")) return null;
    const rest = path["agents.".len..];
    const d = std.mem.indexOfScalar(u8, rest, '.') orelse return null;
    const name = rest[0..d];
    const field = rest[d + 1 ..];
    if (agents_adapter.reserved(name) or std.mem.indexOfScalar(u8, field, '.') != null) return null;
    return .{ .name = name, .field = field };
}

fn adapterField(ad: *AgentAdapter, field: []const u8, visitor: anytype) FieldErr!bool {
    inline for (std.meta.fields(AgentAdapter)) |ff| {
        if (comptime std.mem.eql(u8, ff.name, "name")) continue;
        if (std.mem.eql(u8, field, comptime keyName(ff.name))) {
            try visitor.visit(ff.type, comptime kindOf(ff.name), &@field(ad.*, ff.name));
            return true;
        }
    }
    return false;
}

fn actionField(a: *Action, field: []const u8, visitor: anytype) FieldErr!bool {
    inline for (std.meta.fields(Action)) |ff| {
        if (comptime std.mem.eql(u8, ff.name, "name")) continue;
        if (std.mem.eql(u8, field, ff.name)) {
            try visitor.visit(ff.type, comptime kindOf(ff.name), &@field(a.*, ff.name));
            return true;
        }
    }
    return false;
}

const TomlAssign = struct {
    v: toml.Value,
    want: *[]const u8,
    fn visit(self: TomlAssign, comptime T: type, comptime kind: Kind, ptr: *T) FieldErr!void {
        self.want.* = what(T, kind);
        ptr.* = try fromToml(T, kind, self.v);
    }
};

const StrAssign = struct {
    arena: std.mem.Allocator,
    s: []const u8,
    want: *[]const u8,
    fn visit(self: StrAssign, comptime T: type, comptime kind: Kind, ptr: *T) FieldErr!void {
        self.want.* = what(T, kind);
        ptr.* = try fromString(self.arena, T, kind, self.s);
    }
};

const Printer = struct {
    w: *std.Io.Writer,
    literal: bool,
    failed: *bool,
    fn visit(self: Printer, comptime T: type, comptime kind: Kind, ptr: *T) FieldErr!void {
        writeValue(self.w, T, kind, ptr.*, self.literal) catch {
            self.failed.* = true;
        };
    }
};

// ------------------------------------------------------------ parse / load

/// Parse TOML text into a validated Config. Strings are allocated in `arena`.
pub fn parse(arena: std.mem.Allocator, text: []const u8) Error!Config {
    var d: Diag = .{};
    return parseDiag(arena, text, &d);
}

/// Like `parse`, but fills `diag` with the error position and message, and
/// with unknown-key warnings (which do not fail the parse).
pub fn parseDiag(arena: std.mem.Allocator, text: []const u8, diag: *Diag) Error!Config {
    var td: toml.Diag = .{};
    const doc = toml.parse(arena, text, &td) catch |e| {
        if (e == error.InvalidConfig) diag.* = .{ .line = td.line, .col = td.col, .msg = td.msg };
        return e;
    };
    const cfg = try fromDoc(arena, doc, diag);
    try validateAt(arena, &cfg, doc, diag);
    // dx-profiles: values above the operator ceilings are clamped; say so.
    const clamped = try @import("../daemon/profiles.zig").warnings(arena, &cfg);
    if (clamped.len > 0) {
        const all = try arena.alloc([]const u8, diag.warnings.len + clamped.len);
        @memcpy(all[0..diag.warnings.len], diag.warnings);
        @memcpy(all[diag.warnings.len..], clamped);
        diag.warnings = all;
    }
    return cfg;
}

fn isActionTable(path: []const u8) ?[]const u8 {
    if (!std.mem.startsWith(u8, path, "actions.")) return null;
    const name = path["actions.".len..];
    if (name.len == 0 or std.mem.indexOfScalar(u8, name, '.') != null) return null;
    return name;
}

fn actionNameOf(path: []const u8) ?[]const u8 {
    if (!std.mem.startsWith(u8, path, "actions.")) return null;
    const rest = path["actions.".len..];
    const d = std.mem.lastIndexOfScalar(u8, rest, '.') orelse return null;
    return rest[0..d];
}

/// `<sec>.<name>.<key>` / `[<sec>.<name>]` for providers and secrets.
const NamedKey = struct { name: []const u8, field: []const u8 };
fn namedKey(comptime sec: []const u8, path: []const u8) ?NamedKey {
    if (!std.mem.startsWith(u8, path, sec ++ ".")) return null;
    const rest = path[sec.len + 1 ..];
    const d = std.mem.indexOfScalar(u8, rest, '.') orelse return null;
    if (d == 0 or std.mem.indexOfScalar(u8, rest[d + 1 ..], '.') != null) return null;
    return .{ .name = rest[0..d], .field = rest[d + 1 ..] };
}
fn namedTable(comptime sec: []const u8, path: []const u8) ?[]const u8 {
    if (!std.mem.startsWith(u8, path, sec ++ ".")) return null;
    const n = path[sec.len + 1 ..];
    if (n.len == 0 or std.mem.indexOfScalar(u8, n, '.') != null) return null;
    return n;
}
fn namedField(comptime T: type, item: *T, field: []const u8, v: toml.Value, want: *[]const u8) FieldErr!bool {
    inline for (std.meta.fields(T)) |ff| {
        if (comptime std.mem.eql(u8, ff.name, "name")) continue;
        if (std.mem.eql(u8, field, ff.name)) {
            want.* = what(ff.type, .plain);
            @field(item.*, ff.name) = try fromToml(ff.type, .plain, v);
            return true;
        }
    }
    return false;
}
fn namedIndex(comptime T: type, items: []const T, name: []const u8) ?usize {
    for (items, 0..) |it, i| if (std.mem.eql(u8, it.name, name)) return i;
    return null;
}

fn mcpTableName(path: []const u8) ?[]const u8 {
    if (!std.mem.startsWith(u8, path, "agents.mcp.")) return null;
    const n = path["agents.mcp.".len..];
    if (n.len == 0 or std.mem.indexOfScalar(u8, n, '.') != null) return null;
    return n;
}

const McpEntry = struct { name: []const u8, field: []const u8 };

/// "agents.mcp.<name>.<field>" (field may hold dots: an unknown key).
fn mcpEntry(path: []const u8) ?McpEntry {
    if (!std.mem.startsWith(u8, path, "agents.mcp.")) return null;
    const rest = path["agents.mcp.".len..];
    const d = std.mem.indexOfScalar(u8, rest, '.') orelse return null;
    if (d == 0) return null;
    return .{ .name = rest[0..d], .field = rest[d + 1 ..] };
}

fn mcpIndex(items: []const AgentMcp, name: []const u8) ?usize {
    for (items, 0..) |s, i| if (std.mem.eql(u8, s.name, name)) return i;
    return null;
}

fn mcpField(s: *AgentMcp, field: []const u8, v: toml.Value, want: *[]const u8) FieldErr!bool {
    if (std.mem.eql(u8, field, "command") or std.mem.eql(u8, field, "url")) {
        want.* = "a string";
        if (v != .string) return error.Bad;
        if (field[0] == 'c') s.command = v.string else s.url = v.string;
        return true;
    }
    inline for (.{ "args", "env", "headers" }) |f| if (std.mem.eql(u8, field, f)) {
        want.* = "an array of strings";
        if (v != .string_array) return error.Bad;
        @field(s, f) = v.string_array;
        return true;
    };
    return false;
}

fn profileTableName(path: []const u8) ?[]const u8 {
    if (!std.mem.startsWith(u8, path, "profiles.")) return null;
    const n = path["profiles.".len..];
    if (n.len == 0 or std.mem.indexOfScalar(u8, n, '.') != null) return null;
    return n;
}

/// "profiles.<name>.<field>" (field may hold dots: an unknown key).
fn profileEntry(path: []const u8) ?McpEntry {
    if (!std.mem.startsWith(u8, path, "profiles.")) return null;
    const rest = path["profiles.".len..];
    const d = std.mem.indexOfScalar(u8, rest, '.') orelse return null;
    if (d == 0) return null;
    return .{ .name = rest[0..d], .field = rest[d + 1 ..] };
}

fn reservedTableName(path: []const u8) ?[]const u8 {
    const pre = "scheduler.reserved.";
    if (!std.mem.startsWith(u8, path, pre)) return null;
    const n = path[pre.len..];
    if (n.len == 0 or std.mem.indexOfScalar(u8, n, '.') != null) return null;
    return n;
}

/// "scheduler.reserved.<name>.<field>".
fn reservedEntry(path: []const u8) ?McpEntry {
    const pre = "scheduler.reserved.";
    if (!std.mem.startsWith(u8, path, pre)) return null;
    const rest = path[pre.len..];
    const d = std.mem.indexOfScalar(u8, rest, '.') orelse return null;
    if (d == 0) return null;
    return .{ .name = rest[0..d], .field = rest[d + 1 ..] };
}

fn reservedIndex(items: []const SchedReserved, name: []const u8) ?usize {
    for (items, 0..) |s, i| if (std.mem.eql(u8, s.name, name)) return i;
    return null;
}

fn reservedField(r: *SchedReserved, field: []const u8, visitor: anytype) FieldErr!bool {
    inline for (std.meta.fields(SchedReserved)) |ff| {
        if (comptime std.mem.eql(u8, ff.name, "name")) continue;
        if (std.mem.eql(u8, field, ff.name)) {
            try visitor.visit(ff.type, comptime kindOf(ff.name), &@field(r.*, ff.name));
            return true;
        }
    }
    return false;
}

fn profileIndex(items: []const Profile, name: []const u8) ?usize {
    for (items, 0..) |s, i| if (std.mem.eql(u8, s.name, name)) return i;
    return null;
}

fn profileField(pr: *Profile, field: []const u8, visitor: anytype) FieldErr!bool {
    inline for (std.meta.fields(Profile)) |ff| {
        if (comptime std.mem.eql(u8, ff.name, "name")) continue;
        if (std.mem.eql(u8, field, ff.name)) {
            try visitor.visit(ff.type, comptime kindOf(ff.name), &@field(pr.*, ff.name));
            return true;
        }
    }
    return false;
}

fn lifecycleTableName(path: []const u8) ?[]const u8 {
    if (!std.mem.startsWith(u8, path, "lifecycle.")) return null;
    const n = path["lifecycle.".len..];
    if (n.len == 0 or std.mem.indexOfScalar(u8, n, '.') != null) return null;
    return n;
}

/// "lifecycle.<name>.<field>" (field may hold dots: an unknown key).
fn lifecycleEntry(path: []const u8) ?McpEntry {
    if (!std.mem.startsWith(u8, path, "lifecycle.")) return null;
    const rest = path["lifecycle.".len..];
    const d = std.mem.indexOfScalar(u8, rest, '.') orelse return null;
    if (d == 0) return null;
    return .{ .name = rest[0..d], .field = rest[d + 1 ..] };
}

fn lifecycleIndex(items: []const LifecyclePolicy, name: []const u8) ?usize {
    for (items, 0..) |s, i| if (std.mem.eql(u8, s.name, name)) return i;
    return null;
}

fn lifecycleField(lc: *LifecyclePolicy, field: []const u8, visitor: anytype) FieldErr!bool {
    inline for (std.meta.fields(LifecyclePolicy)) |ff| {
        if (comptime std.mem.eql(u8, ff.name, "name")) continue;
        if (std.mem.eql(u8, field, comptime keyName(ff.name))) {
            try visitor.visit(ff.type, comptime kindOf(ff.name), &@field(lc.*, ff.name));
            return true;
        }
    }
    return false;
}

fn fromDoc(arena: std.mem.Allocator, doc: toml.Doc, diag: *Diag) Error!Config {
    var cfg: Config = .{};
    var warnings: std.ArrayList([]const u8) = .empty;

    // Actions: one per [actions.<name>] table or dotted key under it. Names
    // are indexed so many actions stay linear, not quadratic.
    var acts: std.ArrayList(Action) = .empty;
    var lines: std.ArrayList([2]u32) = .empty;
    var by_name: std.StringHashMapUnmanaged(usize) = .empty;
    for (doc.tables) |tb| if (isActionTable(tb.path)) |n| {
        try by_name.put(arena, n, acts.items.len);
        try acts.append(arena, .{ .name = n, .on = "", .instance = "", .command = &.{} });
        try lines.append(arena, .{ tb.line, 1 });
    };
    for (doc.entries) |e| if (actionNameOf(e.path)) |n| {
        if (!by_name.contains(n) and std.mem.indexOfScalar(u8, n, '.') == null) {
            try by_name.put(arena, n, acts.items.len);
            try acts.append(arena, .{ .name = n, .on = "", .instance = "", .command = &.{} });
            try lines.append(arena, .{ e.line, e.col });
        }
    };
    cfg.actions = acts.items;

    // Harness adapters: one per [agents.<name>] table or agents.<name>.<key>
    // (not the creds/gateway/mcp subtables).
    var ads: std.ArrayList(AgentAdapter) = .empty;
    var ad_by: std.StringHashMapUnmanaged(usize) = .empty;
    for (doc.entries) |e| if (adapterKey(e.path)) |k| {
        if (!ad_by.contains(k.name)) {
            try ad_by.put(arena, k.name, ads.items.len);
            try ads.append(arena, .{ .name = k.name });
        }
    };
    for (doc.tables) |tb| if (std.mem.startsWith(u8, tb.path, "agents.")) {
        const n = tb.path["agents.".len..];
        if (std.mem.indexOfScalar(u8, n, '.') == null and !agents_adapter.reserved(n) and !ad_by.contains(n)) {
            try ad_by.put(arena, n, ads.items.len);
            try ads.append(arena, .{ .name = n });
        }
    };
    cfg.agent_adapters = ads.items;
    // d5-mcp: [agents.mcp.<name>] tables (or dotted keys under them).
    var mcps: std.ArrayList(AgentMcp) = .empty;
    for (doc.tables) |tb| if (mcpTableName(tb.path)) |n| {
        if (mcpIndex(mcps.items, n) == null) try mcps.append(arena, .{ .name = n });
    };
    for (doc.entries) |e| if (mcpEntry(e.path)) |me| {
        if (mcpIndex(mcps.items, me.name) == null) try mcps.append(arena, .{ .name = me.name });
    };
    cfg.agent_mcp = mcps.items;
    // dx-secrets: [providers.<name>] and [secrets.<name>].
    var provs: std.ArrayList(ProviderCfg) = .empty;
    var secs: std.ArrayList(SecretCfg) = .empty;
    var projs: std.ArrayList(ProjectCfg) = .empty;
    for (doc.tables) |tb| {
        if (namedTable("projects", tb.path)) |n| if (namedIndex(ProjectCfg, projs.items, n) == null) try projs.append(arena, .{ .name = n });
        if (namedTable("providers", tb.path)) |n| if (namedIndex(ProviderCfg, provs.items, n) == null) try provs.append(arena, .{ .name = n });
        if (namedTable("secrets", tb.path)) |n| if (namedIndex(SecretCfg, secs.items, n) == null) try secs.append(arena, .{ .name = n });
    }
    for (doc.entries) |e| {
        if (namedKey("providers", e.path)) |k| if (namedIndex(ProviderCfg, provs.items, k.name) == null) try provs.append(arena, .{ .name = k.name });
        if (namedKey("secrets", e.path)) |k| if (namedIndex(SecretCfg, secs.items, k.name) == null) try secs.append(arena, .{ .name = k.name });
        if (namedKey("projects", e.path)) |k| if (namedIndex(ProjectCfg, projs.items, k.name) == null) try projs.append(arena, .{ .name = k.name });
    }
    cfg.providers = provs.items;
    cfg.secrets = secs.items;
    cfg.projects = projs.items;
    // dx-profiles: [profiles.<name>] tables (or dotted keys under them).
    var profs: std.ArrayList(Profile) = .empty;
    for (doc.tables) |tb| if (profileTableName(tb.path)) |n| {
        if (profileIndex(profs.items, n) == null) try profs.append(arena, .{ .name = n });
    };
    for (doc.entries) |e| if (profileEntry(e.path)) |pe| {
        if (profileIndex(profs.items, pe.name) == null) try profs.append(arena, .{ .name = pe.name });
    };
    cfg.profiles = profs.items;
    // dx-net: [networks.<name>] and [instance.network] tables.
    try net.collect(arena, &cfg.net, doc);
    // dx-lifecycle: [lifecycle.<name>] tables (or dotted keys under them).
    var lcs: std.ArrayList(LifecyclePolicy) = .empty;
    for (doc.tables) |tb| if (lifecycleTableName(tb.path)) |n| {
        if (lifecycleIndex(lcs.items, n) == null) try lcs.append(arena, .{ .name = n });
    };
    for (doc.entries) |e| if (lifecycleEntry(e.path)) |le| {
        if (lifecycleIndex(lcs.items, le.name) == null) try lcs.append(arena, .{ .name = le.name });
    };
    cfg.lifecycles = lcs.items;

    // dx-sched: [scheduler.reserved.<name>] tables (or dotted keys / inline tables).
    var resv: std.ArrayList(SchedReserved) = .empty;
    for (doc.tables) |tb| if (reservedTableName(tb.path)) |n| {
        if (reservedIndex(resv.items, n) == null) try resv.append(arena, .{ .name = n });
    };
    for (doc.entries) |e| if (reservedEntry(e.path)) |re| {
        if (reservedIndex(resv.items, re.name) == null) try resv.append(arena, .{ .name = re.name });
    };
    cfg.scheduler_reserved = resv.items;

    for (doc.entries) |e| {
        var want: []const u8 = "";
        const assign = TomlAssign{ .v = e.value, .want = &want };
        if (net.owns(e.path)) {
            net.assignPath(arena, &cfg.net, e.path, e.value, &want) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                error.Bad => {
                    diag.* = .{ .line = e.line, .col = e.col, .msg = try std.fmt.allocPrint(arena, "{s}: expected {s}", .{ e.path, want }), .warnings = warnings.items };
                    return error.InvalidConfig;
                },
                error.Unknown => {
                    diag.* = .{ .line = e.line, .col = e.col, .msg = try std.fmt.allocPrint(arena, "{s}: unknown network key (network tables know: {s}; [instance.ports]: bind, max, enabled, insecure_bind; [network]: max_forwards, max_project_links, max_relay_connections, max_relay_connections_per_owner, max_relay_handshakes, relay_handshake_timeout_ms, relay_idle_timeout_s, relay_dials_per_second)", .{ e.path, net.known_keys }), .warnings = warnings.items };
                    return error.InvalidConfig;
                },
            };
            continue;
        }
        if (std.mem.startsWith(u8, e.path, "scheduler.reserved.")) {
            const re = reservedEntry(e.path) orelse {
                diag.* = .{ .line = e.line, .col = e.col, .msg = try std.fmt.allocPrint(arena, "{s}: put reservation keys in a [scheduler.reserved.<name>] table", .{e.path}), .warnings = warnings.items };
                return error.InvalidConfig;
            };
            const hit = reservedField(&resv.items[reservedIndex(resv.items, re.name).?], re.field, assign) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                error.Bad => {
                    diag.* = .{ .line = e.line, .col = e.col, .msg = try std.fmt.allocPrint(arena, "{s}: expected {s}", .{ e.path, want }), .warnings = warnings.items };
                    return error.InvalidConfig;
                },
            };
            if (!hit) {
                diag.* = .{ .line = e.line, .col = e.col, .msg = try std.fmt.allocPrint(arena, "{s}: unknown reservation key '{s}' (known: memory, cpu_weight, owner, profile)", .{ e.path, re.field }), .warnings = warnings.items };
                return error.InvalidConfig;
            }
            continue;
        }
        // Profiles refuse unknown keys (a typo would silently widen a limit).
        if (std.mem.startsWith(u8, e.path, "profiles.")) {
            const pe = profileEntry(e.path) orelse {
                diag.* = .{ .line = e.line, .col = e.col, .msg = try std.fmt.allocPrint(arena, "{s}: put profile keys in a [profiles.<name>] table", .{e.path}), .warnings = warnings.items };
                return error.InvalidConfig;
            };
            const hit = profileField(&profs.items[profileIndex(profs.items, pe.name).?], pe.field, assign) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                error.Bad => {
                    diag.* = .{ .line = e.line, .col = e.col, .msg = try std.fmt.allocPrint(arena, "{s}: expected {s}", .{ e.path, want }), .warnings = warnings.items };
                    return error.InvalidConfig;
                },
            };
            if (!hit) {
                diag.* = .{ .line = e.line, .col = e.col, .msg = try std.fmt.allocPrint(arena, "{s}: unknown profile key '{s}' (known: memory_min, memory_max, storage_max, cpu_weight, cpu_max, pids_max, swap_max, hibernate, priority, lifecycle, network)", .{ e.path, pe.field }), .warnings = warnings.items };
                return error.InvalidConfig;
            }
            continue;
        }
        if (std.mem.startsWith(u8, e.path, "lifecycle.")) {
            const le = lifecycleEntry(e.path) orelse {
                diag.* = .{ .line = e.line, .col = e.col, .msg = try std.fmt.allocPrint(arena, "{s}: put lifecycle keys in a [lifecycle.<name>] table", .{e.path}), .warnings = warnings.items };
                return error.InvalidConfig;
            };
            const hit = lifecycleField(&lcs.items[lifecycleIndex(lcs.items, le.name).?], le.field, assign) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                error.Bad => {
                    diag.* = .{ .line = e.line, .col = e.col, .msg = try std.fmt.allocPrint(arena, "{s}: expected {s}", .{ e.path, want }), .warnings = warnings.items };
                    return error.InvalidConfig;
                },
            };
            if (!hit) {
                diag.* = .{ .line = e.line, .col = e.col, .msg = try std.fmt.allocPrint(arena, "{s}: unknown lifecycle key '{s}' (known: mode, idle_timeout, auto_resume, eviction, grace, schedule, turn, max_lifetime, keep_workspace)", .{ e.path, le.field }), .warnings = warnings.items };
                return error.InvalidConfig;
            }
            continue;
        }
        if (adapterKey(e.path)) |k| {
            const ai = ad_by.get(k.name).?;
            if (isBuiltin(k.name) and !std.mem.eql(u8, k.field, "command")) {
                diag.* = .{ .line = e.line, .col = e.col, .msg = try std.fmt.allocPrint(arena, "{s}: the built-in adapter [agents.{s}] takes only 'command'; define a new [agents.<name>] table for a custom harness", .{ e.path, k.name }), .warnings = warnings.items };
                return error.InvalidConfig;
            }
            const hit = adapterField(&ads.items[ai], k.field, assign) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                error.Bad => {
                    diag.* = .{ .line = e.line, .col = e.col, .msg = try std.fmt.allocPrint(arena, "{s}: expected {s}", .{ e.path, want }), .warnings = warnings.items };
                    return error.InvalidConfig;
                },
            };
            if (!hit) try warnings.append(arena, try std.fmt.allocPrint(arena, "{d}:{d}: unknown key '{s}' (ignored)", .{ e.line, e.col, e.path }));
            continue;
        }
        const named: ?FieldErr!bool = if (namedKey("providers", e.path)) |k|
            namedField(ProviderCfg, &provs.items[namedIndex(ProviderCfg, provs.items, k.name).?], k.field, e.value, &want)
        else if (namedKey("secrets", e.path)) |k|
            namedField(SecretCfg, &secs.items[namedIndex(SecretCfg, secs.items, k.name).?], k.field, e.value, &want)
        else if (namedKey("projects", e.path)) |k|
            namedField(ProjectCfg, &projs.items[namedIndex(ProjectCfg, projs.items, k.name).?], k.field, e.value, &want)
        else
            null;
        if (named) |res| {
            const hit = res catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                error.Bad => {
                    diag.* = .{ .line = e.line, .col = e.col, .msg = try std.fmt.allocPrint(arena, "{s}: expected {s}", .{ e.path, want }), .warnings = warnings.items };
                    return error.InvalidConfig;
                },
            };
            if (!hit) try warnings.append(arena, try std.fmt.allocPrint(arena, "{d}:{d}: unknown key '{s}' (ignored)", .{ e.line, e.col, e.path }));
            continue;
        }
        const act: ?usize = if (actionNameOf(e.path)) |n| by_name.get(n) else null;
        // Every action is in by_name, so a miss under "actions." is an
        // unknown key: never fall back to withField's linear scan.
        const res = if (act) |ai|
            actionField(&acts.items[ai], e.path["actions.".len + acts.items[ai].name.len + 1 ..], assign)
        else if (std.mem.startsWith(u8, e.path, "actions."))
            false
        else if (mcpEntry(e.path)) |me|
            mcpField(&mcps.items[mcpIndex(mcps.items, me.name).?], me.field, e.value, &want)
        else
            withField(&cfg, e.path, assign);
        const found = res catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.Bad => {
                diag.* = .{ .line = e.line, .col = e.col, .msg = try std.fmt.allocPrint(arena, "{s}: expected {s}", .{ e.path, want }), .warnings = warnings.items };
                return error.InvalidConfig;
            },
        };
        if (!found) try warnings.append(arena, try std.fmt.allocPrint(arena, "{d}:{d}: unknown key '{s}' (ignored)", .{ e.line, e.col, e.path }));
        // d5-migrate r2: the deprecated spellings keep working; the daemon
        // never rewrites the file, `pelican migrate --config` does.
        const new_key: ?[]const u8 = if (std.mem.eql(u8, e.path, "agents.turn_timeout"))
            "limits.turn_timeout"
        else if (std.mem.eql(u8, e.path, "agents.claude") and e.value == .string and e.value.string.len > 0)
            "[agents.claude] command"
        else if (std.mem.eql(u8, e.path, "agents.codex") and e.value == .string and e.value.string.len > 0)
            "[agents.codex] command"
        else
            null;
        if (new_key) |nk| try warnings.append(arena, try std.fmt.allocPrint(arena, "{d}:{d}: {s} is deprecated, use {s} (still works; `pelican migrate --config` rewrites the file)", .{ e.line, e.col, e.path, nk }));
    }
    diag.warnings = warnings.items;

    // [agents.claude] command is the v0.2 `agents.claude` path (and codex).
    var kept: std.ArrayList(AgentAdapter) = .empty;
    for (ads.items) |ad| {
        if (!isBuiltin(ad.name)) {
            try kept.append(arena, ad);
            continue;
        }
        const legacy = if (std.mem.eql(u8, ad.name, "claude")) &cfg.agents.claude else &cfg.agents.codex;
        if (legacy.len > 0 and ad.command.len > 0) {
            diag.msg = try std.fmt.allocPrint(arena, "agents.{s} is set twice: as the path key `agents.{s} = ...` and as [agents.{s}] command; keep one", .{ ad.name, ad.name, ad.name });
            return error.InvalidConfig;
        }
        if (ad.command.len > 0) legacy.* = ad.command;
    }
    cfg.agent_adapters = kept.items;

    for (acts.items, lines.items) |a, l| {
        inline for (.{ "on", "instance", "command" }) |req| {
            const p = try std.fmt.allocPrint(arena, "actions.{s}.{s}", .{ a.name, req });
            if (doc.find(p) == null) {
                diag.line = l[0];
                diag.col = l[1];
                diag.msg = try std.fmt.allocPrint(arena, "[actions.{s}] is missing required key '{s}'", .{ a.name, req });
                return error.InvalidConfig;
            }
        }
    }
    return cfg;
}

fn validateAt(arena: std.mem.Allocator, cfg: *const Config, doc: ?toml.Doc, diag: *Diag) Error!void {
    const p = try problem(arena, cfg) orelse return;
    diag.msg = p.msg;
    diag.line = 0;
    diag.col = 0;
    if (doc) |d| if (d.find(p.key)) |e| {
        diag.line = e.line;
        diag.col = e.col;
    };
    return error.InvalidConfig;
}

/// Check cross-field rules. On failure `diag.msg` says what and why.
/// [governor] no_park entry: an instance name, or a prefix of one with a
/// single trailing '*'. Nothing else of glob syntax is supported.
pub fn validNoPark(e: []const u8) bool {
    if (e.len == 0 or e.len > 64) return false;
    const body = if (e[e.len - 1] == '*') e[0 .. e.len - 1] else e;
    for (body) |ch| if (!(std.ascii.isLower(ch) or std.ascii.isDigit(ch) or ch == '-')) return false;
    return body.len > 0 or e.len == 1;
}

test "no_park syntax: names and one trailing star only" {
    try std.testing.expect(validNoPark("db"));
    try std.testing.expect(validNoPark("web-*"));
    try std.testing.expect(validNoPark("*"));
    try std.testing.expect(!validNoPark(""));
    try std.testing.expect(!validNoPark("**"));
    try std.testing.expect(!validNoPark("*-web"));
    try std.testing.expect(!validNoPark("we*b"));
    try std.testing.expect(!validNoPark("web?"));
    try std.testing.expect(!validNoPark("web[12]"));
    try std.testing.expect(!validNoPark("Web"));
    try std.testing.expect(!validNoPark("a" ** 65));
}

pub fn validate(arena: std.mem.Allocator, cfg: *const Config, diag: *Diag) Error!void {
    return validateAt(arena, cfg, null, diag);
}

const Problem = struct { key: []const u8, msg: []const u8 };

/// `[storage]` checks (card p6-store).
fn storageProblem(arena: std.mem.Allocator, c: *const Config) error{OutOfMemory}!?struct { key: []const u8, msg: []const u8 } {
    const st = c.storage;
    const s3m = @import("../store/s3.zig");
    if (std.mem.startsWith(u8, st.backend, "extension:"))
        return .{ .key = "storage.backend", .msg = "storage.backend = \"extension:<name>\" is not supported by this build; use \"local\" or \"s3\"" };
    if (st.max_transfers == 0 or st.max_transfers > 1024)
        return .{ .key = "storage.max_transfers", .msg = "storage.max_transfers must be between 1 and 1024" };
    if (st.max_transfers_per_owner == 0 or st.max_transfers_per_owner > 1024)
        return .{ .key = "storage.max_transfers_per_owner", .msg = "storage.max_transfers_per_owner must be between 1 and 1024" };
    const is_s3 = std.mem.eql(u8, st.backend, "s3");
    if (!is_s3 and !std.mem.eql(u8, st.backend, "local"))
        return .{ .key = "storage.backend", .msg = try std.fmt.allocPrint(arena, "storage.backend must be \"local\" or \"s3\", got '{s}'", .{st.backend}) };
    if (!is_s3) return null;
    const ep = s3m.parseEndpoint(st.@"s3.endpoint") orelse
        return .{ .key = "storage.s3.endpoint", .msg = try std.fmt.allocPrint(arena, "storage.s3.endpoint must be https://host[:port] (no path), got '{s}'", .{st.@"s3.endpoint"}) };
    if (!ep.tls and !s3m.isLoopback(ep.host))
        return .{ .key = "storage.s3.endpoint", .msg = "storage.s3.endpoint: http:// is allowed only to a loopback address (a local MinIO, tests); use https://" };
    if (!s3m.validBucket(st.@"s3.bucket"))
        return .{ .key = "storage.s3.bucket", .msg = try std.fmt.allocPrint(arena, "storage.s3.bucket must be 3-63 of a-z 0-9 . -, got '{s}'", .{st.@"s3.bucket"}) };
    if (st.@"s3.region".len == 0 or st.@"s3.region".len > 64 or std.mem.indexOfAny(u8, st.@"s3.region", "/ \t") != null)
        return .{ .key = "storage.s3.region", .msg = "storage.s3.region must be a region name such as \"eu-central-1\"" };
    for (st.@"s3.prefix") |ch| if (!(std.ascii.isAlphanumeric(ch) or ch == '/' or ch == '-' or ch == '_' or ch == '.'))
        return .{ .key = "storage.s3.prefix", .msg = "storage.s3.prefix may hold only A-Z a-z 0-9 / - _ ." };
    const has_secret = st.@"s3.credentials".len > 0;
    const has_file = st.@"s3.credentials_file".len > 0;
    if (has_secret == has_file)
        return .{ .key = "storage.s3.credentials", .msg = "storage.s3 needs exactly one of credentials = \"<secret name>\" (a [secrets.<name>] with kind = \"aws-keys\") or credentials_file = \"/abs/path\"" };
    if (has_file and st.@"s3.credentials_file"[0] != '/')
        return .{ .key = "storage.s3.credentials_file", .msg = "storage.s3.credentials_file must be an absolute path" };
    if (has_secret) {
        const found = for (c.secrets) |sec| {
            if (std.mem.eql(u8, sec.name, st.@"s3.credentials")) break sec;
        } else null;
        const sec = found orelse return .{ .key = "storage.s3.credentials", .msg = try std.fmt.allocPrint(arena, "storage.s3.credentials names '{s}', but there is no [secrets.{s}]", .{ st.@"s3.credentials", st.@"s3.credentials" }) };
        if (!std.mem.eql(u8, sec.kind, "aws-keys"))
            return .{ .key = "storage.s3.credentials", .msg = try std.fmt.allocPrint(arena, "storage.s3.credentials: secret '{s}' has kind '{s}'; it needs kind = \"aws-keys\"", .{ sec.name, sec.kind }) };
    }
    if (st.@"s3.part_size" < 5 * 1024 * 1024 or st.@"s3.part_size" > 5 * 1024 * 1024 * 1024)
        return .{ .key = "storage.s3.part_size", .msg = "storage.s3.part_size must be between 5MiB and 5GiB (S3's part limits)" };
    return null;
}

fn sz(arena: std.mem.Allocator, v: u64) error{OutOfMemory}![]const u8 {
    var aw: std.Io.Writer.Allocating = .init(arena);
    units.formatSize(&aw.writer, v) catch return error.OutOfMemory;
    return aw.written();
}

fn adapterProblem(arena: std.mem.Allocator, c: *const Config) error{OutOfMemory}!?Problem {
    const AA = agents_adapter;
    const P = struct {
        n: []const u8,
        al: std.mem.Allocator,
        fn mk(p: @This(), comptime k: []const u8, comptime fmt: []const u8, args: anytype) error{OutOfMemory}!?Problem {
            return .{ .key = try std.fmt.allocPrint(p.al, "agents.{s}." ++ k, .{p.n}), .msg = try std.fmt.allocPrint(p.al, "[agents.{s}] " ++ fmt, .{p.n} ++ args) };
        }
    };
    for (c.agent_adapters, 0..) |ad, i| {
        const p: P = .{ .n = ad.name, .al = arena };
        if (!AA.validName(ad.name))
            return .{ .key = try std.fmt.allocPrint(arena, "agents.{s}", .{ad.name}), .msg = try std.fmt.allocPrint(arena, "[agents.{s}]: an adapter name is [a-z][a-z0-9-]{{0,31}} (creds, gateway and mcp are reserved)", .{ad.name}) };
        for (c.agent_adapters[0..i]) |o| if (std.mem.eql(u8, o.name, ad.name))
            return p.mk("command", "is defined twice", .{});
        if (ad.command.len == 0) return p.mk("command", "needs command (an absolute path, or a program name looked up in the daemon's PATH)", .{});
        if (std.mem.indexOfScalar(u8, ad.command, 0) != null or (ad.command[0] != '/' and std.mem.indexOfScalar(u8, ad.command, '/') != null))
            return p.mk("command", "command must be an absolute path or a bare program name, got '{s}'", .{ad.command});
        const proto = AA.Protocol.parse(ad.protocol) orelse return p.mk("protocol", "protocol must be \"pelican-jsonl\" or \"text\", got '{s}'", .{ad.protocol});
        if (proto == .claude_stream_json or proto == .codex_jsonl) return p.mk("protocol", "protocol '{s}' is the built-in claude/codex parser; use [agents.claude] / [agents.codex] command for those CLIs, or \"pelican-jsonl\" / \"text\"", .{ad.protocol});
        const sess = AA.SessionMode.parse(ad.session) orelse return p.mk("session", "session must be \"per-turn\" or \"persistent\", got '{s}'", .{ad.session});
        const pm = AA.PromptMode.parse(ad.prompt) orelse return p.mk("prompt", "prompt must be \"argv\", \"stdin\" or \"file\", got '{s}'", .{ad.prompt});
        _ = AA.SessionIdFrom.parse(ad.session_id) orelse return p.mk("session_id", "session_id must be \"event\", \"none\" or \"file:<path relative to the agent home>\", got '{s}'", .{ad.session_id});
        if (AA.SessionIdFrom.parse(ad.session_id).? == .file) return p.mk("session_id", "session_id = \"file:...\" is not supported yet; use \"event\" (a pelican-jsonl session line) or \"none\"", .{});
        const res = AA.ResultFrom.parse(ad.result) orelse return p.mk("result", "result must be \"event\" or \"exit-code\", got '{s}'", .{ad.result});
        if (proto == .text and res != .exit_code) return p.mk("result", "protocol \"text\" has no result event: set result = \"exit-code\"", .{});
        if (sess == .persistent and proto != .pelican_jsonl) return p.mk("session", "session = \"persistent\" needs protocol = \"pelican-jsonl\" (turns are stdin lines ending at a result event)", .{});
        if (sess == .persistent and pm != .stdin) return p.mk("prompt", "session = \"persistent\" sends each turn on stdin: set prompt = \"stdin\"", .{});
        inline for (.{ "args", "resume_args" }) |k| for (@field(ad, k)) |tok| {
            if (std.mem.indexOfScalar(u8, tok, 0) != null) return p.mk(k, "{s} holds a NUL byte", .{k});
            if (AA.badPlaceholder(tok, pm)) |bad| return p.mk(k, "{s}: '{s}' is not a placeholder this adapter can fill (known: {{prompt}} with prompt = \"argv\", {{prompt_file}} with prompt = \"file\", {{session}}, {{model}}, {{workspace}}, {{home}}; write {{{{ for a literal brace)", .{ k, bad });
        };
        for (ad.env) |kv| {
            const eq = std.mem.indexOfScalar(u8, kv, '=') orelse 0;
            if (eq == 0 or std.mem.indexOfScalar(u8, kv, 0) != null or !envName(kv[0..eq]))
                return p.mk("env", "env entries are \"NAME=value\" (NAME: letters, digits, '_', not starting with a digit), got '{s}'", .{kv});
        }
        if (!std.mem.eql(u8, ad.provider, "none")) {
            const known = !std.mem.eql(u8, ad.provider, "anthropic") and !std.mem.eql(u8, ad.provider, "openai") and for (c.providers) |pv| {
                if (std.mem.eql(u8, pv.name, ad.provider)) break true;
            } else false;
            if (!known) return p.mk("provider", "provider '{s}' is not configured: add a [providers.{s}] table (the built-in anthropic / openai keys serve the claude / codex adapters only), or use \"none\"", .{ ad.provider, ad.provider });
            if (ad.key_env.len == 0 or ad.base_url_env.len == 0) return p.mk("key_env", "provider = \"{s}\" needs key_env (gets the placeholder token) and base_url_env (gets the gateway URL)", .{ad.provider});
        }
        inline for (.{ "key_env", "base_url_env" }) |k| if (@field(ad, k).len > 0 and !envName(@field(ad, k)))
            return p.mk(k, k ++ " must be an environment variable name", .{});
        if (ad.home_template.len > 0) return p.mk("home_template", "home_template is not supported yet; leave it out", .{});
        if (ad.max_line < 1024 or ad.max_line > 16 << 20) return p.mk("max_line", "max_line must be between 1KiB and 16MiB", .{});
    }
    return null;
}

/// A profile name, and the lifecycle / network names it carries:
/// [a-z][a-z0-9-]{0,31}.
/// dx-sched: [scheduler] policy, external proposer and reservations.
fn schedulerProblem(arena: std.mem.Allocator, c: *const Config) error{OutOfMemory}!?Problem {
    const s = c.scheduler;
    const sock = s.@"external.socket";
    if (sock.len > 0 and (sock[0] != '/' or sock.len > 107))
        return .{ .key = "scheduler.external.socket", .msg = try std.fmt.allocPrint(arena, "scheduler.external.socket must be an absolute unix socket path of at most 107 bytes, got \"{s}\"", .{sock}) };
    if (s.policy == .external and sock.len == 0)
        return .{ .key = "scheduler.policy", .msg = "scheduler.policy = \"external\" needs [scheduler.external] socket = \"/path/to/proposer.sock\"" };
    const t = s.@"external.timeout_ms";
    if (t < 10 or t > 2000)
        return .{ .key = "scheduler.external.timeout", .msg = try std.fmt.allocPrint(arena, "scheduler.external.timeout must be in 10ms..2s (how long a request may stay unanswered), got {d} ms", .{t}) };
    if (c.scheduler_reserved.len > 256) return .{ .key = "scheduler.reserved", .msg = "at most 256 [scheduler.reserved.<name>] tables" };
    var total: u128 = 0;
    for (c.scheduler_reserved) |r| {
        const key = try std.fmt.allocPrint(arena, "scheduler.reserved.{s}", .{r.name});
        if (!validProfileName(r.name))
            return .{ .key = key, .msg = try std.fmt.allocPrint(arena, "[scheduler.reserved.{s}]: a reservation name is [a-z][a-z0-9-]{{0,31}}", .{r.name}) };
        if (r.profile.len > 0 and !validProfileName(r.profile))
            return .{ .key = key, .msg = try std.fmt.allocPrint(arena, "[scheduler.reserved.{s}] profile must be a profile name, got \"{s}\"", .{ r.name, r.profile }) };
        if (r.cpu_weight > 10000)
            return .{ .key = key, .msg = try std.fmt.allocPrint(arena, "[scheduler.reserved.{s}] cpu_weight must be in 0..10000, got {d}", .{ r.name, r.cpu_weight }) };
        total += r.memory;
    }
    if (total > c.host.memory)
        return .{ .key = "scheduler.reserved", .msg = try std.fmt.allocPrint(arena, "the [scheduler.reserved.*] memory adds up to {d} bytes, more than host.memory ({d} bytes); reservations must fit the pool", .{ total, c.host.memory }) };
    return null;
}

pub fn validProfileName(n: []const u8) bool {
    if (n.len == 0 or n.len > 32 or !std.ascii.isLower(n[0])) return false;
    for (n) |ch| if (!(std.ascii.isLower(ch) or std.ascii.isDigit(ch) or ch == '-')) return false;
    return true;
}

/// Profile syntax and ranges. Values above the operator ceilings are not
/// an error: they are clamped when resolved (`profileWarnings` says so).
fn profileProblem(arena: std.mem.Allocator, c: *const Config) error{OutOfMemory}!?Problem {
    const P = struct {
        n: []const u8,
        al: std.mem.Allocator,
        fn mk(p: @This(), comptime k: []const u8, comptime fmt: []const u8, args: anytype) error{OutOfMemory}!?Problem {
            return .{ .key = try std.fmt.allocPrint(p.al, "profiles.{s}." ++ k, .{p.n}), .msg = try std.fmt.allocPrint(p.al, "[profiles.{s}] " ++ fmt, .{p.n} ++ args) };
        }
    };
    if (c.profiles.len > 256) return .{ .key = "profiles", .msg = "at most 256 [profiles.<name>] tables" };
    for (c.profiles) |pr| {
        const p: P = .{ .n = pr.name, .al = arena };
        if (!validProfileName(pr.name))
            return .{ .key = try std.fmt.allocPrint(arena, "profiles.{s}", .{pr.name}), .msg = try std.fmt.allocPrint(arena, "[profiles.{s}]: a profile name is [a-z][a-z0-9-]{{0,31}}", .{pr.name}) };
        if (pr.memory_min) |v| if (v == 0) return p.mk("memory_min", "memory_min must be greater than 0", .{});
        if (pr.memory_max) |v| if (v == 0) return p.mk("memory_max", "memory_max must be greater than 0", .{});
        if (pr.memory_min != null and pr.memory_max != null and pr.memory_min.? > pr.memory_max.?)
            return p.mk("memory_min", "memory_min is above memory_max", .{});
        if (pr.cpu_weight) |w| if (w < 1 or w > 10000) return p.mk("cpu_weight", "cpu_weight must be 1..10000, got {d}", .{w});
        if (pr.cpu_max) |x| if (!std.math.isFinite(x) or x < 0 or x > 4096) return p.mk("cpu_max", "cpu_max must be a CPU count in [0, 4096] (0 = none), got {d}", .{x});
        if (pr.pids_max) |v| if (v == 0) return p.mk("pids_max", "pids_max must be greater than 0", .{});
        inline for (.{ "lifecycle", "network" }) |k| if (@field(pr, k).len > 0 and !validProfileName(@field(pr, k)))
            return p.mk(k, k ++ " must be a name ([a-z][a-z0-9-]{{0,31}}), got '{s}'", .{@field(pr, k)});
    }
    if (c.instance.profile.len > 0) {
        for (c.profiles) |pr| if (std.mem.eql(u8, pr.name, c.instance.profile)) return null;
        return .{ .key = "instance.profile", .msg = try std.fmt.allocPrint(arena, "instance.profile = \"{s}\" names no [profiles.{s}] table", .{ c.instance.profile, c.instance.profile }) };
    }
    return null;
}

fn envName(s: []const u8) bool {
    if (s.len == 0 or s.len > 128 or std.ascii.isDigit(s[0])) return false;
    for (s) |ch| if (!(std.ascii.isAlphanumeric(ch) or ch == '_')) return false;
    return true;
}

fn problem(arena: std.mem.Allocator, c: *const Config) error{OutOfMemory}!?Problem {
    const P = struct {
        fn mk(a: std.mem.Allocator, key: []const u8, comptime fmt: []const u8, args: anytype) error{OutOfMemory}!?Problem {
            return .{ .key = key, .msg = try std.fmt.allocPrint(a, fmt, args) };
        }
    };
    if (try profileProblem(arena, c)) |pp| return pp;
    {
        const pn = try arena.alloc([]const u8, c.profiles.len);
        for (c.profiles, pn) |pr, *o| o.* = pr.network;
        if (try net.problem(arena, &c.net, pn)) |np| return .{ .key = np.key, .msg = np.msg };
    }
    if (try @import("../daemon/lifecycle.zig").problem(arena, c)) |lp| return .{ .key = lp.key, .msg = lp.msg };
    const h = c.host;
    const r = c.runtime;
    const i = c.instance;
    const s = c.scheduler;
    if (h.memory == 0) return P.mk(arena, "host.memory", "host.memory must be greater than 0", .{});
    if (!std.math.isFinite(h.cpu) or h.cpu <= 0 or h.cpu > 4096)
        return P.mk(arena, "host.cpu", "host.cpu must be a CPU count in (0, 4096], got {d}", .{h.cpu});
    if (r.max_instances == 0) return P.mk(arena, "runtime.max_instances", "runtime.max_instances must be at least 1", .{});
    if (r.max_active_instances == 0) return P.mk(arena, "runtime.max_active_instances", "runtime.max_active_instances must be at least 1", .{});
    if (r.max_active_instances > r.max_instances)
        return P.mk(arena, "runtime.max_active_instances", "runtime.max_active_instances ({d}) exceeds runtime.max_instances ({d})", .{ r.max_active_instances, r.max_instances });
    if (r.max_pending_events == 0) return P.mk(arena, "runtime.max_pending_events", "runtime.max_pending_events must be at least 1", .{});
    if (i.memory_min == 0) return P.mk(arena, "instance.memory_min", "instance.memory_min must be greater than 0", .{});
    if (i.memory_min > i.memory_default)
        return P.mk(arena, "instance.memory_min", "instance.memory_min ({s}) exceeds instance.memory_default ({s})", .{ try sz(arena, i.memory_min), try sz(arena, i.memory_default) });
    if (i.memory_default > i.memory_max)
        return P.mk(arena, "instance.memory_default", "instance.memory_default ({s}) exceeds instance.memory_max ({s})", .{ try sz(arena, i.memory_default), try sz(arena, i.memory_max) });
    if (i.memory_max > h.memory)
        return P.mk(arena, "instance.memory_max", "instance.memory_max ({s}) exceeds the host budget host.memory ({s})", .{ try sz(arena, i.memory_max), try sz(arena, h.memory) });
    if (i.cpu_weight < 1 or i.cpu_weight > 10000)
        return P.mk(arena, "instance.cpu_weight", "instance.cpu_weight must be in 1..10000 (cgroup cpu.weight), got {d}", .{i.cpu_weight});
    if (i.pids_max == 0) return P.mk(arena, "instance.pids_max", "instance.pids_max must be at least 1 (cgroup pids.max per instance)", .{});
    if (i.storage_max > h.storage)
        return P.mk(arena, "instance.storage_max", "instance.storage_max ({s}) exceeds host.storage ({s})", .{ try sz(arena, i.storage_max), try sz(arena, h.storage) });
    const floor = @as(u128, i.memory_min) * r.max_active_instances;
    if (floor > h.memory)
        return P.mk(arena, "runtime.max_active_instances", "budget: runtime.max_active_instances ({d}) x instance.memory_min ({s}) exceeds host.memory ({s}); lower one of them or raise host.memory", .{ r.max_active_instances, try sz(arena, i.memory_min), try sz(arena, h.memory) });
    const lo = s.memory_low_watermark;
    const hi = s.memory_high_watermark;
    if (!(lo > 0 and lo < hi and hi < 1))
        return P.mk(arena, "scheduler.memory_low_watermark", "watermarks must satisfy 0 < scheduler.memory_low_watermark ({d}) < scheduler.memory_high_watermark ({d}) < 1", .{ lo, hi });
    if (!std.math.isFinite(s.lend_reserve) or s.lend_reserve < 0 or s.lend_reserve >= 1)
        return P.mk(arena, "scheduler.lend_reserve", "scheduler.lend_reserve must be in [0, 1), got {d}", .{s.lend_reserve});
    if (s.head_timeout_ms != 0 and s.head_timeout_ms < s.backfill_window_ms)
        return P.mk(arena, "scheduler.head_timeout", "scheduler.head_timeout ({d} ms) must be 0 (never) or at least scheduler.backfill_window ({d} ms)", .{ s.head_timeout_ms, s.backfill_window_ms });
    if (s.calm_ticks == 0) return P.mk(arena, "scheduler.calm_ticks", "scheduler.calm_ticks must be at least 1", .{});
    if (try schedulerProblem(arena, c)) |sp| return sp;
    if (!accountName(c.security.sandbox_user))
        return P.mk(arena, "security.sandbox_user", "security.sandbox_user must be a user name (1-32 chars: a-z, 0-9, '_', '-', not starting with a digit or '-'), got \"{s}\"", .{c.security.sandbox_user});
    if (c.security.uid_range.len > 0) _ = parseIdRange(c.security.uid_range) orelse
        return P.mk(arena, "security.uid_range", "security.uid_range must be \"<start>:<count>\" with start >= 1000, count {d}..{d} and the range below 4294967295, got \"{s}\"; leave it empty to use /etc/subuid", .{ id_range_min, id_range_max, c.security.uid_range });
    if (c.security.socket_group) |g| if (!accountName(g))
        return P.mk(arena, "security.socket_group", "security.socket_group must be a group name (1-32 chars: a-z, 0-9, '_', '-', not starting with a digit or '-'), got \"{s}\"; leave the key out for no group access", .{g});
    if (c.hibernation.enabled and c.hibernation.idle_timeout_ms == 0)
        return P.mk(arena, "hibernation.idle_timeout", "hibernation.idle_timeout must be greater than 0 when hibernation is enabled", .{});
    if (c.gc.interval_ms < 1000)
        return P.mk(arena, "gc.interval", "gc.interval must be at least 1s", .{});
    {
        const l = c.limits;
        if (l.max_connections == 0) return P.mk(arena, "limits.max_connections", "limits.max_connections must be at least 1", .{});
        if (l.max_execs_per_connection == 0) return P.mk(arena, "limits.max_execs_per_connection", "limits.max_execs_per_connection must be at least 1", .{});
        if (l.idle_connection_ms < 1000) return P.mk(arena, "limits.idle_connection", "limits.idle_connection must be at least 1s", .{});
        if (l.max_prompt == 0 or l.max_prompt > 124 * KiB)
            return P.mk(arena, "limits.max_prompt", "limits.max_prompt must be 1B..124KiB (an inline prompt is one argv element, under the kernel's 128 KiB MAX_ARG_STRLEN); larger prompts go by upload (limits.max_prompt_upload)", .{});
        if (l.max_prompt_upload < l.max_prompt or l.max_prompt_upload > l.max_queued_prompts)
            return P.mk(arena, "limits.max_prompt_upload", "need limits.max_prompt <= limits.max_prompt_upload <= limits.max_queued_prompts", .{});
        if (l.max_raw_write == 0 or l.max_raw_write > 1 * GiB) return P.mk(arena, "limits.max_raw_write", "limits.max_raw_write must be 1B..1GiB (the body is held in memory); larger files go by streaming upload", .{});
        if (l.max_upload == 0) return P.mk(arena, "limits.max_upload", "limits.max_upload must be at least 1B", .{});
        if (l.turn_timeout_ms == 0 or l.max_turn_timeout_ms < l.turn_timeout_ms)
            return P.mk(arena, "limits.max_turn_timeout", "need 0 < limits.turn_timeout <= limits.max_turn_timeout", .{});
        if (l.proc_ring < 4 * KiB or l.proc_ring > 16 * MiB) return P.mk(arena, "limits.proc_ring", "limits.proc_ring must be 4KiB..16MiB", .{});
    }
    const gv = c.governor;
    if (gv.reclaim_after_ms > 0 and gv.park_after_ms == 0)
        return P.mk(arena, "governor.reclaim_after", "governor.reclaim_after needs governor.park_after (an instance is reclaimed only while parked)", .{});
    if (gv.reclaim_after_ms > 0 and gv.reclaim_after_ms < gv.park_after_ms)
        return P.mk(arena, "governor.reclaim_after", "governor.reclaim_after ({d} ms) must be 0 (never) or at least governor.park_after ({d} ms)", .{ gv.reclaim_after_ms, gv.park_after_ms });
    if (gv.park_after_ms > 0 and c.hibernation.enabled and gv.park_after_ms >= c.hibernation.idle_timeout_ms)
        return P.mk(arena, "governor.park_after", "governor.park_after ({d} ms) must be shorter than hibernation.idle_timeout ({d} ms): an idle instance would be hibernated before it is parked", .{ gv.park_after_ms, c.hibernation.idle_timeout_ms });
    if (gv.no_park.len > 1024) return P.mk(arena, "governor.no_park", "governor.no_park has more than 1024 entries", .{});
    for (gv.no_park) |e| if (!validNoPark(e))
        return P.mk(arena, "governor.no_park", "governor.no_park: entries are an instance name (a-z, 0-9, '-'; 1-64 chars) or a name prefix followed by one trailing '*' (\"web-*\"; \"*\" = every instance); no other glob syntax (?, [ ], a '*' elsewhere), got \"{s}\"", .{e});
    for (c.actions) |a| {
        const pre = try std.fmt.allocPrint(arena, "actions.{s}.", .{a.name});
        const k = struct {
            fn f(al: std.mem.Allocator, p: []const u8, n: []const u8) error{OutOfMemory}![]const u8 {
                return std.mem.concat(al, u8, &.{ p, n });
            }
        }.f;
        if (a.on.len == 0) return P.mk(arena, try k(arena, pre, "on"), "actions.{s}.on must not be empty", .{a.name});
        if (a.instance.len == 0) return P.mk(arena, try k(arena, pre, "instance"), "actions.{s}.instance must not be empty", .{a.name});
        if (a.command.len == 0 or a.command[0].len == 0)
            return P.mk(arena, try k(arena, pre, "command"), "actions.{s}.command must name a program", .{a.name});
        if (a.memory_max) |m| {
            if (m < i.memory_min or m > h.memory)
                return P.mk(arena, try k(arena, pre, "memory_max"), "actions.{s}.memory_max ({s}) must be between instance.memory_min ({s}) and host.memory ({s})", .{ a.name, try sz(arena, m), try sz(arena, i.memory_min), try sz(arena, h.memory) });
        }
        if (a.cpu_weight) |w| {
            if (w < 1 or w > 10000)
                return P.mk(arena, try k(arena, pre, "cpu_weight"), "actions.{s}.cpu_weight must be in 1..10000, got {d}", .{ a.name, w });
        }
    }
    if (try adapterProblem(arena, c)) |p| return p;
    if (try egress_secrets.problem(arena, c)) |p| return .{ .key = p.key, .msg = p.msg };
    if (try storageProblem(arena, c)) |sp| return P.mk(arena, sp.key, "{s}", .{sp.msg});
    if (!std.mem.eql(u8, c.isolation.backend, "namespaces")) {
        const n = isolationExtension(c.isolation.backend) orelse "";
        var good = n.len > 0 and n.len <= 64;
        for (n) |ch| if (!(std.ascii.isAlphanumeric(ch) or ch == '-' or ch == '_')) {
            good = false;
        };
        if (!good) return P.mk(arena, "isolation.backend", "isolation.backend must be \"namespaces\" or \"extension:<name>\" (an [extensions.<name>] whose hello lists the capability \"isolation\"), got \"{s}\"", .{c.isolation.backend});
    }
    if (c.api.listen.len > 0) switch (listen.parseApi(c.api.listen)) {
        .ok => {},
        .bad => return P.mk(arena, "api.listen", "api.listen must be \"\" (off), a numeric loopback host:port such as \"127.0.0.1:7070\" or \"[::1]:7070\", or \"unix:/absolute/path\", got \"{s}\"", .{c.api.listen}),
        .not_loopback => return P.mk(arena, "api.listen", "api.listen \"{s}\" is not a loopback address: the daemon has no TLS server, so bearer tokens would cross the network in clear text. Listen on 127.0.0.1, [::1] or a unix: socket and put a TLS-terminating reverse proxy (nginx, Caddy, envoy) in front", .{c.api.listen}),
    };
    if (c.api.tokens_file.len == 0 or c.api.tokens_file[0] != '/')
        return P.mk(arena, "api.tokens_file", "api.tokens_file must be an absolute path, got '{s}'", .{c.api.tokens_file});
    if (c.api.max_connections == 0 or c.api.max_connections > 4096)
        return P.mk(arena, "api.max_connections", "api.max_connections must be in 1..4096, got {d}", .{c.api.max_connections});
    if (c.metrics.listen.len > 0 and listen.parse(c.metrics.listen) == null)
        return P.mk(arena, "metrics.listen", "metrics.listen must be \"\" (off) or a numeric host:port such as \"127.0.0.1:9464\" or \"[::1]:9464\", got \"{s}\"", .{c.metrics.listen});
    if (c.metrics.token_file.len > 0 and c.metrics.token_file[0] != '/')
        return P.mk(arena, "metrics.token_file", "metrics.token_file must be an absolute path, got '{s}'", .{c.metrics.token_file});
    if (c.metrics.listen.len > 0 and c.metrics.per_instance and c.metrics.token_file.len == 0)
        return P.mk(arena, "metrics.per_instance", "metrics.per_instance with metrics.listen exposes every owner's instance names, owners, states and usage over HTTP: set metrics.token_file (a 0600 file holding a bearer token) or turn per_instance off (owners still see their own over `pelican metrics --per-instance`)", .{});
    const g = c.governor;
    if (g.max_live_turns > 4096) return P.mk(arena, "governor.max_live_turns", "governor.max_live_turns must be 0 (auto) or 1..4096, got {d}", .{g.max_live_turns});
    if (g.turn_memory_estimate != 0 and (g.turn_memory_estimate < 4 << 20 or g.turn_memory_estimate > h.memory))
        return P.mk(arena, "governor.turn_memory_estimate", "governor.turn_memory_estimate must be 0 (per agent) or between 4MiB and host.memory ({s}), got {s}", .{ try sz(arena, h.memory), try sz(arena, g.turn_memory_estimate) });
    inline for (.{ "cpu_pressure_max", "memory_pressure_max" }) |k| {
        const v = @field(g, k);
        if (!std.math.isFinite(v) or v < 0 or v > 100) return P.mk(arena, "governor." ++ k, "governor." ++ k ++ " must be a percentage in [0, 100] (0 = off), got {d}", .{v});
    }
    if (g.max_queued_turns == 0 or g.max_queued_turns > 1_000_000)
        return P.mk(arena, "governor.max_queued_turns", "governor.max_queued_turns must be in 1..1000000, got {d}", .{g.max_queued_turns});
    if (c.security.egress_max_connections == 0 or c.security.egress_max_connections > 65536)
        return P.mk(arena, "security.egress_max_connections", "security.egress_max_connections must be in 1..65536, got {d}", .{c.security.egress_max_connections});
    var bad: []const u8 = "";
    _ = egress_policy.normalize(arena, c.security.egress_allow, &bad) catch |e| switch (e) {
        error.OutOfMemory => return error.OutOfMemory,
        error.TooManyEntries => return P.mk(arena, "security.egress_allow", "security.egress_allow has more than {d} entries", .{egress_policy.max_entries}),
        error.InvalidEntry => return P.mk(arena, "security.egress_allow", "security.egress_allow: '{s}' is not a host name, '*.domain', '*' or an IP address (no scheme, port or path)", .{bad}),
    };
    const ag = c.agents;
    if (ag.@"creds.claude_api_key_file".len > 0 and ag.@"creds.claude_oauth_token_file".len > 0)
        return P.mk(arena, "agents.creds.claude_oauth_token_file", "set agents.creds.claude_api_key_file or agents.creds.claude_oauth_token_file, not both", .{});
    // Absolute: the daemon and `pelican doctor` (another cwd) must name
    // the same file.
    inline for (.{ "creds.claude_api_key_file", "creds.claude_oauth_token_file", "creds.openai_api_key_file", "creds.codex_auth_json_file" }) |k| {
        const v = @field(ag, k);
        if (v.len > 0 and v[0] != '/') return P.mk(arena, "agents." ++ k, "agents." ++ k ++ " must be an absolute path, got '{s}'", .{v});
    }
    inline for (.{ .{ "agents.gateway.anthropic_upstream", ag.@"gateway.anthropic_upstream" }, .{ "agents.gateway.openai_upstream", ag.@"gateway.openai_upstream" } }) |u| {
        if (u[1].len > 0) _ = egress_gateway.parseUpstream(u[1], ag.@"gateway.allow_http_loopback") catch |e| return switch (e) {
            error.PlainHttpRefused => P.mk(arena, u[0], "{s}: http:// is allowed only to a loopback host with agents.gateway.allow_http_loopback = true (tests); use https://", .{u[0]}),
            error.BadUpstream => P.mk(arena, u[0], "{s}: '{s}' is not an https://host[:port][/path] URL", .{ u[0], u[1] }),
        };
    }
    if (ag.@"gateway.max_request_body" < 64 << 10 or ag.@"gateway.max_request_body" > egress_gateway.default_max_buffered_total / 2)
        return P.mk(arena, "agents.gateway.max_request_body", "agents.gateway.max_request_body must be between 64KiB and 32MiB (the daemon buffers at most 64MiB of request bodies at once)", .{});
    if (ag.@"gateway.extra_paths".len > 64) return P.mk(arena, "agents.gateway.extra_paths", "agents.gateway.extra_paths has more than 64 entries", .{});
    for (ag.@"gateway.extra_paths") |x| if (!egress_gateway.validExtraPath(x))
        return P.mk(arena, "agents.gateway.extra_paths", "agents.gateway.extra_paths: '{s}' is not \"METHOD /anthropic/<path>\" or \"METHOD /openai/v1/<path>\" (upper-case method, no query, no empty, '.' or '..' segment)", .{x});
    if (ag.hooks_file.len > 0 and ag.hooks_file[0] != '/')
        return P.mk(arena, "agents.hooks_file", "agents.hooks_file must be an absolute path, got \"{s}\"", .{ag.hooks_file});
    if (c.agent_mcp.len > agents_native.max_mcp)
        return P.mk(arena, "agents.mcp", "at most {d} [agents.mcp.<name>] tables", .{agents_native.max_mcp});
    for (c.agent_mcp) |mc| {
        const why = agents_native.checkMcp(.{ .name = mc.name, .command = mc.command, .args = mc.args, .env = mc.env, .url = mc.url, .headers = mc.headers }) orelse continue;
        return P.mk(arena, try std.fmt.allocPrint(arena, "agents.mcp.{s}.command", .{mc.name}), "[agents.mcp.{s}]: {s}", .{ mc.name, why });
    }
    return null;
}

/// A portable user/group name (the useradd default rule, ASCII only).
pub const id_range_min: u32 = 2;
pub const id_range_max: u32 = 1 << 20;

/// "<start>:<count>" (security.uid_range, or the numbers of a subuid
/// line): null unless start >= 1000, id_range_min <= count <= id_range_max
/// and the whole range stays below 2^32-1 (the kernel's invalid id).
pub fn parseIdRange(s: []const u8) ?struct { start: u32, count: u32 } {
    const colon = std.mem.indexOfScalar(u8, s, ':') orelse return null;
    const start = std.fmt.parseInt(u32, s[0..colon], 10) catch return null;
    const count = std.fmt.parseInt(u32, s[colon + 1 ..], 10) catch return null;
    if (start < 1000 or count < id_range_min or count > id_range_max) return null;
    if (@as(u64, start) + count > std.math.maxInt(u32)) return null;
    return .{ .start = start, .count = count };
}

fn accountName(s: []const u8) bool {
    if (s.len == 0 or s.len > 32) return false;
    if (std.ascii.isDigit(s[0]) or s[0] == '-') return false;
    for (s) |ch| if (!(std.ascii.isLower(ch) or std.ascii.isDigit(ch) or ch == '_' or ch == '-')) return false;
    return true;
}

/// Read a file of at most max_file_bytes (inclusive). Missing file = null.
fn readFile(arena: std.mem.Allocator, io: std.Io, path: []const u8) !?[]u8 {
    // The limit errors when reached, so allow one byte past the cap.
    return std.Io.Dir.cwd().readFileAlloc(io, path, arena, .limited(max_file_bytes + 1)) catch |e| switch (e) {
        error.FileNotFound => null,
        else => e,
    };
}

/// As root, read through the same trusted chain as `config set`/`init`
/// (safefile.open without creating dirs): every directory trusted, the
/// file's own dir not writable by others, no symlinked file, and the file
/// owned by root and not group/other-writable. Missing file or dir = null.
fn readTrustedFile(arena: std.mem.Allocator, path: []const u8, diag: *Diag) Error!?[]u8 {
    var f: safefile.Fail = .{};
    var tg = safefile.open(arena, path, false, &f) catch |e| switch (e) {
        error.OutOfMemory => return error.OutOfMemory,
        error.FileNotFound => return null,
        else => return untrusted(arena, diag, e, f),
    };
    defer tg.close();
    return tg.readTrusted(arena, max_file_bytes, &f) catch |e| switch (e) {
        error.OutOfMemory => return error.OutOfMemory,
        error.StreamTooLong => {
            diag.* = .{ .msg = "cannot read: file is larger than 1 MiB" };
            return error.InvalidConfig;
        },
        else => untrusted(arena, diag, e, f),
    };
}

fn untrusted(arena: std.mem.Allocator, diag: *Diag, e: safefile.Error, f: safefile.Fail) Error {
    diag.* = .{ .msg = try std.fmt.allocPrint(arena, "refusing to load: {s}", .{if (f.msg.len > 0) f.msg else @errorName(e)}) };
    return switch (e) {
        error.SystemError => error.InvalidConfig,
        else => error.UntrustedConfig,
    };
}

/// Read and parse `path`; a missing file gives defaults. I/O errors other
/// than "not found" are reported in `diag` as InvalidConfig. As root the
/// path must pass the trusted chain (readTrustedFile); a symlinked or
/// untrusted file is error.UntrustedConfig with the reason in `diag`.
pub fn loadFile(arena: std.mem.Allocator, io: std.Io, path: []const u8, diag: *Diag) Error!Config {
    if (std.os.linux.geteuid() == 0) {
        const text = try readTrustedFile(arena, path, diag) orelse return .{};
        return parseDiag(arena, text, diag);
    }
    const text = readFile(arena, io, path) catch |e| {
        diag.* = .{ .msg = if (e == error.StreamTooLong) "cannot read: file is larger than 1 MiB" else try std.fmt.allocPrint(arena, "cannot read: {s}", .{@errorName(e)}) };
        return error.InvalidConfig;
    } orelse return .{};
    return parseDiag(arena, text, diag);
}

/// Read and parse `<config_dir>/pelican.toml`; missing file = defaults.
/// The daemon's read path: as root it refuses a symlinked or untrusted
/// file (error.UntrustedConfig). `loadDiag` also returns the reason.
pub fn load(arena: std.mem.Allocator, io: std.Io, config_dir: []const u8) Error!Config {
    var d: Diag = .{};
    return loadDiag(arena, io, config_dir, &d);
}

/// `load` with the reason for a failure in `diag` (print with Diag.print).
pub fn loadDiag(arena: std.mem.Allocator, io: std.Io, config_dir: []const u8, diag: *Diag) Error!Config {
    const path = try std.fs.path.join(arena, &.{ config_dir, file_name });
    return loadFile(arena, io, path, diag);
}

/// The config file to use, in the daemon's order (daemon.resolve):
/// `override` (--config) > $PELICAN_CONFIG_DIR/pelican.toml > the platform
/// config file (PELICAN_CONFIG, else the run mode's default dir).
pub fn resolvePath(arena: std.mem.Allocator, env: *const std.process.Environ.Map, override: ?[]const u8) error{ OutOfMemory, NoHome }![]const u8 {
    if (override) |o| return o;
    if (env.get("PELICAN_CONFIG_DIR")) |d| if (d.len > 0) return std.fs.path.join(arena, &.{ d, file_name });
    const paths = try platform.resolvePaths(arena, platform.detectMode(), env);
    if (paths.config_file.len > 0) return paths.config_file;
    return std.fs.path.join(arena, &.{ paths.config_dir, file_name });
}

/// The data dir in the daemon's order (jf2-root2): `flag` (--data-dir) >
/// $PELICAN_DATA_DIR > runtime.data_dir in the config the daemon reads >
/// the platform default. An unreadable config counts as unset (the daemon
/// itself refuses to start on it).
pub fn dataDir(arena: std.mem.Allocator, io: std.Io, env: *const std.process.Environ.Map, flag: ?[]const u8) ![]const u8 {
    if (flag) |f| if (f.len > 0) return f;
    if (env.get("PELICAN_DATA_DIR")) |d| if (d.len > 0) return d;
    if (resolvePath(arena, env, null)) |cp| {
        var d: Diag = .{};
        if (loadFile(arena, io, cp, &d)) |cfg| {
            if (cfg.runtime.data_dir.len > 0) return cfg.runtime.data_dir;
        } else |_| {}
    } else |_| {}
    return (try platform.resolvePaths(arena, platform.detectMode(), env)).data_dir;
}

/// runtime.data_dir from the config file the daemon would read ("" = unset
/// or no readable config).
pub fn configDataDir(arena: std.mem.Allocator, io: std.Io, env: *const std.process.Environ.Map) []const u8 {
    const cp = resolvePath(arena, env, null) catch return "";
    var d: Diag = .{};
    const cfg = loadFile(arena, io, cp, &d) catch return "";
    return cfg.runtime.data_dir;
}

pub const DataDirPick = union(enum) {
    /// Flag/env given, or runtime.data_dir unset or the same dir.
    keep,
    use: []const u8,
    relative,
    /// The default dir still holds instances (moving would hide them).
    stranded,
};

/// runtime.data_dir applies only when neither --data-dir nor
/// PELICAN_DATA_DIR set the dir (`from_default`); `current` is the dir in
/// force without it. Shared by the daemon and doctor (jf2-root2).
pub fn pickDataDir(io: std.Io, current: []const u8, from_default: bool, cfg_dir: []const u8) DataDirPick {
    if (!from_default or cfg_dir.len == 0) return .keep;
    if (!std.fs.path.isAbsolute(cfg_dir)) return .relative;
    if (std.mem.eql(u8, std.mem.trimEnd(u8, cfg_dir, "/"), std.mem.trimEnd(u8, current, "/"))) return .keep;
    if (hasInstances(io, current)) return .stranded;
    return .{ .use = cfg_dir };
}

/// `<dir>/instances` exists and holds at least one entry.
fn hasInstances(io: std.Io, dir: []const u8) bool {
    var b: [4096]u8 = undefined;
    const p = std.fmt.bufPrint(&b, "{s}/instances", .{dir}) catch return false;
    var d = std.Io.Dir.cwd().openDir(io, p, .{ .iterate = true }) catch return false;
    defer d.close(io);
    var it = d.iterate();
    return (it.next(io) catch null) != null;
}

pub fn parseSize(s: []const u8) error{ NotImplemented, InvalidConfig }!u64 {
    return units.parseSize(s) catch error.InvalidConfig;
}

/// "15s" -> nanoseconds.
pub fn parseDuration(s: []const u8) error{InvalidConfig}!u64 {
    return units.parseDuration(s) catch error.InvalidConfig;
}

/// "100Mbps" -> bits per second.
pub fn parseRate(s: []const u8) error{InvalidConfig}!u64 {
    return units.parseRate(s) catch error.InvalidConfig;
}

// ------------------------------------------------------------ get / set

/// Format the value at dotted `key` (e.g. "host.memory") into `w`, in the
/// human form ("6GiB", "deny", ["make", "test"]).
pub fn getKey(cfg: *const Config, key: []const u8, w: *std.Io.Writer) Error!void {
    var c = cfg.*;
    var failed = false;
    const found = withField(&c, key, Printer{ .w = w, .literal = false, .failed = &failed }) catch unreachable;
    if (!found) return error.UnknownKey;
    if (failed) return error.WriteFailed;
}

/// Write the TOML literal for `key` ("\"6GiB\"", "true", "[\"a\"]").
fn literalKey(arena: std.mem.Allocator, cfg: *const Config, key: []const u8) Error![]const u8 {
    var c = cfg.*;
    var aw: std.Io.Writer.Allocating = .init(arena);
    var failed = false;
    if (!(withField(&c, key, Printer{ .w = &aw.writer, .literal = true, .failed = &failed }) catch unreachable)) return error.UnknownKey;
    if (failed) return error.OutOfMemory;
    return aw.written();
}

/// Give `cfg` its own copy of the actions slice so a field can be written.
fn ownActions(arena: std.mem.Allocator, cfg: *Config) error{OutOfMemory}!void {
    cfg.actions = try arena.dupe(Action, cfg.actions);
}

/// Set dotted `key` from its string form. Does not run cross-field checks.
pub fn setKey(arena: std.mem.Allocator, cfg: *Config, key: []const u8, value: []const u8) Error!void {
    var d: Diag = .{};
    return setKeyDiag(arena, cfg, key, value, &d);
}

pub fn setKeyDiag(arena: std.mem.Allocator, cfg: *Config, key: []const u8, value: []const u8, diag: *Diag) Error!void {
    try ownActions(arena, cfg);
    var want: []const u8 = "";
    const found = withField(cfg, key, StrAssign{ .arena = arena, .s = value, .want = &want }) catch |e| switch (e) {
        error.OutOfMemory => return error.OutOfMemory,
        error.Bad => {
            diag.msg = try std.fmt.allocPrint(arena, "{s}: expected {s}, got '{s}'", .{ key, want, value });
            return error.InvalidConfig;
        },
    };
    if (!found) {
        diag.msg = if (actionNameOf(key)) |n|
            try std.fmt.allocPrint(arena, "unknown key '{s}' (add [actions.{s}] with on, instance and command to the file first)", .{ key, n })
        else
            try std.fmt.allocPrint(arena, "unknown key '{s}'", .{key});
        return error.UnknownKey;
    }
}

/// The effective config as a TOML document.
pub fn writeToml(cfg: *const Config, w: *std.Io.Writer) std.Io.Writer.Error!void {
    inline for (std.meta.fields(Config), 0..) |sf, si| {
        if (comptime std.mem.eql(u8, sf.name, "actions") or std.mem.eql(u8, sf.name, "agent_adapters") or std.mem.eql(u8, sf.name, "agent_mcp") or std.mem.eql(u8, sf.name, "providers") or std.mem.eql(u8, sf.name, "secrets") or std.mem.eql(u8, sf.name, "profiles") or std.mem.eql(u8, sf.name, "lifecycles") or std.mem.eql(u8, sf.name, "scheduler_reserved") or std.mem.eql(u8, sf.name, "projects") or std.mem.eql(u8, sf.name, "net")) continue;
        if (si > 0) try w.writeByte('\n');
        try w.print("[{s}]\n", .{sf.name});
        inline for (std.meta.fields(sf.type)) |ff| {
            const v = @field(@field(cfg.*, sf.name), ff.name);
            // A null optional (security.socket_group) is written by leaving the key out.
            const skip = if (@typeInfo(ff.type) == .optional) v == null else false;
            if (!skip) {
                try w.print("{s} = ", .{comptime keyName(ff.name)});
                try writeValue(w, ff.type, comptime kindOf(ff.name), v, true);
                try w.writeByte('\n');
            }
        }
    }
    try writeAdapters(cfg, w);
    inline for (.{ .{ "providers", ProviderCfg }, .{ "secrets", SecretCfg }, .{ "projects", ProjectCfg } }) |sp| {
        for (@field(cfg, sp[0])) |item| {
            try w.writeAll("\n[" ++ sp[0] ++ ".");
            try writeKeySeg(w, item.name);
            try w.writeAll("]\n");
            inline for (std.meta.fields(sp[1])) |ff| {
                if (comptime std.mem.eql(u8, ff.name, "name")) continue;
                try w.print("{s} = ", .{ff.name});
                try writeValue(w, ff.type, .plain, @field(item, ff.name), true);
                try w.writeByte('\n');
            }
        }
    }
    try net.writeToml(&cfg.net, w);
    for (cfg.profiles) |pr| {
        try w.writeAll("\n[profiles.");
        try writeKeySeg(w, pr.name);
        try w.writeAll("]\n");
        inline for (std.meta.fields(Profile)) |ff| {
            if (comptime std.mem.eql(u8, ff.name, "name")) continue;
            const v = @field(pr, ff.name);
            const skip = if (@typeInfo(ff.type) == .optional) v == null else if (ff.type == []const u8) v.len == 0 else false;
            if (!skip) {
                try w.print("{s} = ", .{ff.name});
                try writeValue(w, ff.type, comptime kindOf(ff.name), v, true);
                try w.writeByte('\n');
            }
        }
    }
    for (cfg.lifecycles) |lc| {
        try w.writeAll("\n[lifecycle.");
        try writeKeySeg(w, lc.name);
        try w.writeAll("]\n");
        inline for (std.meta.fields(LifecyclePolicy)) |ff| {
            if (comptime std.mem.eql(u8, ff.name, "name")) continue;
            const v = @field(lc, ff.name);
            const skip = if (@typeInfo(ff.type) == .optional) v == null else if (ff.type == []const u8) v.len == 0 else if (ff.type == bool) !v else false;
            if (!skip) {
                try w.print("{s} = ", .{comptime keyName(ff.name)});
                try writeValue(w, ff.type, comptime kindOf(ff.name), v, true);
                try w.writeByte('\n');
            }
        }
    }
    for (cfg.scheduler_reserved) |r| {
        try w.writeAll("\n[scheduler.reserved.");
        try writeKeySeg(w, r.name);
        try w.writeAll("]\n");
        inline for (std.meta.fields(SchedReserved)) |ff| {
            if (comptime std.mem.eql(u8, ff.name, "name")) continue;
            const v = @field(r, ff.name);
            const skip = if (@typeInfo(ff.type) == .optional) v == null else if (ff.type == []const u8) v.len == 0 else false;
            if (!skip) {
                try w.print("{s} = ", .{ff.name});
                try writeValue(w, ff.type, comptime kindOf(ff.name), v, true);
                try w.writeByte('\n');
            }
        }
    }
    for (cfg.actions) |a| {
        try w.writeAll("\n[actions.");
        try writeKeySeg(w, a.name);
        try w.writeAll("]\n");
        inline for (std.meta.fields(Action)) |ff| {
            if (comptime std.mem.eql(u8, ff.name, "name")) continue;
            const v = @field(a, ff.name);
            const skip = if (@typeInfo(ff.type) == .optional) v == null else false;
            if (!skip) {
                try w.print("{s} = ", .{ff.name});
                try writeValue(w, ff.type, comptime kindOf(ff.name), v, true);
                try w.writeByte('\n');
            }
        }
    }
    for (cfg.agent_mcp) |s| {
        try w.writeAll("\n[agents.mcp.");
        try writeKeySeg(w, s.name);
        try w.writeAll("]\n");
        inline for (std.meta.fields(AgentMcp)) |ff| {
            if (comptime std.mem.eql(u8, ff.name, "name")) continue;
            const v = @field(s, ff.name);
            if (v.len > 0) {
                try w.print("{s} = ", .{ff.name});
                try writeValue(w, ff.type, .plain, v, true);
                try w.writeByte('\n');
            }
        }
    }
}

fn writeAdapters(cfg: *const Config, w: *std.Io.Writer) std.Io.Writer.Error!void {
    for (cfg.agent_adapters) |ad| {
        try w.writeAll("\n[agents.");
        try writeKeySeg(w, ad.name);
        try w.writeAll("]\n");
        inline for (std.meta.fields(AgentAdapter)) |ff| {
            if (comptime std.mem.eql(u8, ff.name, "name")) continue;
            try w.print("{s} = ", .{comptime keyName(ff.name)});
            try writeValue(w, ff.type, comptime kindOf(ff.name), @field(ad, ff.name), true);
            try w.writeByte('\n');
        }
    }
}

fn writeKeySeg(w: *std.Io.Writer, s: []const u8) std.Io.Writer.Error!void {
    for (s) |c| {
        if (!(std.ascii.isAlphanumeric(c) or c == '_' or c == '-')) return writeString(w, s);
    }
    try w.writeAll(s);
}

// ------------------------------------------------------------ diff

/// Which sections differ between two configs, for live reconcile on reload.
pub const Changes = struct {
    host: bool = false,
    runtime: bool = false,
    instance: bool = false,
    scheduler: bool = false,
    hibernation: bool = false,
    /// Live: read on every run.
    gc: bool = false,
    security: bool = false,
    agents: bool = false,
    governor: bool = false,
    /// Live: read per request (server.zig).
    limits: bool = false,
    metrics: bool = false,
    /// p6-store: offload_after live (per tick); the backend keys need a restart.
    storage: bool = false,
    /// p6-iso: restart-only.
    isolation: bool = false,
    /// p6-api: listen / max_connections need a restart; tokens_file is re-read.
    api: bool = false,
    actions: bool = false,
    agent_adapters: bool = false,
    agent_mcp: bool = false,
    providers: bool = false,
    secrets: bool = false,
    profiles: bool = false,
    /// dx-net: applies at each instance's next launch.
    net: bool = false,
    lifecycles: bool = false,
    /// dx-sched: live (the governor policy is rebuilt on reload).
    scheduler_reserved: bool = false,
    projects: bool = false,

    pub fn any(c: Changes) bool {
        inline for (std.meta.fields(Changes)) |f| if (@field(c, f.name)) return true;
        return false;
    }
};

pub fn diff(old: *const Config, new: *const Config) Changes {
    var ch: Changes = .{};
    inline for (std.meta.fields(Config)) |f| {
        @field(ch, f.name) = !deepEql(@field(old.*, f.name), @field(new.*, f.name));
    }
    return ch;
}

fn deepEql(a: anytype, b: @TypeOf(a)) bool {
    const T = @TypeOf(a);
    switch (@typeInfo(T)) {
        .@"struct" => |s| {
            inline for (s.fields) |f| if (!deepEql(@field(a, f.name), @field(b, f.name))) return false;
            return true;
        },
        .pointer => |p| {
            if (p.size != .slice) @compileError("deepEql: only slices");
            if (a.len != b.len) return false;
            for (a, b) |x, y| if (!deepEql(x, y)) return false;
            return true;
        },
        .optional => {
            if (a == null or b == null) return a == null and b == null;
            return deepEql(a.?, b.?);
        },
        else => return a == b,
    }
}

// ------------------------------------------------------------ files

/// Pinned, trusted access to the config file and its lock (safefile.zig).
pub const safefile = @import("safefile.zig");

/// Open `path` for writing: every directory on the way must be trusted, the
/// parent is pinned, and (as root) a symlinked file is refused. Missing
/// directories are created. Close with `Target.close`.
pub fn openConfig(arena: std.mem.Allocator, path: []const u8, f: *safefile.Fail) safefile.Error!safefile.Target {
    return safefile.open(arena, path, true, f);
}

/// Write `data` to `path` atomically through a pinned parent (see
/// safefile.Target.write). Does not lock; `config set` holds the lock
/// across read, validate and write.
pub fn writeAtomic(io: std.Io, arena: std.mem.Allocator, path: []const u8, data: []const u8) safefile.Error!void {
    _ = io;
    var f: safefile.Fail = .{};
    var tg = try openConfig(arena, path, &f);
    defer tg.close();
    return tg.write(arena, data, &f);
}

/// Commented default file written by `config init`. A test keeps it equal to
/// the built-in defaults.
pub const default_template =
    \\# pelican.toml: Pelican Core configuration.
    \\# Every key is optional; the values below are the built-in defaults.
    \\# Sizes: B, KiB/MiB/GiB/TiB (or K/M/G/T), KB/MB/GB/TB. Durations: ms, s, m, h.
    \\#   K/M/G/T and KiB/MiB/GiB/TiB are binary: x1024, x1024^2, x1024^3, x1024^4.
    \\#   KB/MB/GB/TB are decimal: x1000, x1000^2, x1000^3, x1000^4.
    \\#   So "512M" = "512MiB" = 536870912 bytes, but "512MB" = 512000000 bytes.
    \\# Rates: bps, Kbps, Mbps, Gbps.
    \\# Change values with `pelican config set key=value [key=value ...]`: it checks the
    \\# whole result, writes the file, and reloads the daemon (--no-reload to skip).
    \\# After editing by hand run `pelican config reload`. Both say which settings did not
    \\# take effect live and why (some need a daemon restart); `pelican status` shows them.
    \\
    \\[host]
    \\# The share of this machine Pelican may use. It never assumes it owns the host.
    \\memory = "6GiB"            # aggregate memory limit of the pelican cgroup
    \\cpu = 3.0                  # CPUs (fractions allowed)
    \\storage = "60GiB"          # disk for instances: spawn/resume refused once their measured total reaches it
    \\swap = "2GiB"
    \\pids_max = 0               # cgroup pids.max of the whole tree; 0 = no host-wide cap
    \\network_bandwidth = "100Mbps"   # per-instance egress proxy cap, each direction; 0 = unlimited
    \\
    \\[runtime]
    \\max_instances = 1000       # persistent instances, active or not
    \\max_active_instances = 64  # running at once; must be <= max_instances
    \\max_pending_events = 100000
    \\data_dir = ""              # empty = platform default; --data-dir and PELICAN_DATA_DIR win; restart to apply
    \\
    \\[instance]
    \\# Per-instance limits. Need memory_min <= memory_default <= memory_max <= host.memory.
    \\memory_default = "1GiB"
    \\memory_min = "32MiB"
    \\memory_max = "4GiB"
    \\memory_elastic = true
    \\cpu_weight = 100           # cgroup cpu.weight, 1..10000
    \\storage_max = "5GiB"        # workspace+upper per instance: prjquota if the data fs has it, else scan + freeze
    \\inodes_max = 1000000       # files+dirs per instance under the same quota; 0 = no limit
    \\pids_max = 4096            # cgroup pids.max: caps a fork bomb per instance
    \\swap_max = "0"             # cgroup memory.swap.max; "0" = no swap, OOM-kill instead
    \\profile = ""               # default [profiles.<name>] for spawn; "" = the values above
    \\lifecycle = ""             # default lifecycle policy for spawn; "" = persistent (v0.2)
    \\
    \\[scheduler]
    \\policy = "fair-share"
    \\memory_high_watermark = 0.85   # need 0 < low < high < 1
    \\memory_low_watermark = 0.65
    \\# Defaults below suit one VPS with about 20 active agents.
    \\preemption = false         # true lets a starved request stop running work
    \\cross_owner_preemption = false   # true lets preemption stop another user's instance
    \\hard_limit_mode = "overcommit"  # or "strict": sum of hard caps always fits the host
    \\cooldown = "10s"           # no limit cut / eviction this soon after a change
    \\lend_reserve = 0.1         # share of memory never lent out, 0 <= x < 1
    \\backfill_window = "1m"     # small requests may pass a blocked one this long
    \\head_timeout = "3m"        # then a blocked request preempts or fails; "0s" = never
    \\resume_backoff = "30s"     # an evicted instance waits this long to resume (doubles)
    \\calm_ticks = 3             # calm samples that waive the resume backoff
    \\# policy: "fair-share" (default) | "priority" (profile priority, highest first)
    \\# | "deadline" (turn deadline_ms, earliest first) | "bin-packing" (largest
    \\# that fits first) | "reserved" (the [scheduler.reserved.<name>] floors below)
    \\# | "external" (an operator process proposes orders and weights; Pelican
    \\# clamps them and falls back to fair-share on timeout or garbage).
    \\# [scheduler.external]
    \\# socket = "/run/pelican-sched.sock"   # JSON lines over a unix socket
    \\# timeout = "200ms"                     # 10ms..2s; then fair-share this tick
    \\# [scheduler.reserved.team-a]
    \\# owner = 1001                          # a uid, or profile = "<name>"
    \\# memory = "1GiB"                       # guaranteed, never lent to others
    \\# cpu_weight = 400                      # least split/CPU weight
    \\
    \\[hibernation]
    \\enabled = true
    \\idle_timeout = "5m"         # no CPU or IO activity this long -> hibernate
    \\hibernate_on_await = true
    \\compression = "lz4"        # "lz4" or "none"
    \\lazy_restore = true
    \\suspend_enabled = false    # freeze idle instances in memory before hibernating
    \\
    \\[gc]
    \\enabled = true                       # periodic disk GC of agent session transcripts (pelican gc runs it now)
    \\transcript_keep_days = 30            # transcripts of no live session older than this are deleted
    \\transcript_max_bytes_per_instance = "256MiB"   # over this, the oldest non-live transcripts go first
    \\closed_session_keep_days = 7         # transcripts of a closed session are deleted after this many days
    \\interval = "1h"                      # how often the periodic run starts
    \\
    \\[security]
    \\network = "deny"           # "deny", "allow" (via the egress proxy) or "host" (legacy: NOT isolated)
    \\egress_allow = []          # network = "allow": hosts the proxy may reach; [] = any public host
    \\                           # e.g. ["api.anthropic.com", "*.openai.com", "github.com"]
    \\egress_max_connections = 512   # proxied connections open at once, all instances
    \\privileged = false
    \\allow_host_exec = false    # true runs exec on the host when no isolation is available
    \\sandbox_user = "pelican-sandbox"   # account sandboxed commands run as (root mode)
    \\uid_range = ""             # root, full rung: "<start>:<count>" host ids, one per instance
    \\                           # ("" = the pelican entry in /etc/subuid and /etc/subgid;
    \\                           # the root installer adds one and sets this)
    \\# socket_group = "pelican"   # opt-in: this group may use the daemon socket
    \\#                            # (default: only root and the daemon's own user)
    \\
    \\[agents]
    \\# Claude Code / Codex as per-turn agents (`pelican spawn <n> --agent claude`, `pelican turn`).
    \\claude = ""                # claude binary; "" = found in the daemon's PATH (symlinks resolved)
    \\codex = ""                 # native codex binary; "" = PATH (an npm wrapper is resolved)
    \\claude_base_url = ""       # API base URL override (trusted: the API key is sent there)
    \\codex_base_url = ""
    \\# API keys: files owned by the daemon user, mode 0600, read at each turn.
    \\creds.claude_api_key_file = ""
    \\creds.openai_api_key_file = ""
    \\creds.claude_oauth_token_file = ""   # instead of the API key (CLAUDE_CODE_OAUTH_TOKEN form)
    \\creds.codex_auth_json_file = ""      # ChatGPT login: the instance CAN read it (no gateway); off by default
    \\# Credential gateway: the keys above never enter an instance. Each turn's CLI gets a
    \\# per-instance placeholder token and talks to 127.0.0.1:3129 in its own netns; the
    \\# daemon swaps in the real key and forwards over TLS to these upstreams.
    \\gateway.anthropic_upstream = ""    # "" = claude_base_url, else https://api.anthropic.com
    \\gateway.openai_upstream = ""       # "" = codex_base_url, else https://api.openai.com/v1
    \\gateway.extra_paths = []          # more calls to forward, e.g. "POST /anthropic/v1/messages/batches"; others get 403
    \\gateway.max_request_body = "8MiB"    # an OpenAI body under max_tokens_per_day is buffered (to send its new Content-Length); larger: 413
    \\max_tokens_per_day = 0             # per instance, counted at the gateway; 0 = no budget
    \\hooks_file = ""                    # Claude Code hooks JSON for every agent instance (codex reads the same schema)
    \\# MCP servers every agent instance gets (a spawn's --mcp <name>=... wins). Example:
    \\# [agents.mcp.docs]
    \\# command = "python3"                # stdio: runs inside the instance, cwd = the workspace
    \\# args = ["tools/mcp_docs.py"]
    \\# env = ["DOCS_DIR=/workspace/docs"]
    \\# [agents.mcp.github]
    \\# url = "https://api.githubcopilot.com/mcp/"   # remote: needs network = "allow" + egress_allow
    \\# headers = ["Authorization: Bearer <token>"]
    \\
    \\[governor]
    \\# Agent turn admission: only K turns run at once, the rest queue (fair across instances).
    \\max_live_turns = 0         # 0 = auto: min(memory / per-turn memory, CPUs x turn time / CPU-s per turn), learned
    \\turn_memory_estimate = "0"  # per-turn memory; "0" = per agent (claude 160MiB, codex 72MiB)
    \\cpu_pressure_max = 40.0    # cpu.pressure full avg10 (%) of the pelican cgroup that holds the queue; 0 = off
    \\memory_pressure_max = 20.0 # memory.pressure full avg10 (%) that holds the queue; 0 = off
    \\max_queued_turns = 10000   # past it `turn` is refused (limit_reached)
    \\queue_timeout = "10m"      # a turn queued this long fails (timeout); "0s" = never
    \\# Park ladder for instances with a live program (dev server, interactive session).
    \\park_after = "0s"          # idle this long -> frozen (cgroup.freeze); "0s" = off; < hibernation.idle_timeout
    \\reclaim_after = "0s"       # idle this long -> memory pushed to swap while frozen; "0s" = never
    \\                           # (needs host swap and instance.swap_max > 0)
    \\prefetch = true            # on wake, read swapped memory back before thaw (much faster wake)
    \\no_park = []               # instances never parked: names, or "prefix*"
    \\
    \\[metrics]
    \\# Prometheus text endpoint (GET /metrics): keep it on loopback. Read at daemon start.
    \\listen = ""                # "" = off; e.g. "127.0.0.1:9464"
    \\token_file = ""            # absolute path, 0600 file with a bearer token; "" = no auth
    \\per_instance = false       # instance/owner series; over HTTP only with token_file
    \\host_totals_for_owners = true # false: non-admin `metrics`/`top` callers see only their own totals
    \\
    \\[storage]
    \\# Where checkpoint exports and offloaded workspaces go (not the live workspace). Read at daemon start.
    \\backend = "local"          # local (<data_dir>/store) | s3
    \\offload_after = "0s"       # evicted this long -> workspace archived to the backend, local copy freed; "0s" = never
    \\max_transfers = 4         # storage transfers at once, daemon-wide (offload, resume download, checkpoint export/import); one more is refused (busy)
    \\max_transfers_per_owner = 2 # the same per instance owner; admins are exempt
    \\# [storage.s3]
    \\# endpoint = "https://s3.eu-central-1.amazonaws.com"   # any S3-compatible endpoint (MinIO, R2, ...)
    \\# bucket = "pelican"
    \\# region = "eu-central-1"
    \\# prefix = "host-a/"
    \\# credentials = "s3-main"     # a [secrets.<name>] with kind = "aws-keys" ("<key id>:<secret key>")
    \\# credentials_file = ""       # or an AWS shared-credentials file (0600)
    \\# path_style = false          # true for MinIO-style https://endpoint/bucket/key
    \\# part_size = "64MiB"         # multipart upload above this size
    \\
    \\[isolation]
    \\# How instance processes are isolated. Read at daemon start; `pelican doctor` shows the backend and its caps.
    \\backend = "namespaces"     # namespaces (built-in rungs) | "extension:<name>" (docs/EXTENSIONS.md, capability isolation)
    \\
    \\[api]
    \\# Orchestration API: the v1 protocol over HTTP (docs/PROTOCOL.md "HTTP API"). Read at daemon start.
    \\listen = ""                # "" = off; "127.0.0.1:7070", "[::1]:7070" or "unix:/run/pelican/api.sock"
    \\                           # (loopback or unix only: put a TLS-terminating proxy in front)
    \\tokens_file = "/etc/pelican/api-tokens" # lines "<sha256 hex of token> <uid> [admin]"; 0600, daemon-owned; re-read on SIGHUP
    \\max_connections = 64      # API connections open at once
    \\
    \\[limits]
    \\# Protocol limits are operator ceilings: a client asks per connection (hello.limits)
    \\# and gets min(asked, ceiling). The defaults are the v0.2 values.
    \\max_connections = 4096     # daemon connections open at once
    \\max_execs_per_connection = 16   # ceiling of running execs/turns per connection
    \\idle_connection = "1m"     # a silent connection with nothing streaming is closed
    \\max_prompt = "124KiB"       # inline turn prompt (one argv element); larger ones by upload
    \\max_prompt_upload = "8MiB"  # a prompt sent by upload (given to the agent on stdin)
    \\max_queued_prompts = "64MiB"   # prompt bytes held for queued turns and prompt uploads
    \\max_raw_write = "16MiB"     # one-shot `write`; larger files by streaming upload
    \\max_upload = "4GiB"         # one streamed upload (upload.begin size)
    \\max_uploads = 8            # uploads open at once per connection
    \\upload_resume = "10m"      # an interrupted upload is kept this long for a resume
    \\turn_timeout = "10m"       # default turn timeout; a turn running longer is killed (its whole process tree)
    \\                           # (agents.turn_timeout is a deprecated alias: `pelican migrate --config` moves it here)
    \\max_turn_timeout = "6h"    # ceiling for a turn's --timeout
    \\on_disconnect = "cancel"   # "cancel" kills a dropped client's execs; "detach" keeps them (proc.attach)
    \\proc_ring = "1MiB"          # output kept per durable process for re-attach (max 16MiB)
    \\max_durable_procs = 32     # durable processes (exec --detach) per instance
    \\auto_wake = false          # true: a turn or exec on a hibernated instance resumes it first
    \\
    \\# Actions run a command in an instance when an event arrives. Example:
    \\# [actions.review]
    \\# on = "github.pull_request.opened"
    \\# instance = "review-agent"
    \\# command = ["agent", "review"]
    \\# hibernate_after = true
    \\# memory_max = "3GiB"      # optional, overrides instance.memory_max
    \\# cpu_weight = 200         # optional, overrides instance.cpu_weight
    \\# allow_unsafe_operands = false   # true: allow ${...} operands without a "--" before them
    \\
    \\# Harness adapters: any executable as an agent (`pelican spawn <n> --agent <name>`).
    \\# claude and codex are built in; [agents.claude] command = "..." is the same as
    \\# agents.claude = "..." above (keep one). Example:
    \\# [agents.aider]
    \\# command = "/opt/aider/bin/aider"   # absolute, or a name in the daemon's PATH
    \\# args = ["--yes-always", "--message-file", "{prompt_file}"]
    \\# resume_args = []           # turns that resume a session; empty = args
    \\# env = ["AIDER_ANALYTICS=false"]
    \\# protocol = "text"          # pelican-jsonl (default) | text (each stdout line is text)
    \\# session = "per-turn"       # per-turn (persistent needs the process manager, not yet)
    \\# prompt = "file"            # argv ({prompt}) | stdin | file ({prompt_file})
    \\# session_id = "none"        # event (a pelican-jsonl session line) | none
    \\# result = "exit-code"       # event (a pelican-jsonl result line) | exit-code (0 = ok)
    \\# max_line = "256KiB"        # longest stdout line kept
    \\# Placeholders: {prompt} {prompt_file} {session} {model} {workspace} {home};
    \\# a token whose {session} or {model} is unset is dropped. No shell.
    \\# provider = "openrouter"   # a [providers.*] table: the agent gets a placeholder
    \\# key_env = "OPENAI_API_KEY" #   token in key_env and http://127.0.0.1:<port>/p/<provider>
    \\# base_url_env = "OPENAI_API_BASE" # in base_url_env; the real key stays in the daemon
    \\
    \\# Providers and secrets (the credential gateway; values never enter an instance).
    \\# [secrets.or-key]
    \\# file = "/etc/pelican/secrets/openrouter"   # 0600, owned by the daemon user; or from_env = "VAR"
    \\# grant = ["*"]              # * | owner:<uid> | project:<p> | instance:<id> | agent:<adapter> (narrows only)
    \\# [providers.openrouter]
    \\# preset = "openrouter"      # openrouter | gemini | glm | local (defaults below)
    \\# secret = "or-key"
    \\# upstream = ""              # preset's; local: http://<IP>:<port>/v1 (an IP you write down)
    \\# auth = ""                  # bearer | x-api-key | header:<Name> | query:<param> | none
    \\# calls = ""                 # anthropic | openai | openai-chat | any; extra_calls = ["POST /x"]
    \\# output_field = ""          # the body's output cap ("none" = none); output_insert = "true"
    \\# models = []                # allowed "model" values (empty = any)
    \\# headers = []               # non-secret extra headers, "Name: value"
    \\# grant = ["*"]
    \\# budget_tokens_per_day = 0  # provider-wide; also budget_requests_per_day,
    \\#                            # project_/instance_tokens_per_day, project_/instance_requests_per_day
    \\# allow_private = false      # https upstream on a loopback/private address
    \\# [projects.web]             # `spawn --project web`: listed owners only; project:web grants match it
    \\# owners = ["1000", "alice"] # uids or user names
    \\# [secrets.github]           # git over HTTPS: the instance's git is rewritten to the gateway
    \\# kind = "git-token"         # api-key (default) | git-token | header
    \\# file = "/etc/pelican/secrets/github"
    \\# hosts = ["github.com"]
    \\# grant = ["project:web"]
    \\
    \\# Resource profiles (`pelican spawn <n> --profile <name>`; [instance] profile is
    \\# the default). A key left out takes the [instance] value; every value is
    \\# clamped to the [instance] maxima (memory_max, storage_max, pids_max, swap_max),
    \\# raised to instance.memory_min, and cpu_max to host.cpu. Unknown keys are refused.
    \\# `config reload` applies a changed profile to running instances (memory, cpu,
    \\# pids, swap, storage and hibernate live; lifecycle and network at the next launch).
    \\# [profiles.small]
    \\# memory_min = "64MiB"       # guaranteed floor (the governor's memory_min)
    \\# memory_max = "512MiB"      # memory size; --memory may ask within min..max
    \\# storage_max = "2GiB"
    \\# cpu_weight = 50
    \\# cpu_max = 1.0              # cgroup cpu.max in CPUs; 0 = none
    \\# pids_max = 512
    \\# swap_max = "0"
    \\# hibernate = true           # false = never evicted or parked by the governor
    \\# lifecycle = "reactive"     # a [lifecycle.<name>] or a built-in mode name
    \\# network = "dev"            # a [networks.<name>] (below)
    \\
    \\# Networks (dx-net). Named policies for `spawn --network <name>` or a profile's
    \\# `network`; [instance.network] (same keys) replaces [security] network /
    \\# egress_allow as the default. Everything is a userspace relay into the
    \\# instance's own net namespace; the host namespace is never offered.
    \\# [networks.dev]
    \\# mode = "isolated"          # isolated | deny (host: only [instance.network])
    \\# outbound = "allowlist"     # public | allowlist | none (the CONNECT proxy)
    \\# allow = ["github.com", "*.npmjs.org"]
    \\# ports = [443, 80]          # CONNECT destination ports (default [443]; [] = none)
    \\# forward = ["db.internal:5432"]   # TCP endpoints relayed into the instance
    \\# unix_sockets = false       # AF_UNIX inside (full rung only; else refused). Needs
    \\#                            # sealed images (minimal/agent, no host binds): the host
    \\#                            # image and host bind sources are refused
    \\# project = false            # same-owner members reach each other by name
    \\# expose = [8000]            # ports members offer their project peers
    \\# owners = [1000]            # uids allowed to pick it at spawn (default: anyone
    \\#                            # allowed to spawn). "default" names the default policy
    \\# [instance.ports]           # `pelican port <instance> <port>`
    \\# bind = "127.0.0.1"         # where token-authenticated listeners bind
    \\# max = 8                    # forwards per instance
    \\# enabled = true
    \\# insecure_bind = false      # true: allow a non-loopback bind (cleartext token)
    \\# [network]                  # caps over all instances
    \\# max_forwards = 256
    \\# max_project_links = 1024
    \\# max_relay_connections = 512
    \\# max_relay_connections_per_owner = 128
    \\# max_relay_handshakes = 64  # unauthenticated port-forward clients, apart
    \\# relay_handshake_timeout_ms = 3000
    \\# relay_idle_timeout_s = 300
    \\# relay_dials_per_second = 20   # per instance namespace
    \\
    \\# Lifecycle policies (`pelican spawn <n> --lifecycle <name>`; else the profile's
    \\# lifecycle, else [instance] lifecycle; none = persistent, the v0.2 behaviour).
    \\# The mode names ephemeral, persistent, reactive, resident, scheduled and manual
    \\# are built-in policies; a table of the same name overrides one. Unknown keys
    \\# and unknown names are refused.
    \\#   ephemeral   destroyed when its program exits (or its first turn ends), at
    \\#               idle_timeout, or at max_lifetime (keep_workspace: hibernated)
    \\#   persistent  idle -> park -> hibernate after idle_timeout; pressure evicts
    \\#   reactive    never parked; hibernated after idle_timeout; a turn or exec
    \\#               resumes it (auto_resume, default true)
    \\#   resident    never parked, never evicted (counts in the non-evictable floor)
    \\#   scheduled   wakes on `schedule`, runs its program, hibernates when it exits
    \\#   manual      never hibernated by idle, never auto-resumed (`pelican resume`)
    \\# [lifecycle.nightly]
    \\# mode = "scheduled"
    \\# schedule = "0 3 * * *"     # 5-field cron (UTC) or "@every 10m"
    \\# idle_timeout = "5m"        # default hibernation.idle_timeout
    \\# auto_resume = true         # default: reactive true, manual false, else limits.auto_wake
    \\# eviction = "graceful"      # graceful (SIGTERM, wait grace, kill) | immediate
    \\# grace = "10s"
    \\# max_lifetime = "1h"        # ephemeral only
    \\# keep_workspace = false     # ephemeral only: hibernate instead of destroy
    \\
;

// ------------------------------------------------------------ commands

const Args = struct {
    config: ?[]const u8 = null,
    force: bool = false,
    no_reload: bool = false,
    pos: []const []const u8 = &.{},
};

fn parseArgs(arena: std.mem.Allocator, args: []const []const u8, err: *std.Io.Writer, cmd: []const u8) !?Args {
    var out: Args = .{};
    var pos: std.ArrayList([]const u8) = .empty;
    var i: usize = 0;
    while (i < args.len) : (i += 1) {
        const a = args[i];
        if (std.mem.eql(u8, a, "--config")) {
            i += 1;
            if (i == args.len) {
                try err.print("pelican: config {s}: --config needs a path\n", .{cmd});
                return null;
            }
            out.config = args[i];
        } else if (std.mem.startsWith(u8, a, "--config=")) {
            out.config = a["--config=".len..];
        } else if (std.mem.eql(u8, a, "--force")) {
            out.force = true;
        } else if (std.mem.eql(u8, a, "--no-reload") and std.mem.eql(u8, cmd, "set")) {
            out.no_reload = true;
        } else if (std.mem.eql(u8, a, "--")) {
            try pos.appendSlice(arena, args[i + 1 ..]);
            break;
        } else try pos.append(arena, a);
    }
    if (out.config) |c| if (c.len == 0) {
        try err.print("pelican: config {s}: --config needs a path\n", .{cmd});
        return null;
    };
    out.pos = pos.items;
    return out;
}

fn printWarnings(err: *std.Io.Writer, path: []const u8, d: Diag) !void {
    for (d.warnings) |w| try err.print("pelican: warning: {s}:{s}\n", .{ path, w });
}

/// Env vars that mark a root process started for another user (sudo,
/// doas, pkexec). Such a caller may be narrowly delegated `config set`; it
/// must not steer the write elsewhere with PELICAN_CONFIG(_DIR).
const elevation_vars = [_][]const u8{ "SUDO_UID", "SUDO_USER", "DOAS_USER", "PKEXEC_UID" };

/// True when an elevated write must ignore the config env overrides: euid
/// 0, started via sudo/doas/pkexec, and an override is set.
pub fn elevatedEnvIgnored(env: *const std.process.Environ.Map, euid: u32) bool {
    if (euid != 0) return false;
    const elevated = for (elevation_vars) |v| {
        if (env.get(v) != null) break true;
    } else false;
    if (!elevated) return false;
    for ([_][]const u8{ "PELICAN_CONFIG_DIR", "PELICAN_CONFIG" }) |v| {
        if (env.get(v)) |x| if (x.len > 0) return true;
    }
    return false;
}

/// The root config path, ignoring PELICAN_CONFIG(_DIR).
pub const root_config_path = "/etc/pelican/" ++ file_name;

/// Path for a write (set/init): like `pathOrFail`, but an elevated caller's
/// env overrides are ignored with a note (--config still applies).
fn writePathOrFail(ctx: *Ctx, arena: std.mem.Allocator, a: Args, cmd: []const u8) !?[]const u8 {
    if (a.config == null and elevatedEnvIgnored(ctx.env, std.os.linux.geteuid())) {
        try ctx.err.print("pelican: config {s}: note: running elevated (sudo/doas/pkexec): ignoring PELICAN_CONFIG_DIR/PELICAN_CONFIG; writing {s} (use --config PATH to choose)\n", .{ cmd, root_config_path });
        return root_config_path;
    }
    return pathOrFail(ctx, arena, a, cmd);
}

/// `init --force` replaces only a file named pelican.toml that loads as a
/// trusted config file (or a missing one).
fn forceReplaceRefusal(arena: std.mem.Allocator, io: std.Io, path: []const u8) ?[]const u8 {
    if (!std.mem.eql(u8, std.fs.path.basename(path), file_name))
        return "--force only replaces a file named " ++ file_name;
    var d: Diag = .{};
    _ = loadFile(arena, io, path, &d) catch |e| switch (e) {
        error.UntrustedConfig => return "the existing file is not trusted (owner, mode or a symlink on its path); remove it by hand",
        else => {},
    };
    return null;
}

/// Usage line from the shared help table (`pelican help config <sub>`).
fn usageOf(comptime sub: []const u8) []const u8 {
    const c = cli_help.find(&.{ "config", sub }) orelse return "pelican help config";
    return c.usage;
}

fn pathOrFail(ctx: *Ctx, arena: std.mem.Allocator, a: Args, cmd: []const u8) !?[]const u8 {
    return resolvePath(arena, ctx.env, a.config) catch |e| switch (e) {
        error.NoHome => {
            try ctx.err.print("pelican: config {s}: cannot find the config dir: set HOME or XDG_CONFIG_HOME, or pass --config PATH\n", .{cmd});
            return null;
        },
        else => e,
    };
}

/// `pelican config get [--config PATH] [<key>]`: one value, or the whole
/// effective config as TOML when no key is given.
pub fn cmdGet(ctx: *Ctx, args: []const []const u8) anyerror!u8 {
    var arena_state = std.heap.ArenaAllocator.init(ctx.gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const a = try parseArgs(arena, args, ctx.err, "get") orelse return exit.usage;
    if (a.pos.len > 1) {
        try ctx.err.print("usage: pelican {s}\n", .{usageOf("get")});
        return exit.usage;
    }
    const path = try pathOrFail(ctx, arena, a, "get") orelse return exit.failure;
    var d: Diag = .{};
    const cfg = loadFile(arena, ctx.io, path, &d) catch |e| switch (e) {
        error.InvalidConfig, error.UntrustedConfig => {
            try printWarnings(ctx.err, path, d);
            try ctx.err.writeAll("pelican: config: ");
            try d.print(ctx.err, path);
            return exit.failure;
        },
        else => return e,
    };
    try printWarnings(ctx.err, path, d);
    if (a.pos.len == 0) {
        try writeToml(&cfg, ctx.out);
        return exit.ok;
    }
    getKey(&cfg, a.pos[0], ctx.out) catch |e| switch (e) {
        error.UnknownKey => {
            try ctx.err.print("pelican: config get: unknown key '{s}'\n", .{a.pos[0]});
            return exit.failure;
        },
        else => return e,
    };
    try ctx.out.writeByte('\n');
    return exit.ok;
}

/// `pelican config set [--config PATH] [--no-reload] key=value [key=value ...]`
/// (or the older `<key> <value>`): applies every pair, validates the whole
/// result, rewrites only those values in pelican.toml, atomically, keeping
/// comments. No reload: `cmdSetWith` adds it.
pub fn cmdSet(ctx: *Ctx, args: []const []const u8) anyerror!u8 {
    return cmdSetWith(ctx, args, null);
}

pub const ReloadFn = *const fn (*Ctx, []const []const u8) anyerror!u8;

/// `cmdSet`, then `reload` (the daemon's config.reload) unless --no-reload
/// was given or --config names another file than the one the daemon
/// reads. The exit code is the reload's when it ran.
pub fn cmdSetWith(ctx: *Ctx, args: []const []const u8, reload: ?ReloadFn) anyerror!u8 {
    var arena_state = std.heap.ArenaAllocator.init(ctx.gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const a = try parseArgs(arena, args, ctx.err, "set") orelse return exit.usage;
    const pairs = try parsePairs(arena, a.pos) orelse {
        try ctx.err.print("usage: pelican {s}\n", .{usageOf("set")});
        return exit.usage;
    };
    const path = try writePathOrFail(ctx, arena, a, "set") orelse return exit.failure;
    {
        var f: safefile.Fail = .{};
        var tg = openConfig(arena, path, &f) catch |e| return fileFail(ctx, "set", path, e, f);
        defer tg.close();
        // Read under the lock so a concurrent set's write is seen, not lost.
        tg.lock(arena, safefile.lock_timeout_ms, &f) catch |e| return fileFail(ctx, "set", path, e, f);
        const text: []const u8 = (tg.read(arena, max_file_bytes, &f) catch |e| return fileFail(ctx, "set", path, e, f)) orelse "";

        var d: Diag = .{};
        const r = setTexts(arena, text, pairs, &d) catch |e| switch (e) {
            error.InvalidConfig, error.UnknownKey => {
                try ctx.err.writeAll("pelican: config set: ");
                try d.print(ctx.err, path);
                try ctx.err.writeAll("pelican: config set: nothing changed\n");
                return exit.failure;
            },
            else => return e,
        };
        try printWarnings(ctx.err, path, d);
        tg.write(arena, r, &f) catch |e| return fileFail(ctx, "set", path, e, f);
    }
    const run = reload orelse return exit.ok;
    if (a.no_reload) {
        try ctx.err.print("pelican: config set: saved {s}; not reloaded (--no-reload): run `pelican config reload` to apply it\n", .{path});
        return exit.ok;
    }
    // The reload asks the daemon which file it reads and reloads only
    // when that is `path`.
    return run(ctx, &.{path});
}

/// Report a safefile error. "written but not durable" is its own case: the
/// new file is in place, only the directory fsync failed.
fn fileFail(ctx: *Ctx, cmd: []const u8, path: []const u8, e: safefile.Error, f: safefile.Fail) !u8 {
    if (e == error.OutOfMemory) return e;
    if (f.msg.len > 0)
        try ctx.err.print("pelican: config {s}: {s}\n", .{ cmd, f.msg })
    else
        try ctx.err.print("pelican: config {s}: {s}: {s}\n", .{ cmd, path, @errorName(e) });
    return exit.failure;
}

/// One `key=value` of `config set`.
pub const Pair = struct { key: []const u8, value: []const u8 };

/// Pure core of `config set`: the new file text with `key` set to `value`.
/// Fails without changes if the current text or the result is invalid.
pub fn setText(arena: std.mem.Allocator, text: []const u8, key: []const u8, value: []const u8, d: *Diag) Error![]const u8 {
    return setTexts(arena, text, &.{.{ .key = key, .value = value }}, d);
}

/// Several keys at once. Every pair is applied to the in-memory config
/// first and only the final config is validated, so related keys (say
/// host.memory, instance.memory_max and instance.memory_default going down
/// together) need no particular order: the intermediate states, which a
/// one-key-at-a-time edit would have to keep valid, never exist. The text
/// edits follow, one per key; a key named twice is refused.
pub fn setTexts(arena: std.mem.Allocator, text: []const u8, pairs: []const Pair, d: *Diag) Error![]const u8 {
    var td: toml.Diag = .{};
    const doc = toml.parse(arena, text, &td) catch |e| {
        if (e == error.InvalidConfig) d.* = .{ .line = td.line, .col = td.col, .msg = try std.fmt.allocPrint(arena, "current file is invalid: {s}", .{td.msg}) };
        return e;
    };
    var cfg = try fromDoc(arena, doc, d);
    d.warnings = &.{};
    for (pairs, 0..) |p, i| {
        for (pairs[0..i]) |q| if (std.mem.eql(u8, p.key, q.key)) {
            d.* = .{ .msg = try std.fmt.allocPrint(arena, "{s} is given twice", .{p.key}) };
            return error.InvalidConfig;
        };
        try setKeyDiag(arena, &cfg, p.key, p.value, d);
    }
    validate(arena, &cfg, d) catch |e| {
        if (e == error.InvalidConfig and pairs.len == 1 and d.msg.len > 0)
            d.msg = try std.fmt.allocPrint(arena, "{s} (keys that depend on each other can be set in one command: pelican config set {s}={s} <other.key>=<value>)", .{ d.msg, pairs[0].key, pairs[0].value });
        return e;
    };
    var out: []const u8 = text;
    for (pairs) |p| {
        const cur = if (out.ptr == text.ptr) doc else toml.parse(arena, out, &td) catch {
            d.* = .{ .msg = try std.fmt.allocPrint(arena, "internal error: intermediate file does not parse: {s}", .{td.msg}) };
            return error.InvalidConfig;
        };
        const lit = try literalKey(arena, &cfg, p.key);
        // d5-migrate: `agents.claude` written as [agents.claude] command
        // (the migrated form) is set there, not as a clashing scalar.
        const at = if ((std.mem.eql(u8, p.key, "agents.claude") or std.mem.eql(u8, p.key, "agents.codex")) and cur.tableKind(p.key) != null)
            try std.fmt.allocPrint(arena, "{s}.command", .{p.key})
        else
            p.key;
        out = edit.setValue(arena, out, cur, at, lit) catch |e| switch (e) {
            error.OutOfMemory => return error.OutOfMemory,
            error.InlineTable => {
                d.* = .{ .msg = try std.fmt.allocPrint(arena, "cannot add '{s}': its table is an inline table ({{ ... }}) in the file; edit that line by hand", .{p.key}) };
                return error.InvalidConfig;
            },
        };
    }
    if (out.len > max_file_bytes) {
        d.* = .{ .msg = try std.fmt.allocPrint(arena, "refusing to write {d} bytes: config files are limited to 1 MiB ({d} bytes)", .{ out.len, max_file_bytes }) };
        return error.InvalidConfig;
    }
    // Re-parse what we will write: it must give exactly the new config.
    var d2: Diag = .{};
    const check = parseDiag(arena, out, &d2) catch {
        d.msg = try std.fmt.allocPrint(arena, "internal error: rewritten file does not parse: {s}", .{d2.msg});
        return error.InvalidConfig;
    };
    if (!deepEql(check, cfg)) {
        d.msg = "internal error: rewritten file does not match the requested change";
        return error.InvalidConfig;
    }
    d.warnings = d2.warnings;
    return out;
}

/// `config set` arguments: `key=value ...`, or the older `key value`.
/// null = not a valid form.
pub fn parsePairs(arena: std.mem.Allocator, pos: []const []const u8) error{OutOfMemory}!?[]const Pair {
    if (pos.len == 0) return null;
    if (pos.len == 2 and std.mem.indexOfScalar(u8, pos[0], '=') == null) {
        const one = try arena.alloc(Pair, 1);
        one[0] = .{ .key = pos[0], .value = pos[1] };
        return one;
    }
    const out = try arena.alloc(Pair, pos.len);
    for (pos, out) |arg, *p| {
        const eq = std.mem.indexOfScalar(u8, arg, '=') orelse return null;
        if (eq == 0) return null;
        p.* = .{ .key = arg[0..eq], .value = arg[eq + 1 ..] };
    }
    return out;
}

/// `pelican config init [--config PATH] [--force]`: write the commented
/// default file. Refuses to overwrite an existing file without --force.
/// Needs a route in main.zig (see report).
pub fn cmdInit(ctx: *Ctx, args: []const []const u8) anyerror!u8 {
    var arena_state = std.heap.ArenaAllocator.init(ctx.gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const a = try parseArgs(arena, args, ctx.err, "init") orelse return exit.usage;
    if (a.pos.len != 0) {
        try ctx.err.print("usage: pelican {s}\n", .{usageOf("init")});
        return exit.usage;
    }
    const path = try writePathOrFail(ctx, arena, a, "init") orelse return exit.failure;
    var f: safefile.Fail = .{};
    var tg = openConfig(arena, path, &f) catch |e| return fileFail(ctx, "init", path, e, f);
    defer tg.close();
    tg.lock(arena, safefile.lock_timeout_ms, &f) catch |e| return fileFail(ctx, "init", path, e, f);
    if (!a.force and tg.exists()) {
        try ctx.err.print("pelican: config init: {s} already exists (use --force to overwrite)\n", .{path});
        return exit.failure;
    }
    if (a.force and tg.exists()) if (forceReplaceRefusal(arena, ctx.io, path)) |why| {
        try ctx.err.print("pelican: config init: refusing to replace {s}: {s}\n", .{ path, why });
        return exit.failure;
    };
    tg.write(arena, default_template, &f) catch |e| return fileFail(ctx, "init", path, e, f);
    try ctx.out.print("{s}\n", .{path});
    return exit.ok;
}

test {
    std.testing.refAllDecls(@This());
    _ = @import("tests.zig");
}
