# ADR 0002: Programmable runtime (instances as environments, adapters, networking)

- Status: accepted (design gate for v0.3–v0.5; card dx-adr)
- Date: 2026-12-01
- Supersedes: nothing. Refines [ADR 0001](0001-agent-density.md): per-turn exec stays the default
  for agent sessions; nothing here may raise the idle cost of a per-turn agent instance above 0
  processes.
- Base: main @ e41d690 (v0.2.0-alpha.1), plus the branches agent/d5-fork-r1
  (checkpoint/restore/fork) and agent/d5-mcp-r1 (MCP/hooks), which merge in v0.4
  (nx-integrate). Config shown here is the decided syntax; none of it exists yet unless marked
  "(v0.2)".

## Context

v0.2 is an AI-agent runtime: an instance is either a program instance (`spawn --argv`) or an agent
instance (`spawn --agent claude|codex`), never both; `exec` is refused on agent instances; one turn
per instance; claude and codex are hard-coded (`agents.Kind` enum, `gateway.Provider` enum); limits
are constants (128 connections, 124 KiB prompt, 16 MiB raw write, 16 execs per connection, 10 min
turn timeout); disconnect cancels; hibernation is the only way an instance's memory is freed.

The user's direction (2026-12-01): Pelican is a **programmable, elastic execution runtime optimized
for AI agents**. The core stays small and strict on security and on the operator's aggregate
budget; it becomes flexible about what runs and how. Priorities: decouple agents from instances,
generic harnesses, independent process management (very high); networking and port forwarding,
snapshot/fork (high); configurable limits (medium); a generic credential gateway.

## Invariants (every card, every milestone)

1. **The governor enforces the operator's aggregate.** `host.memory`, `host.cpu`, `host.storage`,
   `host.pids_max` and the pelican parent cgroup are the hard envelope. No spawn request or
   internal policy can raise an instance above it, disable the parent limits, or make the core skip
   a safety rule in `governor/root.zig` ("Safety rules the core enforces whatever the Policy
   says").
2. **Every limit becomes configurable within an operator ceiling, never removed.** A request may
   ask for up to the ceiling; the operator raises ceilings in `pelican.toml` only.
3. **Never the host network namespace, never seccomp dropped globally.** New networking is
   userspace relays into per-instance namespaces. `security.network = "host"` (v0.2, legacy) stays
   admin-only and is not reachable from spawn params. Seccomp relaxations are per launch, chosen by
   the instance's own namespaces.
4. **Credentials never enter an instance's env** unless the operator opts in per secret (the v0.2
   codex ChatGPT login is the one documented exception).
5. **Every process an instance runs is inside that instance's cgroup** (CLONE_INTO_CGROUP), so
   instance limits and the governor see it; a process that cannot be placed does not run.
6. **Wire compatibility.** Messages stay `"v":1`. Every addition is a new method, a new optional
   field, or a new event topic, behind a `features` flag in `hello`. A v0.2 client against a v0.3+
   daemon sees exactly v0.2 behaviour; defaults reproduce v0.2.

## Cross-cutting: protocol negotiation

`hello` gains two optional fields both ways (feature negotiation, not a version bump):

```
> {"v":1,"id":1,"method":"hello","params":{"version":1,"client":"pelican 0.3.0","features":["proc","sessions","uploads"],"limits":{"max_execs":64}}}
< {"v":1,"id":1,"result":{"server":"pelican 0.3.0","version":1,"max_line":1048576,"max_data":524288,"max_raw":16777216,
   "features":["proc","sessions","harness","uploads","durable"],
   "limits":{"max_execs":64,"max_prompt":126976,"max_upload":1073741824,"turn_timeout_ms":600000,"max_turn_timeout_ms":21600000}}}
```

- `features` (server): what this daemon implements. Names: `proc`, `pty`, `sessions`, `harness`,
  `uploads`, `durable` (v0.3); `limits` (v0.3); `providers`, `secrets`, `ports`, `projects`
  (v0.5). `status` repeats it.
- `limits` (client): per-connection values it wants; the reply holds the effective values, each
  `min(asked, ceiling)`. Omitted = the v0.2 value.
- A v0.2 daemon ignores both and answers without `features`; the v0.3 CLI then refuses new verbs
  with "daemon does not support <verb> (needs feature <f>); upgrade the daemon". The daemon
  type-checks only fields it reads (v0.2), so **clients must check `features` before sending a new
  field** to an older daemon, which would ignore it silently.
- New methods use dotted namespaces like `config.reload`: `proc.*`, `session.*`, `upload.*`,
  `port.*`. `protocol.Method.fromWire` keeps refusing underscore spellings.

## 1. Instance = execution environment, processes first-class (card dx-env, v0.3)

### Decision

An instance is an environment: rootfs, workspace, cgroup, namespaces, network policy, limits.
**Processes inside it are first-class and named.** A process is one of:

| kind | started by | name | lifetime |
|---|---|---|---|
| `program` | `spawn argv` (v0.2) | `main` | until exit / hibernate |
| `service` | `proc.start` | client-chosen `[a-z0-9-]{1,32}` | until exit; `restart = never\|on-failure\|always` |
| `terminal` | `proc.start {pty}` / `pelican term` | client-chosen or `term-<seq>` | until exit or last detach + `idle_close` |
| `exec` | `exec` (v0.2) | `x-<seq>` (anonymous) | until exit; cancelled on disconnect unless `detach` |
| `turn` | `turn` | `t-<session>-<seq>` | one agent turn (per-turn harness) |
| `harness` | first turn of a persistent-mode session | `a-<session>` | until exit / idle / evict |

- **spawn may carry `agent` and `argv` together**: argv becomes process `main`, agent becomes
  session `default`. The v0.2 refusal (`turn.checkSpawn`, "refused together with argv") goes.
- **exec, `proc.start` and terminals are allowed on agent instances.** v0.2 refused them because
  no process (and so no namespace) exists between turns.
- **Namespace anchor.** An instance with live processes keeps a namespace anchor: a tiny static
  `pelican-init` (pid 1 of the instance's pid namespace, reaps orphans, holds the mount and net
  namespaces; [assumed] < 1 MiB RSS). Every later process **joins** the anchor's namespaces
  (`setns` on its pidfd, as `enter` does for programs today) rather than building new ones, so
  services, terminals, execs and turns of one instance share one filesystem view, one loopback and
  one pid space. The anchor starts on demand with the first process and exits when the last
  process exits **unless** a forwarded port or project link holds it (see §3). A per-turn agent instance with nothing else running therefore still has **0 processes
  between turns** (ADR 0001 holds): a turn on an instance without an anchor starts one, and it goes
  with the turn. On `limits_only` there is no namespace to join; processes start as today.
  (dx-env-r2) The anchor makes itself non-dumpable after setup (PR_SET_DUMPABLE 0). Without a
  pid namespace a workload process of the same uid can still signal it; the daemon sees the
  anchor exit, stops the instance's processes and logs it; the next process starts a new anchor.
  Without an instance cgroup a named process's session is killed when it exits (pidfd-pinned
  /proc scan in the instance's pid namespace), and tasks outside every named process's session
  count toward the per-instance process limit.
- **Several agent sessions per instance.** A session is `{name, agent (adapter name), model,
  tools, harness session id, usage}`; each has its own FIFO turn queue and runs at most one turn at
  a time (a CLI session cannot run two turns concurrently). The instance-wide cap on concurrent
  turns is `limits.max_turns_per_instance` (default 1 = v0.2 behaviour). Admission fairness stays per instance: the queue round-robins across instances first,
  then across that instance's sessions, so ten sessions do not get ten shares.
- Session state moves from `instances/<n>/agent.json` to `instances/<n>/sessions/<session>.json`
  (same daemon-owned tmp + fsync + rename rules), schema
  `{"v":2,"session","agent","model","tools","harness_session","usage_*","usage_day","usage_day_tokens"}`.
  A v0.2 `agent.json` is read as session `default` (`agent` = its `kind`) and rewritten in the new
  place on the next save; `turn` without `session` means `default`. The agent home becomes
  `instances/<n>/agent/<adapter>/` (v0.2 `agent/` is read as the home of the instance's v0.2 kind).

### cgroup layout

`pelican/i-<id>/` becomes an inner node with `cgroup.subtree_control = +memory +pids +cpu`. Every
process lives in a leaf: `p-<name>` (program, services, terminals, harness), `x-<seq>` (execs; the
v0.2 `exec-<seq>` groups), `t-<session>-<seq>` (turns), `init` (the anchor). Instance limits stay on
`i-<id>` and remain the governor's only knob, so the governor and admission are unchanged.
Per-process `limits {memory_max, pids_max, cpu_weight}` are optional, written to the leaf and
clamped to the instance's values. Stops use the leaf's `cgroup.kill` (v0.2 exec stop), the
instance's for the whole environment.

At start, a re-adopted v0.2 program still in `i-<id>` is moved into `p-main` (write its
pids to `p-main/cgroup.procs`) before `subtree_control` is enabled; if that fails the instance stays
in the flat v0.2 layout, per-process limits are reported `unenforced` for it, everything else works.
Rootless without delegation: no child groups (as today); processes are tracked by pidfd + their
pid-namespace session; per-process limits `unenforced`.

### Protocol (feature `proc`, `pty`, `sessions`)

| method | params | reply / stream |
|---|---|---|
| `spawn` | + `agent` with `argv` allowed; + `session` (name of the first session, default `default`) | as v0.2 |
| `proc.start` | `instance`, `name`, `argv`, `env?` (`["K=V"]`), `cwd?` (under workspace), `pty? {rows, cols}`, `restart?`, `limits?`, `durable?` (bool, default false), `log?` (bool) | `{instance, proc, state:"running"}` |
| `proc.list` | `instance` | `{procs:[{name, kind, state, pid_in_ns, started_ms, exit_code?, memory_current, attached}]}` |
| `proc.attach` (streamed) | `instance`, `proc`, `since?` (byte offset in the output ring) | `chunk`s (`stdout`/`stderr`/`pty`), final `{exit_code, signal?}` or `{detached:true}` |
| `proc.input` | `instance`, `proc`, `data` (base64, ≤ `max_data`), `eof?` | `{written}` |
| `proc.resize` | `instance`, `proc`, `rows`, `cols` | `{}` |
| `proc.signal` | `instance`, `proc`, `signal` (`TERM`, `KILL`, `INT`, `HUP`, `STOP`, `CONT`) | `{}` |
| `session.open` | `instance`, `session`, `agent`, `model?`, `tools?` | `{instance, session}` |
| `session.list` / `session.close` | `instance` / `instance`, `session` | rows / `{}` |
| `turn` | + `session?` | events carry `session` in the payload |
| `list` | rows + `procs` (count live), `sessions` (count), `anchor` (bool) | |

`exec` keeps its v0.2 contract (attached, killed on disconnect) and is internally an anonymous
`proc.start` + `proc.attach`. Output of every process goes to a bounded ring
(`limits.proc_ring`, default 1 MiB, ceiling 16 MiB) so `attach` replays; `log = true` also appends
to `instances/<n>/procs/<name>.log` (rotated at 2 × ring, counted in the instance's storage).
Terminals: the daemon opens the pty master; the slave is the child's controlling tty, from a
`devpts` `newinstance` mount in the rootfs on `full`; on `light` (no mount ns) from host `/dev/ptmx`.
Seccomp denies the `TIOCSTI` and `TIOCLINUX` ioctls on every rung that has a filter. CLI: `pelican
proc start|ls|logs|kill|attach`, `pelican term <instance> [--proc name]`, `pelican session
open|ls|close`, `pelican turn --session s`.

### Modules

`src/instance/` (Process, Session models, names, state machine; pure), new
`src/daemon/proc.zig` (process table, launch through `Modules.launchWith`, rings, attach,
anchor), new `src/daemon/session.zig` (sessions/*.json, legacy agent.json), `src/cgroup/` (inner
node + leaf helpers), `src/isolation/` (anchor join via pidfd setns, pty, TIOCSTI deny),
`src/protocol/` (methods, param rules), `src/daemon/server.zig` (one dispatch arm per method,
calling new optional `Backend.vtable` entries `proc_*`, `session_*`), `src/client/`, `src/cli/`.
In `src/daemon/turn.zig` dx-env owns `Registry` (key becomes instance + session), `turnState`,
`checkSpawn`, the marker files and the cgroup placement of a turn; the queue key in
`src/governor/admit.zig` `Queue` becomes `{instance, session}`.

## 2. Harness adapters (card dx-harness, v0.3)

### Decision

`[agents.<name>]` tables define adapters. **claude and codex become built-in adapters expressed
through the same interface**; any executable can be one, LLM or not.

```toml
[agents.claude]                 # built-in; keys here override the built-in's
command = "/usr/local/bin/claude"

[agents.aider]
command = "/opt/aider/bin/aider"             # absolute, or a name in the daemon's PATH
args = ["--yes-always", "--no-git", "--message-file", "{prompt_file}"]
resume_args = ["--restore-chat-history", "--message-file", "{prompt_file}"]   # "" = args
env = ["AIDER_ANALYTICS=false"]              # "K=V", like [agents.mcp.*] env (d5-mcp)
protocol = "text"               # pelican-jsonl | claude-stream-json | codex-jsonl | text
session = "per-turn"            # per-turn | persistent
prompt = "file"                 # argv | stdin | file
session_id = "none"             # event | none | file:<path relative to the agent home>
result = "exit-code"            # event | exit-code
provider = "openai"             # a gateway provider (§8) or "none"
key_env = "OPENAI_API_KEY"      # env var that gets the placeholder token
base_url_env = "OPENAI_API_BASE"  # env var that gets the gateway base URL
home_template = "/etc/pelican/harness/aider-home"   # copied into a new agent home (no symlinks)
max_line = "256KiB"
idle_exit = "10m"               # persistent only: stop the harness process after this idle

[agents.pytest]                  # a non-LLM workload as an "agent"
command = "/usr/bin/python3"
args = ["-m", "pytest", "-q", "{prompt}"]   # the prompt is the test selector
protocol = "text"
prompt = "argv"
provider = "none"
```

- Names `[a-z][a-z0-9-]{0,31}`; `creds`, `gateway`, `mcp` are reserved (v0.2 / d5-mcp
  subtables). The v0.2 scalar keys `agents.claude = "<path>"` / `agents.codex = "<path>"` are read
  as `[agents.<kind>] command` (a file with both forms is refused: TOML cannot hold both). Built-ins
  `claude`, `codex` exist without a table. `spawn agent` / `session.open agent` accept any adapter
  name; unknown → `bad_params` naming the configured ones.
- Argument placeholders, whole-token or inside a token: `{prompt}` (argv mode only),
  `{prompt_file}` (file mode: a 0600 file in the instance tmp dir, removed after the turn),
  `{session}` (the harness session id; a token holding it is dropped when there is none),
  `{model}`, `{workspace}`, `{home}`. No shell; no other expansion.
- `protocol = "pelican-jsonl"` is the schema Pelican defines (below). `claude-stream-json` and
  `codex-jsonl` are the v0.2 parsers, available only to the built-ins and to adapters whose
  `command` is the same CLI. `text` is the fallback: each stdout line is a `text` event with
  `delta: true`; with `result = "exit-code"` exit 0 is `ok`, the message is the last 64 KiB of
  stdout.
- `session = "persistent"`: the harness starts on the session's first turn as process
  `a-<session>` (§1) and stays; each turn is one stdin line, the turn ends at its `result` event.
  While alive it is a resident (the governor sees its memory like a program's). It exits on
  `idle_exit`, eviction, or crash; the next turn restarts it with `resume_args`. Only
  `pelican-jsonl` can drive a persistent harness. Turn admission (K) still applies per turn.
- Prompt delivery: `argv` is limited to 124 KiB (MAX_ARG_STRLEN); `stdin` and `file` take up to
  `limits.max_prompt_upload` (§7). The built-ins switch from argv to stdin past 124 KiB
  (`claude -p` with no prompt argument and `codex exec -` read stdin [assumed: verify in
  dx-harness against the pinned CLI versions]).

### pelican-jsonl v1

One JSON object per line, UTF-8, `\n`-terminated, at most `max_line` bytes; field `t` is the type.

Harness → Pelican (stdout):

| `t` | fields | maps to (`agents.Event`) |
|---|---|---|
| `hello` | `pelican: 1`, `harness?` (name/version) | optional first line; a different `pelican` version fails the turn |
| `session` | `id` (≤ 128 bytes, not starting with `-`, no NUL) | `.session` |
| `text` | `text`, `delta?` (bool) | `.text_delta` / `.text` |
| `tool_use` | `id`, `name`, `input` (any JSON) | `.tool_use` |
| `tool_result` | `id`, `output`, `is_error?` | `.tool_result` |
| `usage` | `input_tokens`, `output_tokens`, `cache_read?`, `cache_write?`, `cost_usd?` | `.usage` |
| `notice` | `message` | `.notice` |
| `progress` | `data` (any JSON, ≤ 64 KiB serialised) | new `.progress` → `<i>.agent.progress` |
| `result` | `ok`, `message?`, `turn?` | `.result` (ends the turn) |

Pelican → harness (stdin, persistent mode only): `{"t":"turn","turn":N,"prompt":"..."}` and
`{"t":"cancel","turn":N}`. Anything else on stdout (non-JSON, unknown `t`) is `.unknown`, bounded
as in v0.2. Events on the wire keep the topic `<instance>.agent.<event>`; payloads gain `session`,
and `agent` is now the adapter name (identical to the v0.2 kind for claude/codex).

### Zig interface (pub decls dx-harness adds; v0.2 signatures change only through it)

```zig
// src/agents/root.zig
pub const Protocol = enum { pelican_jsonl, claude_stream_json, codex_jsonl, text };
pub const SessionMode = enum { per_turn, persistent };
pub const PromptMode = enum { argv, stdin, file };
pub const Adapter = struct {
    name: []const u8,
    builtin: ?Kind,            // claude | codex: their argv/env/homeFiles code
    command: []const u8, args: []const []const u8, resume_args: []const []const u8,
    env: []const []const u8, protocol: Protocol, session: SessionMode, prompt: PromptMode,
    session_id: SessionIdFrom, result: ResultFrom, provider: []const u8,
    key_env: []const u8, base_url_env: []const u8, max_line: usize,
};
pub const PromptSource = union(enum) { bytes: []const u8, file: []const u8 };
pub fn planFor(a: std.mem.Allocator, ad: *const Adapter, spec: TurnSpec, paths: Paths, creds: Creds) Error!Plan;
// Parser.init(gpa, Protocol, max_line) replaces Parser.init(gpa, Kind, max_line); Kind stays as the builtin tag.
```

### Modules

`src/agents/` (Adapter, placeholder expansion, `pelican_jsonl.zig`, `text.zig` parsers;
claude.zig/codex.zig unchanged behind `builtin`), `src/config/` (`[agents.<name>]` tables as a list
like d5-mcp's `agent_mcp`; legacy scalar keys), new `src/daemon/harness.zig` (adapter lookup,
binary resolution moved from `turn.resolveBin`/`packageRoot`, creds shim `credsFor(adapter)`,
plan, persistent-harness stdin writer), `src/platform/agents.zig` (doctor checks per adapter).
In `turn.zig` dx-harness owns `resolveBin`, `packageRoot`, `readCreds`/`credsConfigured`/
`upstreamUrl` (moved behind `harness.zig`) and the `TurnSink` parser construction; nothing else.

## 3. Networking (card dx-net, v0.5)

### Decision

Modes: `deny` (v0.2), `isolated` (own net namespace, egress per an outbound policy; v0.2 `allow`
becomes an alias for `isolated` with `egress = "public"` or the v0.2 `egress_allow` list), `host`
(v0.2 legacy, admin-only, refused in spawn). Everything below is userspace relays
into per-instance namespaces, built on the egress helper that already listens inside a netns
(`proxy.listenInNetns`). No veth, no nftables, no host netns.

```toml
[networks.default]              # outbound policies, selected with `spawn --network`
egress = "allowlist"            # none | public | allowlist
allow = ["github.com", "*.npmjs.org", "pypi.org"]
ports = [443, 80]               # destination ports the proxy tunnels (CONNECT); default [443]
forward = ["db.internal.example:5432", "git.example.com:22"]   # explicit TCP endpoints (below)
unix_sockets = true             # AF_UNIX inside the instance (full rung only, below)

[network]                        # host-side listeners (operator)
http_forward_bind = ""          # e.g. "127.0.0.1:7080": browser access to forwarded HTTP ports
max_forwards = 256              # forwarded ports, all instances
max_project_links = 1024        # member × exposed-port relays, all projects
```

- **Ports beyond 443.** HTTP(S)-proxy-aware clients use the CONNECT proxy (v0.2) for any port in
  `ports`. Clients that ignore proxies (ssh, database drivers) use `forward`: for each endpoint the
  helper listens inside the instance netns on `127.0.<a>.<b>:<port>` (one loopback address per
  name) and relays to the resolved destination through the egress resolver and policy (public
  addresses only, as the proxy). On `full`, `/etc/hosts` in the instance rootfs maps the name to
  that address; on `light` (no mount ns) the endpoint binds `127.0.0.1:<port>` and names are not
  rewritten (documented). A general transparent L3 path (a userspace TCP/IP stack on a TUN, like
  pasta) is **rejected** for now: attack surface and cost; revisit if `forward` proves too narrow.
- **Project networks.** `spawn {project}` puts instances of **one owner** (admins
  may join any) in a project. An instance exposes ports with `expose = [3000]` (spawn param /
  `port.expose`); every other member gets `<instance>.<project>.pelican:3000` in its hosts file,
  served by a relay listening in the member's netns and connecting into the target's netns
  (helper `setns` per connection target, held as an fd). Members never share a namespace; a member
  sees only exposed ports.
- **Authenticated port forwarding.** `port.open {instance, port}` (streamed, bidirectional
  `chunk`s, like `proc.attach` + `proc.input`) tunnels one TCP connection to `127.0.0.1:<port>` in
  the instance netns over the daemon socket, so authorization is the socket's (owner or admin).
  `pelican port forward <instance> <port> [--local 8080]` listens locally **as the user** and opens
  one `port.open` per accepted connection. Optional browser path: with `http_forward_bind` set,
  `port.share {instance, port}` returns a URL with a random 256-bit token; the daemon's HTTP relay
  requires it (cookie after the first hit), strips it before forwarding, and `port.unshare` or
  destroy revokes it. Forwarding into the host netns is never offered.
- **Isolated unix sockets.** `unix_sockets = true` selects the `with_unix` seccomp filter
  (`isolation/seccomp.zig`, v0.2) **only for a launch that has its own mount namespace and its own
  net namespace** (the `full` rung): pathname sockets then resolve only inside the instance's
  rootfs, abstract sockets are per-netns. The bind list must not expose host sockets: rootfs binds
  of directories are scanned (bounded) at launch and a socket inode in one refuses the launch.
  `light` and `limits_only` keep `no_unix` whatever the policy says (the v0.2 reason holds: no
  mount ns, the operator's session bus is reachable). The filter choice is per launch; the global
  default stays deny.

### Modules

`src/egress/` (`forward.zig` endpoint relays, `relay.zig` project/port relays, `policy.zig` ports,
the HTTP share relay), `src/isolation/` (hosts-file injection, filter selection by namespaces,
bind socket scan), new `src/daemon/net.zig` (projects, exposes, forwards, tokens), `src/config/`
(`[networks.<name>]`, `[network]`), protocol (`port.open`, `port.expose`, `port.share`,
`port.unshare`, `port.list`; `spawn.project`, `spawn.network`), `src/client/` (`pelican port`).

## 4. Protocol limits (card dx-limits, v0.3)

### Decision

```toml
[limits]                         # operator ceilings; per-connection asks are clamped to them
max_connections = 128           # (v0.2 constant)
max_execs_per_connection = 16   # (v0.2) ceiling a client may ask up to via hello.limits.max_execs
idle_connection = "60s"         # (v0.2)
max_prompt = "124KiB"           # inline `prompt` on the wire (argv-safe); larger via upload
max_prompt_upload = "8MiB"      # prompt via upload (delivered by stdin/file, §2)
max_raw_write = "16MiB"         # (v0.2 max_raw) one-shot `write`
max_upload = "4GiB"             # one streamed upload
max_uploads = 8                 # concurrent uploads per connection
turn_timeout = "10m"            # default (v0.2 agents.turn_timeout stays as an alias)
max_turn_timeout = "6h"         # ceiling for turn.timeout_s
max_turns_per_instance = 1      # ceiling and default
on_disconnect = "cancel"        # cancel | detach: default for attached turns/execs
proc_ring = "1MiB"              # per-process output ring (§1), ceiling 16MiB
max_durable_procs = 32          # per instance
```

- Each v0.2 constant becomes the default of a key here; the defaults reproduce v0.2 exactly.
  `hello.limits` asks per connection (≤ ceiling); `status` shows the ceilings.
- **Prompts beyond 124 KiB**: `upload.begin {purpose:"prompt", size}` → `{upload}`, data by
  `upload.data {upload, data}` (base64 ≤ `max_data`) or `upload.raw {upload, raw_len}` (raw body
  like `write`), then `turn {prompt_upload: <id>}` instead of `prompt`. The daemon holds the bytes
  in a 0600 file under the run dir, counted against the 64 MiB queued-prompt budget's new ceiling
  `limits.max_queued_prompts` (default 64 MiB), and hands it to the harness as a `PromptSource`
  (§2).
- **Streaming uploads to the workspace**: `upload.begin {purpose:"file", instance, path, size,
  mode?}`; chunks are written to a temp file beneath the workspace as they arrive (non-blocking fd,
  one chunk per loop turn, so the loop never stalls on one client); `upload.commit` renames
  atomically and checks storage limits (exceeded → `limit_reached`, temp removed);
  disconnect/`upload.abort` removes the temp file. v0.2 `write` stays.
- **Durable exec handles**: `exec {detach: true}` (or `proc.start {durable: true}`) returns
  `{instance, proc}` at once; the process runs on with output in its ring; `proc.attach`
  reattaches from any connection of the owner. Not re-adopted across a daemon restart (killed and
  recorded `{"ok":false,"error":"daemon restarted"}`, like turns). Per-instance cap
  `max_durable_procs`.
- "One turn per agent" becomes one turn per **session** (inherent) and `max_turns_per_instance`
  per instance. "Disconnect cancels" becomes `on_disconnect` plus per-request `detach` (v0.2).

### Modules

`src/config/` (`[limits]`, aliases), `src/protocol/` (constants → defaults; `hello` features and
limits; `upload.*` methods), `src/daemon/server.zig` (connection and exec caps read from config,
upload state machine, `on_disconnect`), new `src/daemon/upload.zig`, `src/daemon/turn.zig` only
the `max_prompt` check and `timeout_s` clamp. The durable-handle step calls dx-env's `Procs`
interface (below) and lands after it.

## 5. Secrets and provider gateway (card dx-secrets, v0.5; folds d5-gitcreds)

### Decision

The v0.2 credential gateway generalises from an `{anthropic, openai}` enum to a provider table;
keys stay in the daemon, instances get placeholder tokens and gateway base URLs (v0.2 model).

```toml
[providers.anthropic]           # built-ins anthropic, openai exist without a table (v0.2 behaviour)
upstream = "https://api.anthropic.com"
auth = "x-api-key"              # x-api-key | bearer | header:<Name>
key_file = "/etc/pelican/keys/anthropic"     # same file rules as v0.2 creds files
calls = "anthropic"             # allowlist preset (anthropic | openai | gemini) or ["METHOD /path", …]
usage = "anthropic"             # usage dialect for token budgets: anthropic | openai | gemini | none

[providers.openrouter]
upstream = "https://openrouter.ai/api/v1"
auth = "bearer"
key_file = "/etc/pelican/keys/openrouter"
calls = "openai"
usage = "openai"
headers = ["HTTP-Referer: https://pelican.local"]   # non-secret extra request headers
grant = ["*"]                   # who may use it: * | owner:<uid> | project:<p> | agent:<adapter>
budget_tokens_per_day = 50000000        # provider-wide (all instances), 0 = none
budget_requests_per_minute = 600
instance_tokens_per_day = 0             # per instance (v0.2 agents.max_tokens_per_day is the default)
project_tokens_per_day = 0              # per project

[providers.gemini]
upstream = "https://generativelanguage.googleapis.com"
auth = "header:x-goog-api-key"
calls = "gemini"
usage = "gemini"

[providers.glm]
upstream = "https://open.bigmodel.cn/api/paas/v4"
auth = "bearer"
calls = "openai"
usage = "openai"

[providers.local]
upstream = "http://127.0.0.1:11434/v1"   # http only to loopback (v0.2 allow_http_loopback rule)
auth = "none"
calls = "openai"
usage = "openai"

[secrets.github]
kind = "git-token"              # git-token | header | env | file
file = "/etc/pelican/secrets/github"
hosts = ["github.com", "api.github.com"]
grant = ["project:web", "agent:claude"]

[secrets.npm]
kind = "env"                    # explicit opt-in: the value IS visible inside the instance
file = "/etc/pelican/secrets/npm"
env = "NPM_TOKEN"
grant = ["owner:1000"]
```

- Routing: `/p/<provider>/...` on the per-turn gateway; v0.2 `/anthropic` and `/openai/v1` stay
  as aliases. The adapter's `provider`, `key_env`, `base_url_env` (§2) say where the placeholder
  and base URL go; `session.open {provider?}` may pick another provider the instance is granted.
- `git-token`: the instance's gitconfig gets `url."http://127.0.0.1:3129/git/<secret>/".insteadOf
  = "https://<host>/"`; the gateway forwards git smart-HTTP to `https://<host>/` with
  `Authorization: Basic x-access-token:<token>` added, never visible inside. `header`: the same for
  API hosts (`/h/<secret>/...` → `https://<host>/...` with the configured header). `env`/`file`:
  explicit operator opt-in to place the value inside (status and doctor warn, as for the codex
  login).
- Grants are checked when a turn or process starts (owner, project, adapter); `spawn
  {secrets:[…]}` may only narrow. As built (dx-secrets r1): grants match daemon records only. A
  project is an operator-declared `[projects.<p>] owners = [uids or user names]`; `spawn
  --project <p>` is accepted only for a listed owner and recorded in the launch record, and
  `project:` grants match that field (never a name prefix). `instance:<id>` binds to the
  per-spawn unique id (a reused name does not inherit). `agent:` only narrows an
  owner/project/instance grant. Project budgets key on the recorded project, instance budgets on
  the id; the ledger's day counters persist in the data dir. Codex auth.json mode refuses
  `[providers.openai]`. Budgets: requests are counted per request, tokens by the
  provider's `usage` dialect, reserved and settled exactly as v0.2's daily budget, at three scopes
  (provider, project, instance); the strictest scope that is exhausted answers 429 naming the
  scope.
- The gateway also serves non-turn processes (services, terminals) of an instance with a granted
  provider: it then runs for as long as the anchor (§1) lives, not per turn.

### Modules

`src/egress/gateway.zig` (`Provider` enum → runtime table; auth schemes; `calls` presets incl.
gemini; usage dialects; budget scopes; `/git/` and `/h/` routes), new
`src/egress/secrets.zig` (grant check, secret file reads, wiping), `src/config/`
(`[providers.<name>]`, `[secrets.<name>]`; v0.2 `[agents] creds.*`/`gateway.*` keys map onto the
built-in providers), `src/daemon/harness.zig` (`credsFor` shim replaced by `secrets.resolve`),
`src/daemon/turn.zig` (gateway start options only).

## Card seams (so cards of one milestone run in parallel)

Cards of different milestones are sequential, so most conflicts vanish. Inside a milestone:

### v0.3: dx-harness, dx-env, dx-limits (with b3-store, b3-proc, b3-ux)

Merge order: **dx-harness extraction commit first** (moves `resolveBin`, `packageRoot`,
`readCreds`, `credsConfigured`, `upstreamUrl` and the `agents.plan` call out of `turn.zig` into
`src/daemon/harness.zig`, no behaviour change, its own early PR), then all three in parallel.

| card | owns (may edit) | must not edit | consumes from others |
|---|---|---|---|
| dx-harness | `src/agents/**`, `src/daemon/harness.zig`, `src/platform/agents.zig`, config `[agents.<name>]` parsing | `turn.zig` outside the moved functions and the TurnSink parser construction; `server.zig` | `session.agent` (string) from dx-env's `SessionMeta`; `PromptSource` from dx-limits |
| dx-env | `src/instance/**`, `src/daemon/proc.zig`, `src/daemon/session.zig`, `src/cgroup/` leaf helpers, isolation anchor/pty, `turn.zig` `Registry`/`checkSpawn`/markers/placement, `admit.Queue` key, protocol `proc.*`/`session.*` | `src/agents/**`, `harness.zig`, `server.zig` connection/limit code | `harness.prepare(...)` to build a turn's launch |
| dx-limits | `src/daemon/upload.zig`, `server.zig` connection/exec caps + `hello` + `on_disconnect`, config `[limits]`, protocol constants + `upload.*` | `proc.zig` internals, `src/agents/**` | `Procs.start/attach` for durable handles (last step) |

Shared files get one small isolated hunk per card: `protocol/root.zig` (each card appends its own
methods and `param_rules` rows), `config/root.zig` (each card its own struct + section),
`backend.zig` (each card its own optional vtable fields), `daemon/modules.zig` (one wiring call
each). The interfaces fixed now so all three code against them from day one:

```zig
// src/daemon/proc.zig (dx-env)
pub const ProcSpec = struct { name: []const u8, argv: []const []const u8, env: []const []const u8 = &.{},
    cwd: ?[]const u8 = null, pty: ?struct { rows: u16, cols: u16 } = null,
    restart: enum { never, on_failure, always } = .never, durable: bool = false, log: bool = false,
    limits: struct { memory_max: ?u64 = null, pids_max: ?u32 = null, cpu_weight: ?u32 = null } = .{} };
pub const ProcRef = struct { instance: []const u8, proc: []const u8 };
pub fn start(m: *Modules, a: std.mem.Allocator, caller: be.Caller, instance: []const u8, spec: ProcSpec) be.Outcome(ProcRef);
pub fn attach(m: *Modules, a: std.mem.Allocator, caller: be.Caller, ref: ProcRef, since: u64) be.Outcome(be.ExecHandle);
// src/daemon/session.zig (dx-env)
pub const SessionMeta = struct { session: []const u8, agent: []const u8, model: ?[]const u8 = null,
    tools: ?[]const []const u8 = null, harness_session: ?[]const u8 = null };
// src/daemon/harness.zig (dx-harness)
pub fn prepare(m: *Modules, a: std.mem.Allocator, instance: []const u8, s: SessionMeta, prompt: agents.PromptSource) !TurnLaunch;
// src/agents/root.zig (dx-harness): PromptSource as in §2; dx-limits produces it.
```

### v0.5: dx-secrets and dx-net

dx-secrets owns `egress/gateway.zig`, `egress/secrets.zig`, `[providers.*]`/`[secrets.*]`;
dx-net owns `egress/forward.zig`, `egress/relay.zig`, `egress/policy.zig`, `daemon/net.zig`,
seccomp filter selection and hosts injection in `src/isolation/`, `[networks.*]`/`[network]`.
The one conflict point is `isolation/`, where dx-net edits filter selection and rootfs files.

## Consequences

- The v0.2 split "program instance vs agent instance" disappears from the protocol; v0.2 clients
  keep working because every refusal that goes away was an error path, and every new behaviour is
  opt-in by a new field or method.
- The instance cgroup becomes an inner node. Per-process limits cost one leaf group per process
  (v0.2 already made one per exec); the governor is unchanged.
- A namespace anchor is one extra (small) process per instance **only** while it runs something;
  per-turn agent density (ADR 0001) is untouched. [untested] the anchor's RSS; dx-env measures it.
- Generic adapters move trust: `command`, `args`, `env`, `home_template` are operator config
  (like v0.2's `extra_args`), never accepted from a client.
- Userspace relays for forwards and projects cost one fd pair and buffers per connection; caps
  (`max_forwards`, `max_project_links`, the v0.2 per-instance and daemon connection caps) bound
  them. A transparent L3 network is explicitly out of scope.
- `[instance]` keeps its meaning as the operator's ceiling; `hibernation.idle_timeout`,
  `agents.turn_timeout`, `agents.max_tokens_per_day`, `security.network = "allow"`,
  `agents.claude`/`agents.codex` path keys, `[agents] creds.*`/`gateway.*` remain as aliases with a
  warning naming the new key until v1.0.

## Open (for the card owners; not blocking this gate)

- `src/config/toml.zig` parses inline tables but not arrays of tables (`[[...]]`) [observed]; that
  is why grants, bindings and env use string arrays (`["K=V"]`, `grant = [...]`) rather than
  `[[bindings]]`.
- The built-ins' stdin prompt path (`claude -p` with no argument, `codex exec -`) must be verified
  on the pinned CLI versions by dx-harness before argv → stdin switching ships.
- Whether a persistent harness may be frozen between turns is left to measurement (ADR 0001's
  untested upstream-timeout risk applies).
