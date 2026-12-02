# Pelican wire protocol (v1)

The client (`pelican <command>`), the daemon (`pelican daemon`) and portable
extensions talk over a unix stream socket using JSON lines. Source of truth:
`src/protocol/root.zig`; the server is `src/daemon/server.zig`.

## Transport

| Item | Value |
| --- | --- |
| Socket | `<run dir>/pelican.sock`. Root: `/run/pelican/pelican.sock`. Rootless: `$XDG_RUNTIME_DIR/pelican/pelican.sock` |
| Overrides | `PELICAN_SOCKET` (client), `PELICAN_RUN_DIR` (both), `pelican daemon --run-dir` |
| Socket mode | `0600` by default. With `security.socket_group = "<group>"` in `pelican.toml`: `0660`, group `<group>` |
| Peer check | `SO_PEERCRED` on accept, then the rules in [Authorization](#authorization) |
| Server check | The client reads `SO_PEERCRED` right after `connect` and sends nothing unless the daemon runs as uid 0 or as the client's own euid |
| Framing | One JSON object per line, UTF-8, ending in `\n` (`\r\n` accepted) |
| Max line | 1 MiB (`max_line`), counting the `\n`. A longer line gets `line_too_long`, then the daemon closes the connection |
| Max binary per message | 512 KiB (`max_data`) of raw bytes, base64-encoded on the wire |
| Max raw write body | 16 MiB (`max_raw`) |

Every message carries `"v": 1`. Each request has a client-chosen `id`
(a positive integer), which the daemon echoes in the response and in every
event or chunk it streams for that request. `id` 0 is reserved for
connection-level errors from the daemon: a request with a missing or zero
`id` gets a `bad_request` error with `id: 0`. Requests on one connection may
be pipelined. Streaming requests (`exec`, `await`) stay open while other
requests on the same connection are answered. Replies may arrive in any
order; match them by `id`. Reusing an `id` still in flight on the connection
(an open `await` or `exec`) is a protocol violation: the daemon sends a
`bad_request` error with `id: 0`, then closes the connection.

### Limits

| Limit | Value | When exceeded |
| --- | --- | --- |
| Unfinished request line or raw body | 30 s from its first byte | `timeout` error, connection closed |
| Bytes buffered across all connections (unparsed input + unsent output) | 64 MiB | input side: `busy`, connection closed; output side: slow client dropped, except one running a turn (its droppable events are dropped/coalesced, other output skipped) |
| Unsent output per connection (checked after encoding each message) | 8 MiB | client dropped |
| Open `await`s per connection / in total | 64 / 4096 | `limit_reached` / `busy` |
| Running `exec`s per connection | 16, or what the connection asked in `hello.limits.max_execs` up to `[limits] max_execs_per_connection` | `limit_reached` |
| Connections | `[limits] max_connections` (default 4096), checked before anything is allocated for the new one | `busy` (id 0), connection closed |
| Accepts per loop turn | 32 (the rest are accepted on the next turn) | - |
| `hello` after connecting | 5 s | `timeout` (id 0), connection closed |
| JSON nesting depth of a request line | 32 levels | `bad_params`, line not parsed |
| Idle connection (no input, no open `await`/`exec`) | `[limits] idle_connection` (default 60 s) | `timeout` (id 0), connection closed |

Parameter types are strict: each method type-checks only the fields it reads,
a field with the wrong type or a negative number is `bad_params` (never a
silent default), and JSON `null` means the field is absent. A `write` whose
`raw_len` was announced but which is refused before its body starts closes
the connection, so body bytes are never read as requests. The daemon needs
`SO_PEERPIDFD` (Linux 6.5+) for peer identity and refuses to start without it.

What stays synchronous on the daemon's single loop: workspace `read`/`write`
(bounded by `max_data` / `max_raw`, opened `O_NONBLOCK`, regular files only,
so a FIFO or device can never block it), journal appends, checkpoint files,
cgroup file writes and config reloads. These are small local file operations;
a slow disk slows every client while one runs.

### Negotiated limits and features (v0.3, card dx-limits)

Every limit in `[limits]` (pelican.toml, see INSTALL) is an operator
**ceiling**. `hello` takes two optional params and the reply carries the
effective values; a v0.2 client that sends neither gets exactly the v0.2
behaviour:

```
> {"v":1,"id":1,"method":"hello","params":{"version":1,"features":["uploads","durable"],"limits":{"max_execs":64,"turn_timeout_ms":3600000,"on_disconnect":"detach"}}}
< {"v":1,"id":1,"result":{"server":"pelican 0.3.0","version":1,"max_line":1048576,"max_data":524288,"max_raw":16777216,
   "features":["limits","uploads","durable","wake","proc","pty","sessions","profiles","lifecycle","scheduler","ports","gc"],
   "limits":{"max_execs":24,"max_execs_ceiling":24,"max_prompt":126976,"max_prompt_upload":8388608,"max_raw_write":16777216,
             "max_upload":4294967296,"max_uploads":8,"upload_resume_ms":600000,"turn_timeout_ms":3600000,
             "max_turn_timeout_ms":21600000,"on_disconnect":"detach","proc_ring":1048576,"max_durable_procs":32,"auto_wake":false}}}
```

- Asks (`limits.max_execs`, `turn_timeout_ms`, `on_disconnect`) are
  per connection; each numeric ask becomes `min(asked, ceiling)`; omitted =
  the v0.2 value (16 execs, the configured turn timeout).
  `max_raw` follows `limits.max_raw_write`.
- `features` lists what the daemon implements; clients must check it before
  sending a new method or field (an older daemon ignores unknown fields).
  `status` repeats `features` and shows the ceilings under `limits`.
- A lowered ceiling (config reload) applies to the next request at once.

## Authorization

Who may connect, and what each peer may do. The daemon decides from the
peer's `SO_PEERCRED` (pid, uid, gid) at accept time; a refused peer gets a
`permission_denied` error with `id: 0` and the connection is closed.

Connecting:

- Admitted by default: uid 0 and the daemon's own euid. Nobody else.
- `security.socket_group = "<group>"` opts that group in: peers whose
  primary gid is the group, or who are listed as members of it in
  `/etc/group`, are admitted too, and the socket is created `0660` with that
  group. Without the key there is no group access, whatever groups exist.
- Rejected whatever their uid, even root: a peer whose pid is inside an
  instance cgroup (any cgroup under the daemon's instance tree), or whose pid
  or user namespace differs from the daemon's, or whose identity cannot be
  verified (no `SO_PEERPIDFD`). These get the distinct code
  `peer_rejected` (id 0, connection closed) and the daemon logs
  `refused sandboxed peer uid=N pid=N: <reason>`. A process in a sandbox can
  therefore never drive the daemon, even if the socket path is reachable
  from inside (the light rung shares the host filesystem).
- Containment: the daemon runs a program only where it can stop everything
  it starts: inside the instance cgroup, or (without a cgroup) as the init
  of its own pid namespace. With neither, `spawn`/`exec` are refused
  (`unsupported`). This also keeps sandboxed processes in another pid
  namespace, so the check above rejects them.

Per request:

- Admin-only (root or the daemon's euid): `shutdown` and `config.reload`.
  Other admitted peers get `permission_denied`.
- Instances are owned by the uid that spawned them. Admins may act on any
  instance; any other peer gets `permission_denied` for an instance it does
  not own (`exec`, `read`, `write`, `checkpoint`, `restore`, `fork`,
  `hibernate`, `resume`, `destroy`, `status <id>`). A `fork`'s new instance
  belongs to the peer that asked for it. `list` shows a non-admin only its own instances.
- `emit`: the server assigns the event `source`; a client-supplied `source`
  is ignored. Events from a socket peer get `source: "uid:<n>"`, the peer's
  uid from `SO_PEERCRED` (`src/daemon/server.zig`). Every event the daemon
  raises itself (lifecycle, `pelican.instance.*`, `pelican.action.failed`)
  carries `source: "pelican"` (`src/daemon/modules.zig`).
- Reserved topics: `pelican.*`, `instance.*` and `host.storage*` are emitted only by the
  daemon. An `emit` on them gets `permission_denied`. So are lifecycle
  topics: `<name>.completed` and `<name>.failed` for any name, the turn
  families `<name>.agent.*` and `<name>.turn.*` for any name (whether or
  not the instance exists yet), and every `<id>.*` topic whose `<id>` is an
  existing instance, admin or not.
- `await` delivery: admins receive every matching event. Any other peer
  receives only events about instances it owns (lifecycle and
  `pelican.instance.*` events carry the instance owner) and events it
  emitted itself; daemon events about no instance go to admins only.
- `[actions]`: an action runs with its publisher's rights. A client event
  from a non-admin fires an action only if that uid owns the target
  instance (never a fresh spawn, which the daemon would own); a daemon
  event about instance `<id>` acts with `<id>`'s owner's rights. Refused
  actions are logged (`action <name>: refused: ...`) and not counted.

Daemon-generated events:

| Topic | When | Payload |
| --- | --- | --- |
| `<id>.completed` | instance `<id>`'s main process exits with status 0 | `{"instance":"<id>","exit_code":0}` |
| `<id>.failed` | it exits non-zero | `{"instance":"<id>","exit_code":N}` |
| `<id>.failed` | it is killed by a signal | `{"instance":"<id>","signal":N}` |
| `<id>.failed` | a re-adopted instance (after a daemon restart) exits; the status is unknown | `{"instance":"<id>","reason":"..."}` |
| `pelican.instance.admitted` | the governor admits a queued `spawn` or `resume` | `{"instance":"<id>"}` |
| `pelican.instance.rejected` | the governor refuses a queued request | `{"instance":"<id>","reason":"..."}` |
| `pelican.instance.evicted` | the governor evicts an instance to free memory | `{"instance":"<id>","reason":"..."}` |
| `pelican.instance.launch_failed` | an admitted instance's process could not start | `{"instance":"<id>","reason":"..."}` |
| `instance.storage_exceeded` | an instance passed `instance.storage_max` or `instance.inodes_max`, or its scans fail closed (soft: it is frozen, or evicted where there is no cgroup, and exec/resume/launch/actions/growing writes are refused; hard: it reached its project quota) | `{"instance":"<id>","used":N,"limit":N,"inodes":N,"inodes_limit":N,"mode":"soft","reason":"storage_max"}`; mode `hard`; reason `storage_max`, `inodes_max`, `tree deeper than the scan allows` or `scan failed: <error>` |
| `instance.storage_ok` | it is back under the limit (files removed, or the limit raised by a reload); soft: thawed | same as above |
| `host.storage_exceeded` | the measured total passed `host.storage`; the instances that grew most past their reservation are stopped (admins only) | `{"used":N,"limit":N,"stopped":["<id>",...]}` |
| `host.storage_ok` | the total is back under; they are released | same as above |
| `pelican.action.failed` | an `[actions]` rule could not run | `{"action":"...","instance":"<id>","topic":"...","reason":"..."}` |

All of them carry `source: "pelican"`. A client can never forge one: the
topics are reserved (see above), and a client event always carries
`source: "uid:<n>"`. Lifecycle events drive `[actions]` chains:
`on = "review.failed"` fires after instance `review` fails.

Governor rejects: `spawn` and `resume` go through the memory governor's
admission queue. When it refuses a request the response is a
`limit_reached` error whose message names one reason:

| Reason | Meaning |
| --- | --- |
| `admission_disabled` | `runtime.max_active_instances` is 0: every request is refused |
| `starved_timeout` | the request waited at the head of the queue past its timeout without room being made |
| `never_fits` | the request's memory_min can never fit the pool, even with everything else evicted |
| `slot_shortfall` | no active slot is free (`max_active_instances` reached) and none could be freed |

## Message kinds

A message's kind depends on which key it has:

| Kind | Direction | Key | Shape |
| --- | --- | --- | --- |
| request | client to daemon | `method` | `{"v":1,"id":7,"method":"spawn","params":{...}}` |
| response (ok) | daemon to client | `result` | `{"v":1,"id":7,"result":{...}}` |
| response (error) | daemon to client | `error` | `{"v":1,"id":7,"error":{"code":"not_found","message":"..."}}` |
| event | daemon to client | `event` | `{"v":1,"id":7,"event":{"topic":"t","source":"","seq":3,"payload":...}}` |
| chunk | daemon to client | `chunk` | `{"v":1,"id":7,"chunk":{"stream":"stdout","data":"aGkK"}}` |

`params` is optional and, when present, must be an object. Each request gets
exactly one final response. Events and chunks for that request come before it.

## Handshake

`hello` must be the first request on a connection. Any other request before it
gets `handshake_required`.

```
> {"v":1,"id":1,"method":"hello","params":{"version":1,"client":"pelican 0.6.0-alpha.1"}}
< {"v":1,"id":1,"result":{"server":"pelican 0.6.0-alpha.1","version":1,"max_line":1048576,"max_data":524288,"max_raw":16777216}}
```

A v0.3 daemon adds `features` to the reply: the names of the optional
method families it implements (ADR 0002 "protocol negotiation"). Card dx-env
adds `proc` (named processes) and `sessions` (agent sessions). A client checks
`features` before sending a new method or field; a v0.2 daemon has no
`features` and ignores fields it does not read. v0.2 clients ignore the field.

There are two kinds of version mismatch, and in both the daemon answers and
then closes the connection:

```
> {"v":2,"id":1,"method":"hello"}
< {"v":1,"id":1,"error":{"code":"version_mismatch","message":"peer speaks protocol v2, this side speaks v1; upgrade the older side"}}
> {"v":1,"id":1,"method":"hello","params":{"version":2}}
< {"v":1,"id":1,"error":{"code":"version_mismatch","message":"client speaks protocol v2, daemon speaks v1; use matching pelican client and daemon versions"}}
```

## Errors

`error.code` is stable and machine-readable. `error.message` is for people.
An error for a line whose id could not be read uses `id: 0`.

| Code | Meaning |
| --- | --- |
| `bad_request` | Not JSON, not an object, missing `v`, or a malformed field |
| `bad_params` | Missing or invalid params (name, path, topic, size...) |
| `unknown_method` | No such method |
| `version_mismatch` | Different protocol version (connection closed) |
| `handshake_required` | Request sent before `hello` |
| `line_too_long` | Line over `max_line` (connection closed) |
| `not_found` | No such instance or file |
| `exists` | Instance name already taken |
| `not_implemented` | The module that serves this is not built yet. The message names the module, e.g. `instance: register is not implemented yet in this build` |
| `invalid_state` | Lifecycle move not allowed now (e.g. exec on an evicted instance) |
| `limit_reached` | Budget, instance count or queue limit hit. Governor rejects name a reason: `admission_disabled`, `starved_timeout`, `never_fits`, `slot_shortfall` |
| `too_large` | Payload over a limit |
| `permission_denied` | Peer not allowed (id 0, connection closed), admin-only method, an instance owned by another uid, a reserved or lifecycle topic, or the module was refused access. See [Authorization](#authorization) |
| `peer_rejected` | The daemon refused this process itself: it runs inside the pelican cgroup tree or another pid/user namespace, or its identity could not be verified (id 0, connection closed) |
| `not_applied` | `config.reload` loaded a valid config, but a setting it changed is not live; the message lists each one and why (see [config.reload](#configreload)) |
| `apply_pending` | `config.reload` loaded a valid config and nothing failed, but some settings are pending (see [config.reload](#configreload)) |
| `busy` | Too many connections |
| `unsupported` | Not possible on this host or build (e.g. `exec` while the isolation rung is unknown) |
| `timeout` | Handshake, idle or unfinished-request deadline passed (connection closed) |
| `shutting_down` | Daemon is stopping. Pending awaits and execs end with this |
| `internal` | Anything else, e.g. out of memory |

The CLI prints `pelican <cmd>: <message> (<code>)`. It exits with 2 for
`not_implemented` and 1 for any other error.

## Methods

Wire names match the CLI words. `config.reload` is the one name with a dot.
Sizes are in bytes and durations in milliseconds.

### ping

```
> {"v":1,"id":2,"method":"ping"}
< {"v":1,"id":2,"result":{"pong":true,"uptime_ms":5021}}
```

### status

```
> {"v":1,"id":3,"method":"status"}
< {"v":1,"id":3,"result":{"daemon":{"pid":4242,"version":"0.6.0-alpha.1","uptime_ms":812,"socket":"/run/pelican/pelican.sock","connections":1,"waiters":0},
   "mode":"root","rung":"full","budget":6442450944,"used":73400320,"active":1,"total":3,"data_dir":"/var/lib/pelican",
   "degraded":["store: journal unavailable (not implemented); events are not durable"],
   "launch":{"ok":true}}}
```

`degraded` lists modules that are stubs or failed at startup. The daemon keeps
running without them.

`launch` (jf2-quota): `{"ok":true}` when full instance launches work, else
`{"ok":false,"reason":"..."}`: an unusable uid range (`uid range: ...`) or a
failed startup launch probe. Installers and monitors decide on this field,
not on the wording of `degraded`.

`turns` (card a2-admit, when the backend runs agent turns): `live`, `limit`
(K), `queued`, `max_queued`, `k_memory`, `k_cpu`, `binding`
(`config`\|`memory`\|`cpu`), learned `m_live` (bytes), `c_turn_ms`,
`t_turn_ms`, `learned_turns`, `cpus`, `cpu_psi` / `memory_psi` (full avg10
%, null = unknown) and `gate` (`open` or why turns wait). The same numbers
appear as `turns: ...` lines in `details`.

### metrics

Compact numbers for `pelican top` and `pelican metrics` (card c4-top). Any
admitted peer may call it; rows are filtered like `list` (a non-admin gets
only instances it owns, `hidden` counts the rest), while `host` and
`counters` are host-wide, unless `[metrics] host_totals_for_owners = false`
and the peer is not an admin: then `scoped` is true, `host` keeps only
uptime, restarts, K and the peer's own live/queued turns and instance
count, `counters` keeps only the peer's own gateway totals, and `hidden` is
0. Optional param `rows` (bool, default true): false drops the rows (header
numbers only). The backend side is collected at most once a second and
shared by every caller in that window.

```
> {"v":1,"id":5,"method":"metrics"}
< {"v":1,"id":5,"result":{"now_ms":1764427000000,
   "host":{"mem_total":8326909952,"mem_available":3516227584,"swap_total":8589930496,"swap_used":3410550784,
           "budget":6442450944,"used":1032192,"psi_cpu":45.7,"psi_mem":1.9,"psi_io":25.5,
           "live_turns":1,"turn_limit":19,"queued_turns":0,"wait_p50_ms":0,"wait_p95_ms":0,
           "storage_used":0,"storage_limit":64424509440,"instances":2,"uptime_ms":2183,"restarts":0},
   "counters":{"turns":[[1,0,0,0,0],[0,0,0,0,0],[0,0,0,0,0]],"wait_buckets":[1,0,0,0,0,0,0,0,0,0,0,0],
               "wait_sum_ms":0,"wait_count":1,"tokens":[5321,0,0],"requests":[2,0,0]},
   "cols":["name","owner","kind","state","mem","mem_max","cpu_usec","storage","storage_max","tokens_today","tokens_in","tokens_out","requests","last_turn_ms"],
   "rows":[["ia",0,"claude","turn",1048576,201326592,151000,0,67108864,5321,5000,321,2,1764426999000]],
   "hidden":0,"per_instance":true,"states":[0,1,0,0,0,0,0,0,1,0],"tokens_today":5321,"scoped":false}}
```

- `host`: `/proc/meminfo` (bytes), the pool (`budget` = `host.memory`,
  `used` = the pelican cgroup's `memory.current`), host-wide PSI some avg10
  (%, `null` = unknown), turns live / K / queued, queue wait p50/p95 (ms,
  over the last 1024 starts and the turns still waiting), measured instance
  storage and `host.storage`, uptime and daemon restarts.
- `counters.turns[kind][result]`: kind order `claude, codex, other`; result
  order `ok, failed, error, timeout, cancelled`. `wait_buckets`: turns per
  queue-wait bucket with upper bounds 0.1, 0.5, 1, 2, 5, 10, 30, 60, 120,
  300, 600 s and +Inf (not cumulative). `tokens` / `requests`: gateway
  totals per kind, destroyed instances included.
- `rows`: arrays in `cols` order (about 120 bytes each, so 1500 instances
  fit one line). `state`: `running turn queued parked reclaimed hibernated
  evicted frozen-storage idle failed`. `cpu_usec` is the instance cgroup's
  cumulative `usage_usec` (CPU % comes from two samples). A newer daemon may
  append columns; clients ignore extra ones.
- `states`: instances per state in the order above, and `tokens_today`:
  gateway tokens today, both over every instance the totals cover (all, or
  the caller's own when `scoped`), so counts need no rows. Absent from an
  older daemon: count the rows.

The Prometheus text (`pelican metrics`, `[metrics] listen`) is rendered from
the same snapshot (`src/protocol/metrics.zig`); docs/INSTALL.md lists the
families.

### list

```
> {"v":1,"id":4,"method":"list"}
< {"v":1,"id":4,"result":{"instances":[{"name":"web","state":"active","image":"base","memory_current":1048576,"memory_max":268435456,"last_active_ms":1764427000000}]}}
```

States: `created active idle awaiting evicted destroyed`. `last_active_ms` is
wall-clock milliseconds since the epoch, and 0 means never active.

When the instance's last run was killed by the kernel OOM killer (its
cgroup's `memory.events` oom_kill rose), the row has `last_exit: "oom"` until
the next start, also after a daemon restart; a program instance's row then
also has `last_result`: `{"ok":false,"code":"oom","message":"out of memory:
killed by the kernel OOM killer (signal 9) at its memory_max 64 MiB",
"ended_ms":...}` (the signal part only when the daemon saw the exit). `pelican
list` shows such an `idle` instance as `oom-killed`, and `pelican status
<name>` prints `last exit: failed (oom), ...: <message>`. The
`<name>.failed` event for that end carries the same `message`.

Each row also carries the storage quota: `storage_used` (bytes, last
measurement), `storage_max` (bytes, 0 = unlimited), `storage_mode` (`soft`
or `hard`), `storage_scanned_ms` (wall ms of the measurement, 0 = not yet)
`storage_inodes`, `storage_exceeded` (bool), and when over `storage_reason`
(`storage_max`, `inodes_max`, `scan failed: ...`, `host.storage exceeded`)
and `storage_action` (`frozen`, `evicted`, `refused`). An agent instance's
row also has `agent` (`claude` or `codex`), `turn` (`running`, `finishing`
(its result is out, its process tree is exiting), `queued` or `idle`; `pelican list` shows `idle`/`running`/`queued` as its STATE for an
agent instance whose `state` is `created` or `active`, plus an AGENT
column) and `agent_usage`: `requests`,
`input_tokens`, `output_tokens` counted at the credential gateway over all
its turns, `day_tokens` (today, UTC) and `max_tokens_per_day` when set. `exec`, `resume` and a
non-empty `write` of a stopped instance fail with `limit_reached`; so do
`spawn` and `resume` once the measured total reaches `host.storage`.

### spawn

| Param | Type | Notes |
| --- | --- | --- |
| `name` | string | required, `[a-z0-9-]{1,63}` |
| `image` | string | optional image name |
| `memory_max` | int | bytes; default `instance.memory_default` (or the profile's `memory_max`), must lie within `instance.memory_min`..`memory_max` (with a profile: its `memory_min`..`memory_max`, clamped to those) |
| `cpu_weight` | int | 1..10000; overrides the profile's |
| `profile` | string | optional (feature `profiles`, dx-profiles): a `[profiles.<name>]` of the daemon's config; default `instance.profile` ("" = none, the v0.2 `[instance]` values). Unknown: `bad_params`. A profile whose `memory_min` can never fit the governor's pool, or a `hibernate = false` profile whose floor plus the other non-evictable instances' floors exceeds the pool: `limit_reached` |
| `lifecycle` | string | optional (feature `lifecycle`, dx-lifecycle): a `[lifecycle.<name>]` of the daemon's config or a built-in mode name (`ephemeral`, `persistent`, `reactive`, `resident`, `scheduled`, `manual`); default the profile's `lifecycle`, else `instance.lifecycle` ("" = none: persistent, v0.2 behaviour). Unknown: `bad_params`. `scheduled` without `argv`: `bad_params`. `resident` whose floor plus the other non-evictable floors exceeds the pool: `limit_reached` |
| `argv` | string[] | optional; when given, the instance is launched and its state becomes `active` |
| `agent` | string | optional, an adapter name: `claude`, `codex` or an `[agents.<name>]` table of the daemon's config (dx-harness); a per-turn agent instance (see `turn`); refused together with `argv`; an unknown name is `bad_params` naming the configured adapters |
| `model` | string | with `agent`: the model passed to the CLI (default: the CLI's own) |
| `tools` | string[] | with `agent`: claude `--allowedTools` (default `Bash,Edit,Write,Read,NotebookEdit,WebFetch,WebSearch`; codex ignores it) |
| `mcp` | string[] | with `agent` (d5-mcp): MCP servers, each `<name>=<spec>`; spec = a command line (stdio, split on whitespace), an `http(s)://` URL (remote streamable HTTP), or a JSON object `{"command","args","env"}` / `{"url","headers"}`. Name `[A-Za-z0-9_-]{1,64}`, at most 32 |
| `hooks` | string | with `agent`: hooks JSON in the Claude Code schema, bare (`{"PostToolUse":[...]}`) or `{"hooks":{...}}`; at most 16 KiB |
| `settings` | string | with `agent`: a settings fragment, a JSON object merged into claude's `settings.json` / rendered into codex's `config.toml`; security keys are refused (`bad_params`, the message names the key); at most 16 KiB |

With a profile, the resolved values (memory_min/max, storage_max, cpu_weight,
cpu_max, pids_max, swap_max, hibernate, lifecycle, network) are recorded in
the instance's `profile` file before the reply and are its limits from then on:
a daemon restart or re-adopt keeps them; `config reload` re-resolves them
against the new config and applies what changed live (see INSTALL "Resource
profiles"). `list` / `status` rows carry `"profile":"<name>"` (absent = none).
`spawn {project}` (dx-secrets) joins a `[projects.<name>]` table: `bad_params` for an unknown
project, `permission_denied` unless the caller's uid (or user name) is a listed owner. Rows
carry `"instance_id"` (16 hex digits, fresh per spawn; what `instance:` grants name) and
`"project"` (absent = none).

With a lifecycle, the resolved policy (mode, idle_timeout, auto_resume,
eviction, grace, schedule, max_lifetime, keep_workspace, spawn time) is
recorded in the instance's `lifecycle` file before the reply; a daemon restart
reads it back and re-arms the timers from absolute times. `list` / `status`
rows then carry `"lifecycle":"<name>"`, `"lifecycle_mode":"<mode>"`,
`"next_transition"` (`destroy`, `hibernate`, `wake`, `resume on request`,
`hibernate when its run ends`, `none (resident)`, `none (manual)`, ...) and
`"next_transition_ms"` (wall ms; absent = on an event). A turn or exec on a
hibernated instance resumes it first when its policy's `auto_resume` holds
(reactive by default) unless the request's `wake` says otherwise; `manual`
(and `auto_resume = false`) refuse a turn on an evicted instance with
`invalid_state` until `resume`. Lifecycle stops publish
`<instance>.lifecycle.hibernated` / `<instance>.lifecycle.destroyed`; each
schedule tick publishes `<instance>.schedule.tick`.

`status` (card dx-sched, feature `"scheduler"`) carries
`"scheduler":{"policy":"fair-share"|"priority"|"deadline"|"bin-packing"|"reserved"|"external","reservations":N,
"external":{"status":"none"|"ok"|"timeout"|"unreachable"|"garbage"|"oversized"|"stale","active":bool,
"accepted":N,"refused":N,"dropped_ids":N,"clamped_weights":N,"last_ms":wall_ms}}` and a details line
`scheduler: policy <p>; external <status> (<a> accepted, <r> refused)[; fair-share decides]`.
`metrics` (text) adds `pelican_scheduler_policy{policy}`, `pelican_scheduler_external_status{status}`
and `pelican_scheduler_external_proposals_total{result="accepted"|"refused"}`.

`agent`, `model`, `tools`, `mcp` (parsed), `hooks` (normalized) and
`settings` are recorded in the instance's `agent.json` (daemon-owned, next
to its workspace) before the reply; the whole record is capped at 60 KiB.
`pelican spawn --instructions FILE` is client sugar: after the spawn it sends
a `write` of the file to `CLAUDE.md` (claude) or `AGENTS.md` (codex).

```
> {"v":1,"id":5,"method":"spawn","params":{"name":"web","memory_max":268435456,"argv":["sleep","600"]}}
< {"v":1,"id":5,"result":{"name":"web","state":"active","image":"","memory_current":0,"memory_max":268435456,"last_active_ms":1764427000000}}
```

### exec (streamed)

Runs `argv` inside a running instance. The daemon streams `chunk` messages as
output arrives, then sends the exit code. Exec fails closed:

| Rung | Behaviour |
| --- | --- |
| unknown (host probe unavailable) | refused, `unsupported` |
| `full`, `light` | enters the instance; needs `stdout_fd`/`stderr_fd` from the isolation module, else `unsupported` (never a host fallback) |
| `limits_only` | host exec, only if config `security.allow_host_exec = true` (default false) AND the caller is root or the daemon's own uid (never a `pelican` group member); else `permission_denied` |

A host exec is NOT a security boundary. It starts with clone3
`CLONE_INTO_CGROUP` directly inside the instance cgroup (if that fails,
nothing runs), drops to uid/gid 65534 when the daemon is root, sets
`no_new_privs`, gets a minimal env (`PATH`, `HOME=/`) and cwd = the instance
workspace. Without an instance cgroup it is refused (`unsupported`).

```
> {"v":1,"id":6,"method":"exec","params":{"name":"web","argv":["/bin/sh","-c","echo hi; echo oops >&2; exit 3"]}}
< {"v":1,"id":6,"chunk":{"stream":"stdout","data":"aGkK"}}
< {"v":1,"id":6,"chunk":{"stream":"stderr","data":"b29wcwo="}}
< {"v":1,"id":6,"result":{"exit_code":3}}
```

A process killed by a signal reports `{"exit_code":137,"signal":9}`
(128 + signal). If the exit status cannot be collected, the final reply is an
`internal` error, never an exit code. If the client disconnects (or the
daemon stops), the process is killed through its pidfd and reaped.
`pelican exec` exits with the child's exit code.

### turn (streamed)

One agent turn in an instance spawned with `agent` (card a2-turn). The
daemon runs the instance's CLI once, headless (`claude -p --resume <id>` /
`codex exec resume <id>`), inside the instance with the same isolation as a
launch (rung, cgroup, Landlock, seccomp), stdin `/dev/null`, cwd the
workspace. Between turns the instance runs no process.

| Param | Type | Notes |
| --- | --- | --- |
| `instance` | string | required (`name` is accepted too) |
| `prompt` | string | required unless `prompt_upload`; 1 byte .. `limits.max_prompt` (default 124 KiB = 126976 bytes: one argv element, under the kernel's 128 KiB MAX_ARG_STRLEN), no NUL |
| `prompt_upload` | string | instead of `prompt`: a committed prompt upload (see `upload.*`), up to `limits.max_prompt_upload`; claude and codex get it on stdin, an `[agents.<name>]` adapter per its `prompt` mode (an argv adapter takes at most 124 KiB: `too_large`) |
| `wake` | bool | optional; resume a hibernated instance first (see Auto-wake) |
| `timeout_s` | int | optional, at most `limits.max_turn_timeout` (6 h; more is `bad_params`); default the connection's `hello.limits.turn_timeout_ms`, else `limits.turn_timeout` / `agents.turn_timeout` (10 min). At the deadline the turn's whole process tree is killed (`cgroup.kill` on the instance cgroup) |
| `deadline_ms` | int | optional (card dx-sched): start within this many ms of the request (at most 7 days). Only `[scheduler] policy = "deadline"` orders by it (earliest first; a turn without one counts as due 5 min after it was queued, and no deadline counts later than that, so nothing starves). Other policies ignore it |
| `detach` | bool | optional (card a2-admit). The reply comes at once: `{"instance","detached":true,"state":"queued"\|"running","position"?}`; the turn runs on with no client (events still reach `await`s) |

Admission (card a2-admit): only K turns run at once on the host
(`[governor] max_live_turns`, auto by default). A turn that has no slot yet,
or whose instance is already running a turn (one at a time per instance), is
accepted and queued: the client first gets an event
`<instance>.turn.queued` (payload `position` (1-based place in dispatch
order: round-robin across instances, FIFO inside one; an estimate, since a
busy instance or a head that does not fit memory goes later),
`queued`, `live`, `limit`, `why`, `detached`), later
`<instance>.turn.started` (`waited_ms`, `live`, `limit`, `detached`), then
the agent events below as usual. While it waits and its place changes,
it gets the `queued` event again with `"update":true`. Updates go out in
one batched pass over the queue at most once a second, at most 256 per
pass (the rest in the next passes), so a long queue costs the daemon
little. `why` is `waiting for this instance's current turn (one turn at
a time per instance)` when the instance itself is busy. Both also go to
matching `await`s. The
queue is FIFO per instance and round-robin across instances. Closing the
connection cancels a queued (or running) turn unless `detach`. A turn queued
longer than `governor.queue_timeout` fails with `timeout`. A queued turn
belongs to the instance it was queued for: if that instance is destroyed
(even if a new one of the same name is spawned), hibernated or stopped for
storage while the turn waits, the turn is dropped with an error
(`invalid_state` / `limit_reached`) and never runs. Any queued turn that
fails, times out, is dropped or is cancelled (its client disconnected)
before starting also sends `<instance>.turn.error` (`code`, `message`,
`detached`) to its owner's `await`s, attached or detached, so a follower
(`await --until result`) always sees an end; an attached client gets the
error reply as well. Turns are dispatched by the daemon loop after it has read
its input, never while the request is being handled; a turn that starts at
once gets no `queued` event. `why` may also say the pelican cgroup lacks
the memory headroom (`memory.max - memory.current`) for even one turn: then
the first turn waits too.

A running turn the pool starves (card jf2-mem: its memory.high below both
the instance's memory_max and its applied memory.max, under 10% of one CPU in user time,
and pressing on memory.high: memory.events `high` rising or memory.pressure
full avg10 40% or more) sends `<instance>.turn.stalled` (`instance`,
`reason`, `stalled_ms` 20000, `fails_in_ms` 100000) to its owner's `await`s
after 20 s. After 120 s, once no idle resident can be evicted and no older
turn holds room it does not use, its process tree is killed and the turn
fails with `turn_failed`, message
`turn stalled: out of memory headroom (pool X MiB, instance <name> at Y MiB
of memory.high Z MiB, memory_max M MiB; memory.pressure full P%)`.

Refusals: over its storage limit or host.storage (`limit_reached`, as for
`exec`), not an agent instance or hibernated with `pelican hibernate`
(`invalid_state`; resume it first), the queue full (`limit_reached`: `governor.max_queued_turns`, or 64
MiB of queued prompts), too many running or queued turns on this connection
(`limit_reached`), CLI binary not found (`not_found`), no credential
configured for the agent (`bad_params`, before queueing: `no API key
configured for claude: set [agents.creds] claude_api_key_file ...`; a
legacy `[agents] <kind>_base_url` counts as configured), unsafe key file
(`permission_denied`), a key file the daemon cannot open
(`not_found`/`permission_denied`, naming the key, the path and the
errno), the rungs' exec gates as for `exec`. `exec` on an agent instance
is refused (`invalid_state`): no process runs between turns; copy files in
with `write` (a tarball, unpacked by a turn). Checks that need
no slot run before queueing; the rest when the turn starts.

Hibernation and restarts (card jf2-turn): an agent instance runs no
program, so having no process between turns is its idle state. An instance
the user hibernated (`hibernate`) stays so until `resume`; one the daemon
evicted (idle, memory pressure, quarantine) is resumed by its next turn,
which says so in a `notice` event. A daemon restart (SIGTERM or SIGKILL)
keeps idle agent instances as they are: their next turn needs no resume. A
turn that was running when the daemon died is not adopted: at the next
start its whole tree is killed (`cgroup.kill` on the instance cgroup, or its
crash-recovery pid record when the instance has no cgroup) and it is
recorded as failed with a journaled event `<instance>.agent.result`
`{"ok":false,"error":"daemon restarted","message":...}`; nothing of it is
saved and the next turn runs normally.

While it runs the daemon streams `event` messages (same `id`), each also
delivered to matching `await`s of the instance's owner and admins (not
journaled). Topic `<instance>.agent.<kind>`, payload always has `instance`
and `agent`:

| kind | payload |
| --- | --- |
| `session` | `session` (the CLI session id), `resumed` (bool) |
| `text_delta` | `text` (claude only: every turn runs `--include-partial-messages`, so the reply arrives as it is written; codex `exec --json` prints whole messages only, so codex turns send no `text_delta`) |
| `text` | `text` (a whole assistant message; after claude's deltas it repeats them) |
| `tool_use` | `id`, `name`, `input`: always a JSON object. Claude: the tool's input (a non-object is wrapped as `{"value":...}`). Codex: `{"command":"..."}` for a shell command, else the whole item. Over 64 KiB: `{"pelican_truncated":"<first 64 KiB>"}` |
| `tool_result` | `id`, `output`, `is_error` |
| `usage` | from the CLI: `input_tokens`, `output_tokens`, `cache_read_tokens`, `cache_write_tokens`, `cost_usd` (claude). Once more at the end of a turn that used the credential gateway, with `source: "gateway"`: this turn's `requests`, `input_tokens`, `output_tokens`, `refused`, the instance's `total_requests`, `total_input_tokens`, `total_output_tokens`, today's `day_tokens` (the instance's, all sessions), `session_day_tokens` (this session's) and `max_tokens_per_day` (when set) |
| `result` | `ok`, `message` (the CLI's end of turn: claude's final text; codex prints none, so its last agent message is used). A turn the credential gateway refused for the daily budget: `ok` false and `message` `pelican: daily token budget for instance X reached (max_tokens_per_day=N); resets at 00:00 UTC (the agent said: ...)`. dx-secrets scope budgets answer the agent's HTTP call itself with 429 and `daily token budget for <scope> reached (N tokens per day)` or `daily request budget for <scope> reached (N requests per day)`, `<scope>` being `provider P`, `project J on P` or `instance I on P` |
| `progress` | `data` (any JSON, at most 64 KiB serialised): a pelican-jsonl harness's `progress` line (dx-harness; never sent by claude or codex) |
| `notice` | `message` (retries, codex errors, dropped over-long lines, a stored session dropped or a lost one retried fresh, the instance resumed for this turn, events dropped for a slow client: then also `dropped`) |
| `error` | `reason`, `message` (the turn failed; sent before the error reply) |

`agent` is the adapter name (identical to the v0.2 kind for claude and
codex). A custom adapter's harness prints pelican-jsonl v1 (one JSON object
per line with field `t`: `hello` (`pelican: 1`), `session` (`id`), `text`
(`text`, `delta?`), `tool_use` (`id`, `name`, `input`), `tool_result` (`id`,
`output`, `is_error?`), `usage`, `notice` (`message`), `progress` (`data`),
`result` (`ok`, `message?`); see ADR 0002 §2) or plain text (each line is a
`text_delta`; with `result = "exit-code"` the turn's `result` is `ok` when
the process exits 0 and its `message` is the last 64 KiB of stdout).

Strings are cut at 64 KiB and the instance's gateway placeholder token is
replaced by `[REDACTED]` (the real key never reaches the instance). The CLI's stdout is parsed line by line with a 256 KiB line
cap. Each event's `seq` comes from the same allocator as journaled events
(one seq space, never reused, also not after a restart). A turn client that
falls behind never gets its turn killed: once 4 MiB (half the per-connection
output cap) wait unsent, its `text_delta`, `text`, `tool_use`,
`tool_result` and `usage` events are dropped (text deltas coalesced, up to
256 KiB), and when it is back under 1 MiB, or before the next `session`,
`result`, `error` or `notice` event (never dropped), it gets the coalesced
text as one `text_delta` with `"coalesced":true` and a `notice` with
`dropped` (the count). A streaming `await` (`count` 0) that falls behind
is treated the same way instead of being disconnected: its droppable turn
events are dropped (text deltas coalesced, up to 256 KiB), and before its
next non-droppable event or its final reply it gets the coalesced
`text_delta` and a `notice` ("this await fell behind ..."), each only if
its topic pattern matches.

Compatibility (jf2-author): `tool_use.input` changed from a string to a
JSON object (codex: `{"command":"..."}`); a client that printed it as a
string must serialise the object. `list` rows of agent instances gained
`turn` and `last_result`.

The final reply when the CLI printed a result:

```
> {"v":1,"id":9,"method":"turn","params":{"instance":"helper","prompt":"add a README"}}
< {"v":1,"id":9,"event":{"topic":"helper.agent.session","source":"pelican","seq":41,"payload":{"session":"d392...","resumed":true,"instance":"helper","agent":"claude"}}}
< {"v":1,"id":9,"event":{"topic":"helper.agent.text","source":"pelican","seq":42,"payload":{"text":"Done.","instance":"helper","agent":"claude"}}}
< {"v":1,"id":9,"result":{"instance":"helper","agent":"claude","ok":true,"message":"Done.","session":"d392...","session_saved":true,"exit_code":0,"duration_ms":2310,"tool_calls":1,"usage":{"input_tokens":200,"output_tokens":100,"cache_read_tokens":0,"cache_write_tokens":0}}}
```

A turn that used the credential gateway also carries `gateway` in its
result: the same object as the `source: "gateway"` usage event.

`ok` is the CLI's own verdict. A CLI that exits without a result is
`turn_failed` with the exit code or signal and the last 4 KiB of its stderr;
one the kernel OOM-killed (the instance cgroup's `memory.events` oom_kill
rose) says `killed: out of memory (memory_max <N> MiB)`; a full data dir
(ENOSPC, EDQUOT) is `limit_reached` with `no space left on device (data dir
<path>)`; a deadline is `timeout`. Once the CLI exits, its pipes get 2 s (tool
children still writing); then whatever is left is killed and the turn
completes normally. If the instance is hibernated, destroyed or stopped by
a storage verdict during a turn, the turn's tree is killed and reaped first,
a `result` event `{"ok":false,...}` is sent and the reply names the cause:
`turn stopped: instance killed for running out of memory (memory_max <N>
MiB)` (`turn_failed`) when the kernel OOM-killed it and the governor
evicted it, `turn stopped: evicted by the governor: <reason> (...)`
(`invalid_state`) for another eviction, else `turn stopped: instance
stopped (hibernated, destroyed or evicted)` (`invalid_state`); nothing is
saved. Exception: when the CLI had already reported success (journaled as
the turn's `agent.result` with `ok:true`) before the stop, the agent's work
is done and the stop only killed leftover processes, so the turn succeeds:
the reply is the usual result with `stopped_after_result` naming the cause,
and the session is saved if the instance still exists. A session id the CLI prints that
is not `[A-Za-z0-9._:-]{1,128}` (no leading `-`) fails the turn
(`turn_failed`) and is never saved. A cancelled turn (client gone, daemon stopping) is
killed. The CLI session id is saved in `agent.json` only when the CLI can
resume it: the turn reached a result, or the CLI's session file exists in
the agent home (claude `.claude/projects/<cwd-key>/<id>.jsonl`, codex
`.codex/sessions/<Y>/<M>/<D>/rollout-<time>-<id>.jsonl`); otherwise a
`notice` says it was not saved. A stored session whose file is gone is
dropped when the next turn starts (`notice`; that turn starts fresh). If the
CLI still answers that it has no record of the session ("No conversation
found" and the codex equivalents), it is cleared and the same turn is retried
once with a fresh session (`notice`), the reply being the retry's. During a
turn the gateway usage is saved to `agent.json` every 5 s, so a daemon crash
cannot refund the day's token budget. Hibernate and resume keep the session. `pelican turn` exits 0 when `ok`, 1 otherwise, 124 on a
timeout.

### upload.begin, upload.data, upload.raw, upload.commit, upload.abort (feature `uploads`)

Streamed uploads: a prompt larger than `limits.max_prompt` (124 KiB: one
argv element) or a workspace file larger than one `write`.

| method | params | reply |
| --- | --- | --- |
| `upload.begin` | `purpose` (`"prompt"` or `"file"`), `size` (total bytes); file: `instance`, `path` (workspace-relative) | `{upload, offset: 0, size, purpose}` |
| `upload.begin` (resume) | `resume`: an upload id of yours | `{upload, offset, size, purpose}`: continue at `offset` |
| `upload.data` | `upload`, `data` (base64, ≤ `max_data`), `offset?` | `{upload, offset}` (bytes received so far) |
| `upload.raw` | `upload`, `raw_len` (≤ `limits.max_raw_write`), `offset?`; then `raw_len` raw bytes | `{upload, offset}` |
| `upload.commit` | `upload` (all `size` bytes received) | file: `{upload, size, instance, path}`; prompt: `{upload, size}` |
| `upload.abort` | `upload` | `{upload, aborted: true}` |

- A chunk's `offset`, when given, must equal the daemon's offset
  (`bad_params` "chunk offset N does not follow: the daemon has M bytes"):
  a client that lost a reply resends from the daemon's offset.
- File chunks go to `<dir of path>/.pelican-upload-<n>.part` as they arrive,
  each through the same path checks and storage quota as `write`: a chunk
  that would pass the instance's storage limit ends the upload
  (`limit_reached`, "upload uN stopped and removed", temp file removed).
  `upload.commit` renames the temp file onto `path` (replacing a file there).
- A prompt upload is held in daemon memory (≤ `limits.max_prompt_upload`,
  counted with queued turns against `limits.max_queued_prompts`), then used
  once by `turn {"instance": .., "prompt_upload": "<id>"}` instead of
  `prompt`. The daemon gives such a prompt to claude or codex on stdin (to an adapter by its `prompt` mode).
- A disconnect parks the connection's uploads (an `upload.raw` body cut
  short is discarded; the offset stays at the last whole chunk). The same
  user resumes from any connection with `upload.begin {resume}` within
  `limits.upload_resume` (default 10 min); after that the temp file is
  removed. At most `limits.max_uploads` uploads are open per connection;
  `size` is at most `limits.max_upload` (file) / `max_prompt_upload` (prompt).

### exec detach and proc.attach (feature `durable`)

`exec` takes three more optional params: `detach` (bool), `proc` (a name,
`[A-Za-z0-9._-]{1,64}`, not starting with `-` or `.`), `wake` (bool, below).

- `exec {"detach": true, "proc": "build"}` answers at once with
  `{"instance", "proc", "state": "running"}`; the process runs on, its output
  kept in a ring of `limits.proc_ring` bytes (oldest output dropped first).
  Without `proc` the name is `p<n>`. A running name is `exists`. At most
  `limits.max_durable_procs` per instance (an ended one is dropped first to
  make room, else `limit_reached`).
- An attached `exec` with `proc` is durable too: if its client disconnects it
  keeps running instead of being killed. With `on_disconnect = "detach"`
  (config or hello ask) every plain exec of the connection survives a
  disconnect, but only one started with `proc` can be found again.
- `proc.attach {"instance", "proc", "since"?}` (streamed): replays the ring from
  byte offset `since` (default 0; clamped to the oldest byte kept) as
  `stdout`/`stderr` chunks, then streams live output, and ends with
  `{"exit_code", "signal"?}` like `exec`. Attaching from another connection
  takes the process over: the previous attach ends with
  `{"detached": true, "offset"}`. A process that ended is kept for 10 minutes
  for one last attach, which gets the rest of the ring and
  `{"exit_code", "offset", "proc"}`; then it is gone (`not_found`).
- Only the owner (or an admin) may attach. Durable processes are not kept
  across a daemon restart. This is an adapter over the exec path until the
  process table of ADR 0002 §1 (`proc.*`) lands; the wire contract stays.

### Auto-wake (feature `wake`)

`turn` and `exec` take `wake` (bool). With `wake: true`, or
`[limits] auto_wake = true` and no `wake: false`, a hibernated instance is
resumed before the request runs (as `pelican resume` would; a failed resume
is the request's error). Default: v0.2 behaviour (an explicitly hibernated
instance stays so until `resume`).

### read

| Param | Type | Notes |
| --- | --- | --- |
| `name`, `path` | string | path is relative to the instance workspace. Absolute paths, `..`, and any symlink or hardlink on the way are refused (`bad_params` / `permission_denied`); only regular files are read or written. The daemon opens with `openat2(RESOLVE_BENEATH\|RESOLVE_NO_SYMLINKS\|RESOLVE_NO_MAGICLINKS)` on the workspace dir fd |
| `offset` | int | default 0 |
| `length` | int | default and cap: `max_data` (512 KiB) |

```
> {"v":1,"id":7,"method":"read","params":{"name":"web","path":"notes.txt"}}
< {"v":1,"id":7,"result":{"data":"aGVsbG8K","offset":0,"length":6,"size":6,"eof":true}}
```

To read a larger file, the client sends more requests with a higher `offset`
until `eof` is true. `pelican read` does this for you and writes raw bytes to
stdout.

### write

There are two forms. Both accept `append: true`, and `home: true`: `path`
is then in the instance's agent home (a turn's `$HOME`) instead of its
workspace; only an empty write (a truncate, to free space in an instance
over its storage limit) is accepted with it, anything else is `bad_params`.

The base64 form fits in one line:

```
> {"v":1,"id":8,"method":"write","params":{"name":"web","path":"a.bin","data":"AAH/"}}
< {"v":1,"id":8,"result":{"written":3}}
```

The raw-with-length form carries binary data up to `max_raw`. The request
line has `raw_len`, and exactly that many raw bytes follow right after its
`\n`. These bytes are not JSON and not framed by lines.

```
> {"v":1,"id":9,"method":"write","params":{"name":"web","path":"big.tar","raw_len":5}}\n
> hello
< {"v":1,"id":9,"result":{"written":5}}
```

If `raw_len` is over `max_raw`, the daemon answers `too_large` and closes the
connection, because it cannot skip the body safely. `pelican write NAME PATH`
sends stdin this way.

### emit

| Param | Type | Notes |
| --- | --- | --- |
| `topic` | string | `[A-Za-z0-9._-]{1,127}`; `pelican.*`, `instance.*`, `host.storage*`, `<name>.completed`, `<name>.failed`, `<name>.agent.*`, `<name>.turn.*` and `<existing instance>.*` are reserved |
| `payload` | any JSON | optional |
| `source` | string | ignored; the server assigns it (`uid:<n>` for a socket peer). See [Authorization](#authorization) |

```
> {"v":1,"id":10,"method":"emit","params":{"topic":"review.flagged","payload":{"pr":7}}}
< {"v":1,"id":10,"result":{"seq":41,"durable":true,"delivered":1,"actions":0}}
```

`durable: true` means the event is fsynced: its journal frame and the
COMMIT boundary covering it are on disk, so it survives a daemon crash or a
power loss. Events are group-committed: the reply waits for the batch that
holds the event to be fsynced (normally a few ms, `journal.sync_interval_ms`).
`durable: false` means it is not known to be on disk: the journal is blocked
(e.g. disk full; the event, if it was journaled, is written once space is
freed and then survives) or the fsync did not land within 2 s. Either way
`seq` is the event's only seq: it is never handed out again, also not after a
restart or after the journal is moved aside (it may be absent from the
history if the daemon died before writing it). If not even a seq can be
recorded (the seq floor file cannot be written) the emit fails with an error
and the event is not delivered. Awaiters get the event as soon as it is
emitted, before it is fsynced. `delivered`
counts the awaiters that got the event. `actions` counts the `[actions]` rules
it matched.

### await (long-poll, streamed)

| Param | Type | Notes |
| --- | --- | --- |
| `topic` | string | exact topic, `prefix.*`, `prefix*`, or `*` |
| `timeout_ms` | int | optional; no timeout if absent |
| `count` | int | events to wait for; default 1; 0 = stream until timeout or disconnect |

```
> {"v":1,"id":11,"method":"await","params":{"topic":"review.*","count":2,"timeout_ms":30000}}
< {"v":1,"id":11,"event":{"topic":"review.flagged","source":"uid:0","seq":41,"payload":{"pr":7}}}
< {"v":1,"id":11,"event":{"topic":"review.passed","source":"uid:1000","seq":42,"payload":null}}
< {"v":1,"id":11,"result":{"events":2,"timed_out":false}}
```

On timeout the result is `{"events":N,"timed_out":true}`. `pelican await`
prints each event as one JSON line. It exits 0 if at least one event came and
124 if the wait timed out with none.

`pelican await --until result <name>` (client side) follows an agent
instance's turn to its end: it awaits `<name>.*` with `count` 0, then
checks with `list` that a turn is running or queued (`"turn"` in the row),
prints the turn as `pelican turn` does (or JSON lines with `--json`) and
stops at `<name>.agent.result` (exit 0 if `ok`, else 1) or
`<name>.turn.error` (exit 1). A result that arrived while `list` was asked
is processed before deciding. With no turn running or queued it reports
the row's `last_result` (the daemon keeps each agent instance's last
`agent.result` / `turn.error` in memory: `ok`, `code`, `message` cut to
512 bytes, `ended_ms` wall time; forgotten on destroy or respawn). Each
journaled `agent.result` (also the `daemon restarted` one a restart
records) is saved in `instances/<n>/last_result` (durably, before the turn
marker records its seq; a file that is not a regular file owned by the
daemon or is over 4 KiB is ignored) and loaded when the daemon starts, so `await`, `status` (`last turn:` line) and `list` still show it
after a restart: exit 0 if `ok`, else 1. With no last result known it
exits 3. A `--timeout` that runs out before the result exits 124, even
after events were shown.

### Instance environment: proc.* and session.* (features `proc`, `pty`, `sessions`; card dx-env)

An instance is an environment; processes inside it are named (ADR 0002 §1).
Every process joins the instance's namespaces: its program, or for an
instance without one (an agent instance) a small namespace anchor
(`pelican __anchor`, pid 1 of the instance's pid namespace, cgroup leaf
`init`) that the first process starts and that exits as soon as nothing else
runs in the instance. A per-turn agent instance with nothing else running
therefore holds 0 processes between turns. Each process lives in its own
cgroup leaf of the instance group: `p-<name>` (named processes), `x-<seq>`
(execs), `t-<session>-<seq>` (turns), `init` (the anchor).

| method | params | result |
|---|---|---|
| `proc.start` | `instance`, `name` (`[a-z0-9-]{1,32}`; not `main`, `init`, `x-*`, `t-*`, `a-*`), `argv`, `env?` (`["K=V"]`), `cwd?` (relative to /workspace), `restart?` (`never` \| `on-failure` \| `on-resume` \| `always`; `on-resume` and `always` also start it again when a hibernated instance is resumed, unless it was stopped with `proc.signal` TERM/KILL or exited 0 by itself (`always` restarts even that)), `pty?` (`{rows, cols}`, 1..1000: a terminal; never restarted) | `{instance, proc, state:"running"}` |
| `proc.list` | `instance` | `{procs:[{name, kind, state, pid?, started_ms?, exit_code?, signal?, attached, restarts, output_bytes, adopted?, tty?}]}`; the program (`main`) or anchor (`init`) first |
| `proc.resize` | `instance`, `proc`, `rows`, `cols` (1..1000) | `{}`; a terminal only |
| `proc.attach` (streamed) | `instance`, `proc`, `since?` (byte offset in the output ring) | `chunk`s (`stdout`; stdout and stderr interleaved), then `{exit_code, signal?, offset}` once the process exited and its output went out. Closing the connection detaches; the process runs on. A durable exec of that name (feature `durable`) is attached first. The attach is bound to the process it found: ownership is checked again on every output pump (`permission_denied` ends it), a process re-created under the same name is never streamed to it (`not_found` ends it), and destroying or hibernating the instance ends it with `{ended: "destroyed"\|"hibernated", offset}`. |
| `proc.input` | `instance`, `proc`, `data` (base64, ≤ `max_data`), `eof?` | `{written}` (what the pipe or pty took now; `eof` on a terminal sends ^D) |
| `proc.signal` | `instance`, `proc`, `signal` (`TERM`, `KILL`, `INT`, `HUP`, `STOP`, `CONT`) | `{}`; `KILL` takes the process's whole leaf; `TERM`/`KILL` cancel a restart |
| `session.open` | `instance`, `session` (`[a-z0-9-]{1,32}`), `agent`, `model?`, `tools?` | `{instance, session}` |
| `session.list` | `instance` | `{sessions:[{session, agent, model?, harness_session?, turn}]}` |
| `session.close` | `instance`, `session` | `{}` (busy while a turn runs in it) |
| `turn` | + `session?` (default `default`, or the instance's only session) | as before |

```
> {"v":1,"id":20,"method":"proc.start","params":{"instance":"helper","name":"web","argv":["python3","-m","http.server","8000"]}}
< {"v":1,"id":20,"result":{"instance":"helper","proc":"web","state":"running"}}
> {"v":1,"id":21,"method":"proc.attach","params":{"instance":"helper","proc":"web","since":0}}
< {"v":1,"id":21,"chunk":{"stream":"stdout","data":"U2VydmluZyBIVFRQ..."}}
```

- Output goes to a 1 MiB ring per process; `attach` replays from `since`
  (clamped to the oldest byte kept). At most 32 named processes per
  instance (exited ones are kept for `list` until the slot is needed).
- `exec` keeps its v0.2 contract and is now also allowed on agent instances
  (it starts the anchor). A turn on an instance whose anchor or program runs
  joins it (shared filesystem view, loopback and pid space); without one it
  runs in its own sandbox as in v0.2.
- A service's stdout and stderr go to `instances/<n>/procs/<name>.out`
  (restarted at 2 MiB; the ring keeps the tail), not a pipe: it survives a
  daemon restart. Each service has a launch record `procs/<name>.json`.
- Daemon restart (crash, upgrade, `kill -9`): an agent instance's anchor and
  services are re-adopted when the instance's launch record verifies (root:
  every process runs as its recorded host uid/gid) and each service's own
  record names the pid in its leaf (pinned by pidfd); a re-adopted service is
  listed (`adopted: true`), signalled and attached (its output file is
  replayed), but its stdin is gone, its exit status is unknown and it is not
  restarted. Terminals and services without a record are killed, as is a
  turn or exec the old daemon left (recorded as a failed turn). Until the
  re-adopted services end, new processes (`proc.start`, `exec`) are refused
  (their anchor cannot be joined: hibernate and resume for a fresh one) and
  a turn runs in its own sandbox beside them (a notice says so). A clean
  `pelican daemon stop` hibernates every instance, as before.
- Terminals: the daemon opens a pty pair (host `/dev/ptmx`, the slave by
  `TIOCGPTPEER`); the slave is the process's stdio and controlling tty
  (`TERM=xterm-256color`). Inside a full-rung rootfs the slave has no
  `/dev/pts` path (`tty` says "not a tty"; `isatty` is true).
  `pelican term <inst> [proc] [-- cmd]` attaches the local terminal in raw
  mode (window size followed, Ctrl-] detaches).
- A parked instance is woken before a process starts in it.
- `list`/`status` rows carry `procs` (live named processes), `sessions`
  and `anchor` (bool) when nonzero.
- `spawn` may carry `agent` and `argv` together (argv is the program, the
  agent its first session) and `session` (that session's name, default
  `default`).
- Checkpoints keep every session (`sessions.json`; `agent.json` holds the
  primary one for older daemons); restore puts each session's config and
  harness session back (usage counters stay); fork copies every session,
  each resuming as a fork.
- Not yet in this daemon: concurrent turns in different sessions of one
  instance (one turn at a time per instance, as in v0.2), per-process
  `limits`, `durable`/`log`. See ADR 0002 §1.

### gc (feature `gc`; card c4-gc)

Deletes agent session transcripts nothing will resume (see INSTALL, "Session
transcript GC"). Params: `instance` (optional; without it every instance the
peer owns, an admin gets all), `dry_run` (bool, default false: report only).
An instance the peer does not own is `permission_denied`; an unknown one
`not_found`. The daemon runs the same code every `[gc] interval`.

```
> {"v":1,"id":9,"method":"gc","params":{"instance":"helper","dry_run":true}}
< {"v":1,"id":9,"result":{"dry_run":true,"files":3,"bytes":147244,"instances":[
   {"instance":"helper","files":3,"bytes":147244,"live":2,"seen":7,"seen_bytes":2650000,
    "removed":[{"path":".claude/projects/-workspace/45956e1f-....jsonl","bytes":147211,
                "reason":"closed session past closed_session_keep_days"}]}]}}
```

Per instance: `files` / `bytes` removed (would be, in a dry run), `live`
transcripts kept and `seen` found (`seen_bytes`), `removed` the first 64
files with the rule that picked each (`closed session past
closed_session_keep_days`, `no live session, past transcript_keep_days`,
`over transcript_max_bytes_per_instance (oldest first)`), `skipped` (a
reason string, present when nothing was done: "a turn is running", "a
session record is unreadable", ...), `truncated` (the walk hit its entry
limit, the byte cap was not applied) and `failed` (files that changed or
could not be removed). `status` carries a `gc` object (`last_ms`,
`last_files`, `last_bytes`, `last_dry_run`, `files_total`, `bytes_total`) and
a `gc:` line in `details`; `metrics` carries `gc` totals and the Prometheus
text has `pelican_gc_files_removed_total`, `pelican_gc_bytes_freed_total` and
`pelican_gc_last_run_timestamp_seconds`.

### checkpoint, hibernate, resume, destroy

```
> {"v":1,"id":12,"method":"hibernate","params":{"name":"web"}}
< {"v":1,"id":12,"result":{"name":"web","state":"evicted"}}
```

- `checkpoint` saves the session and leaves the instance running; it also
  takes a named user checkpoint (below).
- `hibernate` checkpoints, stops the processes, evicts, and sets the state to `evicted`.
- `resume` restores the checkpoint, relaunches, and sets the state to `active`.
- `destroy` kills, removes the cgroup, purges the files, and unregisters.

### checkpoint (create, list, rm), restore, fork

User checkpoints (card d5-fork): a named copy of an instance's writable
state (overlay upper, workspace, agent home with the CLI session files, and
agent.json) under `<data>/instances/<name>/checkpoints/<checkpoint>/`.

```
> {"v":1,"id":20,"method":"checkpoint","params":{"name":"helper","checkpoint":"before"}}
< {"v":1,"id":20,"result":{"name":"helper","checkpoint":"before","created_ms":1796085996938,"bytes":61440,"entries":14,"reflinked":0,"copied":9,"session":"5d0c...","agent":"claude","state":"checkpointed before (generation 4)"}}
> {"v":1,"id":21,"method":"checkpoint","params":{"name":"helper","op":"list"}}
< {"v":1,"id":21,"result":{"name":"helper","checkpoints":[{"name":"helper","checkpoint":"before",...}],"bytes":61440}}
> {"v":1,"id":22,"method":"checkpoint","params":{"name":"helper","op":"rm","checkpoint":"before"}}
< {"v":1,"id":22,"result":{"name":"helper","checkpoint":"before","bytes":61440,"state":"removed"}}
> {"v":1,"id":23,"method":"restore","params":{"name":"helper","checkpoint":"before"}}
< {"v":1,"id":23,"result":{"name":"helper","checkpoint":"before","state":"active","session":"5d0c..."}}
> {"v":1,"id":24,"method":"fork","params":{"name":"helper","new":"helper2","checkpoint":"before"}}
< {"v":1,"id":24,"result":{"name":"helper2","from":"helper","checkpoint":"before","state":"created","bytes":61440,"uid":100007,"session_fork":"claude --resume --fork-session"}}
```

- `checkpoint` params: `name`, optional `checkpoint` (1..64 of
  `A-Za-z0-9._-`, not starting with `.` or `-`; default `c<N>`), optional
  `op`: `create` (default), `list`, `rm` (`rm` needs `checkpoint`). A
  checkpoint is taken only between turns (`busy` while a turn runs); a
  running program is frozen (`cgroup.freeze`) for the copy only and thawed
  right after (`frozen_ms` in the result says how long). Files are
  reflinked (FICLONE) where the filesystem allows, else copied; credential
  files of the agent home are left out, only `user.*` and
  `trusted.overlay.*` xattrs are copied. With no `checkpoint`, past `c999999999`
  the create is refused (`limit_reached`): give a name.
  `bytes` counts the allocated blocks of the copied trees. Refused with
  `limit_reached` when the instance's live usage + its checkpoints + the new
  one would pass `instance.storage_max`, when all instances + all
  checkpoints would pass `host.storage` (checked again after the copy with
  its real size), past min(1,000,000, `instance.inodes_max`) entries, or
  past 32 checkpoints per instance; `exists` for a name already taken. The create also writes the
  store checkpoint `checkpoint` always wrote.
- `restore` params: `name`, `checkpoint`. Stops the instance (a running turn
  is killed), copies the checkpoint into a stage beside the live trees and
  swaps upper, workspace and agent home in by rename (a failed copy changes
  nothing; a crash mid-swap is finished at the next daemon start; the live
  credential files are kept),
  puts the checkpoint's session back in agent.json (gateway usage counters
  stay), and resumes the instance if it was running. `state` is the state
  after it.
- `fork` params: `name` (source), `new`, optional `checkpoint` (default: the
  current state; `busy` while a turn runs). Creates `new` with the source's
  image, limits and agent config, owned by the caller, and copies the state
  into it. Root, full rung: `new` gets its own pool uid (`uid`) and copied
  files owned by the source's uid/gid are handed to it. Its gateway token is
  its own (minted by its first turn). An agent's first turn resumes the
  copied session as a fork: `claude --resume <id> --fork-session` or `codex
  exec fork <id>`, so it gets a new session id with the old history
  (`session_fork` names the form). Setuid/setgid bits are cleared and no
  credential file is copied. Instances with a program are refused
  (`unsupported`) in this build.
- Events (daemon only, to the instance's owner and admins):
  `instance.checkpointed` `{instance, checkpoint, bytes}`,
  `instance.restored` `{instance, checkpoint}`, `instance.forked`
  `{instance, from, checkpoint?}`.
- `list` rows carry `checkpoints` and `checkpoint_bytes` when an instance has
  any; `status` details have a `checkpoints: N (bytes)` line.
- `checkpoint` `op: "export"` / `"import"` (card p6-store, `[storage]`):
  the object is keyed by the instance's store identity (`instance_id`,
  never reused), not its name. Export answers `{name, checkpoint, backend,
  key, sha256, bytes, files, checkpoint_bytes, state: "exported"}`. Import
  is refused with `permission_denied` when the export's recorded owner is
  not the caller (admins excepted), `invalid_state` when the object's size
  or sha256 differ from its integrity record, `limit_reached` when it does
  not fit the storage budgets (checked before downloading), `bad_params`
  for an archive with device nodes / fifos or bad paths.
- p6-store: `list` / `status` rows carry `offload` (`"offloaded"` or
  `"transferring"`), `offload_bytes` and `offload_backend` when the
  instance's trees are on (or going to) the storage backend; the CLI's
  STATE column then shows that word. Ops on a `transferring` instance
  answer `busy`; exec, processes, `read`, `write` and uploads into an
  offloaded one answer `invalid_state` (resume first).
- p6-store: `resume` of an offloaded instance and `checkpoint` `export` /
  `import` reply when their transfer is done (it runs on a daemon worker;
  other connections are served meanwhile). The connection that asked reads
  no further request until that reply is sent, so pipelined requests keep
  their order.

### port.forward, port.close, port.list (feature `ports`, card dx-net)

`spawn` also takes `network` (string): a `[networks.<name>]` policy for the
instance (default: its profile's `network`, else `[instance.network]`, else
the legacy `[security] network`; `"default"` names that default policy
explicitly). Unknown names, a network whose `owners` list does not hold the
caller's uid, or a network with `unix_sockets = true` on a host whose rung is
not `full`, are refused (`bad_params`). The owners check runs on the
network actually resolved (the spawn's or the profile's). The name is
recorded in `instances/<id>/network` (the default policy as `default`, so a
launch never falls back to the profile's network). With `unix_sockets =
true` the launch needs a sealed image (see INSTALL: Networks); else the
spawn or launch fails naming the host bind path or the unsealed layer.

| Method | Params | Who |
| --- | --- | --- |
| `port.forward` | `instance`, `port` (1..65535), `auth` = `"token"` (default) or `"private"` | the instance's owner or an admin |
| `port.close` | `instance`, `port` | the instance's owner or an admin |
| `port.list` | `instance` (optional) | everyone; non-admins see their own instances' forwards |

The daemon listens on `[instance.ports] bind` (token, default 127.0.0.1) or
127.0.0.1 (private), port chosen by the kernel, and relays each connection to
`127.0.0.1:<port>` inside the instance's own net namespace. `token`: each
connection must send the 64-hex-character token and `\n` first, else it is
answered `pelican: wrong token` and closed (within
`[network] relay_handshake_timeout_ms`, default 3 s, from a separate pool of
`max_relay_handshakes` unauthenticated connections, at most min(8, max(1, N/4)) of them per
forward; past it:
`pelican: too many unauthenticated connections; retry`). `private`: only
connections whose loopback peer socket belongs to the instance owner's uid
are relayed (exactly one matching ESTABLISHED socket, IPv4 or v4-mapped IPv6;
an unreadable tcp or tcp6 table, a read error, the row cap or the handshake
timeout refuses).
An authenticated connection past `max_relay_connections` or the owner's
`max_relay_connections_per_owner` gets `pelican: relay connection limit
reached ...`. A token forward on a non-loopback `bind` is refused
(`permission_denied`) unless `[instance.ports] insecure_bind = true`. The
instance must be running (`invalid_state` otherwise); a forward stops
listening while the instance is stopped and listens again on the same address
when it starts. Mode `deny` refuses (`permission_denied`), mode `host` is
`unsupported`. Caps: `[instance.ports] max` per instance, `[network]
max_forwards` overall (`limit_reached`). All three answer
`{"forwards":[{"instance","port","auth","address","listening","token"?}]}`;
`token` only in the `port.forward` answer.

```
> {"v":1,"id":9,"method":"port.forward","params":{"instance":"web","port":8000,"auth":"token"}}
< {"v":1,"id":9,"result":{"forwards":[{"instance":"web","port":8000,"auth":"token","address":"127.0.0.1:41733","token":"9f0c...","listening":true}]}}
```

### config.reload

```
> {"v":1,"id":13,"method":"config.reload"}
< {"v":1,"id":13,"result":{"reloaded":true}}
```

Admin-only (root or the daemon's euid). `SIGHUP` to the daemon does the
same thing (it logs the outcome). The daemon compares the new file with
what is live (cgroup files, the governor, the launch policy of running
instances), so a setting stays reported until it really is live, and a
retry re-attempts it. Every setting not live is one of: `failed` (should be
live and is not), `pending` (becomes live by itself or after a restart) or
`unenforced` (this host or build cannot enforce it). Outcomes:

- Invalid file (or a bad action rule): error `bad_params`, message
  `config reload refused, old config kept: ...`. Nothing changes.
- Everything live: `{"reloaded":true}`, plus `"note"` listing `unenforced`
  settings the reload did not change (e.g. `host.swap` without swap
  accounting).
- Any `failed` setting, or an `unenforced` one this reload changed: error
  `not_applied`. Message: `config loaded, but these settings are not live:`,
  then one `  <key>: <why>` per line (failed first; `pending:` ones after).
- Otherwise, any `pending` setting: error `apply_pending`. Message:
  `config loaded; these settings are pending, not live yet:` and the list.
  Pending: a host.memory shrink until usage fits, launch-time settings
  (`security.network`, `security.egress_*`, `host.network_bandwidth`,
  `security.privileged`, `security.allow_host_exec`,
  `instance.memory_*`, `instance.cpu_weight`, `instance.storage_max`) while
  instances launched before the change run (named), restart-only settings.

In both error cases every other setting of the new file is in effect. The
CLI exits 1 for `not_applied` and 3 for `apply_pending`. `status` lists the
same in `details` (`not live: <key>: <why>` / `pending: <key>: <why>`) and
has `config_path`, the file the daemon reloads. The daemon also writes them
to `<run dir>/drift.json` (`{"items":[{"key","kind","reason"}]}`, 0644),
which `pelican doctor` shows. See INSTALL.md, "Changing settings on a
running daemon".

### shutdown

```
> {"v":1,"id":14,"method":"shutdown"}
< {"v":1,"id":14,"result":{"stopping":true}}
```

Admin-only (root or the daemon's euid). This is a graceful stop, the same as `SIGTERM`: every instance is
checkpointed and stopped, pending awaits and execs end with `shutting_down`,
and the socket and PID file are removed.

## HTTP API (card p6-api)

The same v1 protocol over HTTP/1.1, for an external control plane (a
scheduler, a CI system, a web backend). It is a front onto the daemon's
request dispatch, not a second implementation: a bearer token maps to a uid
and the caller has exactly the authority of a socket peer with that uid. The
owner checks (`permission_denied` on someone else's instance), the admin-only
methods, limits, admission and error codes are the socket's own. Source:
`src/daemon/api.zig` (parser, tokens, framing) and the connection handling in
`src/daemon/server.zig`.

Off by default. Turn it on in `pelican.toml` (read at daemon start):

```toml
[api]
listen = "127.0.0.1:7070"                 # or "[::1]:7070" or "unix:/run/pelican/api.sock"
tokens_file = "/etc/pelican/api-tokens"   # default
max_connections = 64                      # API connections open at once
```

| Item | Value |
| --- | --- |
| `listen` | `""` (off), `127.0.0.1:PORT`, `[::1]:PORT` (any loopback address) or `unix:/absolute/path`. A unix socket is created mode `0600` |
| Non-loopback TCP | Refused when the config loads (`pelican config` / daemon start), with a message to put a TLS-terminating reverse proxy in front (nginx, Caddy, envoy). The daemon has no TLS server, so a bearer token must never cross a network in clear text |
| `tokens_file` | One line per token: `<sha256 hex of the token> <uid> [admin]`; `#` comments and blank lines are skipped. The file must be a regular file (no symlink) owned by the daemon user with mode `0600`; otherwise the API stays off and the daemon logs why. A malformed line refuses the whole file. Re-read on `SIGHUP` and `pelican config reload`: the path is taken from the live config on each reload. Fail-closed: a failed re-read (unreadable, unsafe, malformed) drops every API token and connection (logged) until a later reload succeeds, so a revocation is never undone by a broken file. Connections whose token disappeared, or whose uid, gid or `admin` flag changed, are closed after the request in flight is answered (an admin who revokes their own token still gets the reload reply). One token may hold at most a quarter of `max_connections` (min 1) connections open; more get `429` `limit_reached` |
| Making a token | `tok=$(head -c32 /dev/urandom \| base64 \| tr '+/' '-_' \| tr -d '=\n')`, then `printf '%s 1000\n' "$(printf %s "$tok" \| sha256sum \| cut -d' ' -f1)" >> /etc/pelican/api-tokens`. The daemon keeps only hashes; the caller keeps the token |
| `uid` | The identity the token acts as. Instances it spawns are owned by that uid; it may touch only those (and see only events for those). Tokens for the same uid are equivalent |
| `admin` | Admin authority (the same as root or the daemon user on the socket: every instance, `config.reload`, `shutdown`, `status` of the whole host), whatever the uid. Use it sparingly |
| Token check | The presented token is hashed and compared in constant time against every entry |
| Peer checks | The socket's `SO_PEERCRED` and sandbox checks do not apply: the token is the identity. Keep the tokens file private; an instance never sees it |

### Requests

```
POST /v1/<method>          JSON object body = the request's params
GET  /v1/health            no token; {"result":{"version":"0.6.0-alpha.1"}}
```

`<method>` is the wire name: `spawn`, `exec`, `list`, `proc.attach`,
`config.reload`, `upload.data`, ... (every method in [Methods](#methods)
except `upload.raw`; `write` takes its bytes as base64 `data`, not
`raw_len`). Send `Authorization: Bearer <token>`. An empty body means no
params. One request per connection (`Connection: close`).

```sh
curl -s -H "Authorization: Bearer $TOK" -d '{"name":"w1"}' http://127.0.0.1:7070/v1/spawn
# {"result":{"name":"w1", ...}}
curl -s -H "Authorization: Bearer $TOK" -d '{"name":"w1","argv":["echo","hi"]}' http://127.0.0.1:7070/v1/exec
# {"chunk":{"stream":"stdout","data":"aGkK"}}
# {"result":{"exit_code":0}}
curl -s --unix-socket /run/pelican/api.sock -H "Authorization: Bearer $TOK" http://x/v1/list -d ''
```

### Responses

- A method with one answer: `200 {"result":...}`, or an error status with
  `{"error":{"code":"...","message":"..."}}`. The `code` is the socket's
  ([Errors](#errors)); the HTTP status is derived from it:

  | Status | Codes |
  | --- | --- |
  | 400 | `bad_request`, `bad_params`, `version_mismatch`, `handshake_required` |
  | 403 | `permission_denied`, `peer_rejected` |
  | 404 | `not_found`, `unknown_method` |
  | 409 | `exists`, `invalid_state`, `no_program`, `not_applied`, `apply_pending` |
  | 413 | `too_large`, `line_too_long` |
  | 422 | `unsupported` |
  | 429 | `limit_reached` |
  | 500 | `internal` |
  | 501 | `not_implemented` |
  | 502 | `turn_failed` |
  | 503 | `busy`, `shutting_down` |
  | 504 | `timeout` |

  HTTP-only errors, with the same body shape: `401 unauthorized` (no or
  unknown token; `WWW-Authenticate: Bearer`), `405 method_not_allowed`,
  `408 timeout` (request not complete in 10 s), `431 head_too_large`,
  `501 not_implemented` (a request `Transfer-Encoding`).
- A streamed method (`turn`, `await`, `exec`, `proc.attach`, anything that
  sends events or chunks before its result): `200` with
  `Content-Type: application/x-ndjson`, no `Content-Length`, body closed at
  the end. Each line is the socket's message without `v` and `id`:
  `{"event":{"topic":...,"source":...,"seq":...,"payload":...}}`,
  `{"chunk":{"stream":"stdout","data":"<base64>"}}`, and a last
  `{"result":...}` or `{"error":...}` line. Once streaming has started the
  status is already 200, so a failure arrives as that final `error` line.
  Hanging up cancels the request as a socket disconnect would (the
  connection's `on_disconnect` default applies).

### Limits

| Item | Value |
| --- | --- |
| Request head | 8 KiB; strict parsing (CRLF, no query string, one `Content-Length`, no chunked request bodies) |
| Request body | 1 MiB less the envelope (the protocol's `max_line`); larger gets `413` before the body is read. Send big data with `upload.begin` / `upload.data` |
| Whole request | 10 s from connect (head and body); a slow sender gets `408` |
| Connections | `[api] max_connections` (default 64); more get `503 busy`. Counted in the daemon's `limits.max_connections` too |
| Body nesting | The same depth bound as a socket line's params |
| `Expect: 100-continue` | Answered, so `curl` with a big body does not stall |

A token does not expire and there is no rate limit per token: put those in
the proxy. Failed attempts are logged (`API request refused`) without the
token.

## Daemon lifecycle

- `pelican daemon` forks into the background, waits until the socket accepts
  connections, prints the PID, and returns. With `--foreground` it stays
  attached and logs to stderr. In the background it logs to
  `<run dir>/pelican.log`.
- The parent waits on a pipe the child writes once it listens (not on a
  connect), so "started" means ready.
- Startup first probes `openat2(2)`; on a kernel without it (ENOSYS) the
  daemon refuses to start ("kernel too old") before creating anything.
- The run dir and data dir are opened by walking from `/` one component at a
  time with `O_NOFOLLOW`. Every ancestor must be a real dir owned by root or
  the daemon's uid, and not group/other writable unless it is sticky and
  root-owned (like `/tmp`). The final dir must be owned by the daemon's uid
  with no group/other write. Instance workspaces are opened from the data
  dir fd (`openat2` with `RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS`), never by a
  path. The background log is opened relative to the run dir fd
  (`O_NOFOLLOW|O_APPEND`) and must be a regular file the daemon owns.
- The daemon takes an exclusive
  `flock` on `<run dir>/pelican.lock` before it touches the socket and holds
  it for its lifetime: a second daemon prints `already running` and exits.
- The socket is bound inside a fresh `0700` subdir, given its mode and group
  there, then renamed to `pelican.sock` with `RENAME_NOREPLACE`. If a socket
  is already there, the daemon first connects to it: if something answers,
  it refuses ("another daemon is running"); if not, it unlinks the stale
  socket under the lock and then renames. Any other file at that name is
  refused. If the background daemon is not ready within 10 s, the starting
  command kills and reaps it. On exit the daemon unlinks the socket
  and `pelican.pid` only if they are still the inodes it created.
- Signals: `SIGTERM` or `SIGINT` stop the daemon gracefully. `SIGHUP` reloads
  the config.
- Path overrides, applied in this order: flags (`--config-dir`,
  `--data-dir`, `--run-dir`), then env (`PELICAN_CONFIG_DIR`,
  `PELICAN_DATA_DIR`, `PELICAN_RUN_DIR`), then platform defaults.
  Without a config dir override, `PELICAN_CONFIG` picks the config: a dir,
  or a file ending in `.toml` (read through the same trusted chain).
  `--cgroup-root DIR` puts the daemon's cgroup tree (`runtime`, `i-<id>`)
  under DIR instead of the detected base; tests use
  `/sys/fs/cgroup/pelican-test-<card>-<pid>` so they never touch the real
  `/sys/fs/cgroup/pelican`.
