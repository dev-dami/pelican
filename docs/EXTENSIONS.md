# Pelican Core: extensions

Pelican stays small by pushing behaviour out to extensions (ARCHITECTURE.md §6). v0.1 has two kinds:

| Kind | What it is | Where it lives |
| --- | --- | --- |
| Portable | An executable the daemon launches. It speaks versioned JSON lines on stdin/stdout. | `[extensions.<name>]` |
| Declarative | Rules in config, applied as hooks. | `[policies.<name>]`, `[actions.<name>]` |

Native extensions (Zig compiled in) come later. The Zig `Extension` struct is internal. It is never an external ABI.

## Quick start: write one in sh

```sh
#!/bin/sh
IFS= read -r hello                      # daemon speaks first
printf '%s\n' '{"pelican":1,"type":"hello","name":"hi","version":"0.1.0","subscribe":["review.*"]}'
while IFS= read -r line; do
  case "$line" in
    *'"type":"event"'*)    echo "got: $line" >&2 ;;   # stderr goes to the daemon log
    *'"type":"shutdown"'*) exit 0 ;;
  esac
done
```

```toml
# /etc/pelican/extensions.d/hi.toml   (rootless: ~/.config/pelican/extensions.d/)
[extensions.hi]
command = ["/usr/local/lib/pelican/hi"]
```

Working examples, POSIX sh with no dependencies beyond busybox:

- `examples/extensions/echo-logger` appends every event to `$ECHO_LOGGER_FILE`.
- `examples/extensions/github-webhook` is an event source. It listens on `127.0.0.1:$GITHUB_WEBHOOK_PORT` with `busybox nc`, checks each POST's `X-Hub-Signature-256` against the shared secret, and turns each valid GitHub webhook into `github.<event>[.<action>]`. See [Webhook security](#webhook-security).
- `examples/workflows/review-fix-test.toml` is the §5 chain wired to the webhook, with policies.

## Configuration

```toml
[extensions.<name>]
command    = ["path-or-name", "arg", ...]   # required. A relative path resolves against the declaring file's dir; a bare name is looked up in $PATH
enabled    = true                           # false: listed as disabled, never started
env        = { KEY = "value" }              # or a [extensions.<name>.env] table
timeout    = "2s"                           # handshake, hook and command deadline ("500ms", "2s", or ms as an integer)
emits      = ["github.*"]                   # topics it may emit; default none. Its hello can only narrow this
required   = false                          # true: on_spawn fails closed when it is down, saturated or times out
memory_max = "256MiB"                       # RLIMIT_AS, plus memory.max when a cgroup is available
privileged = false                          # root daemon only: true keeps root. pelican.toml only, see below
uid = 65534                                 # root daemon only: drop to this uid/gid. 0 is pelican.toml only
gid = 65534

[policies.<name>]
match      = "review-*"                     # instance-name glob (* and ?)
memory_max = "2GiB"                         # cap on instance memory at spawn
network    = ["api.github.com"]             # placeholder in v0.1: reported, not enforced
deny_spawn = false                          # true: refuse to spawn matching instances
```

The daemon reads `pelican.toml`, then every `<config dir>/extensions.d/*.toml` in name order. A later table with the same name overrides keys of the earlier one; a relative `command` resolves against the directory of the file that set it. Unknown keys, duplicate tables or keys within one file, and empty or dotted quoted keys are errors, and the error names the file and line. If the new config is bad, `reload` keeps the running set.

### Who may configure what

`extensions.d` is a convenient drop-in point, so it is also an attack surface. The daemon:

- opens `extensions.d` and each drop-in with `O_NOFOLLOW`. Symlinks are refused.
- lists the drop-ins from the same directory fd it checked (no second open by path), opens each one `O_NONBLOCK`, and reads it only after `fstat` shows a regular file. A FIFO, device or directory named `*.toml` is skipped with a reason in the log, and the daemon never waits on it. `pelican.toml` may be a symlink, but it must resolve to a regular file; otherwise it is skipped the same way.
- requires the directory and each file to be owned by the daemon's uid or by root, and not group- or other-writable. Anything else is skipped, and the daemon log says why (`extensions: config: <file>: owned by uid ...; refused`).
- honours root authority (`privileged = true`, `uid = 0`, `gid = 0`) only from `pelican.toml`, and only when that file is owned by root and not group- or other-writable (0644 or stricter). Otherwise the load fails.
- refuses, as a whole file, any drop-in that sets root authority or touches an extension that `pelican.toml` gave root authority (it could swap the command).

## The process

- The daemon launches the extension with a clean environment: your `env`, plus `PATH`, `HOME=/`, `PELICAN_EXT_NAME` and `PELICAN_PROTOCOL=1`. The cwd is `/`.
- stdin and stdout are one end of a Unix socket pair. stderr is captured line by line into the daemon log as `extensions: <name>: stderr: ...`.
- It runs unprivileged. A root daemon drops it to uid/gid 65534 (configurable) with no supplementary groups. Every extension gets `no_new_privs`, `RLIMIT_CORE=0`, `RLIMIT_NOFILE=256` and `RLIMIT_AS=memory_max`. With a cgroup parent, it also gets `ext-<name>/` with `memory.max` and `pids.max=64`. It gets its own session, and it gets SIGKILL if the daemon dies (and exits at once if the daemon died before that was armed).
- It inherits nothing else: every fd but 0, 1 and 2 is closed before exec. If a sandbox step fails (fd setup, rlimit, dropping root, `no_new_privs`, the death signal, exec), the child writes the step and errno to a close-on-exec status pipe; EOF on that pipe means exec succeeded. The daemon never waits for that in `spawn`: it polls the pipe in `pump`, next to the extension's other fds, and the handshake `timeout` bounds it. On a failure the log names the step and errno, the child is reaped through its pidfd, and the restart backoff applies. A cgroup that cannot be joined fails the launch at once (the child is never created).
- Needs Linux 5.7+ (clone3 with `CLONE_PIDFD` and `CLONE_INTO_CGROUP`); `cgroup.kill` needs 5.14+.

### Containment of the process tree

- With a cgroup parent (`Options.cgroup_parent`, a cgroup v2 dir the daemon owns), each extension is born inside `ext-<name>/` (clone3 `CLONE_INTO_CGROUP`, given the cgroup's dir fd), so neither it nor anything it forks ever runs outside it. On a crash, a hang, a restart, a disable and a stop, the daemon writes `ext-<name>/cgroup.kill`. That kills every descendant, including ones that called `setsid` or double-forked. On stop the cgroup is removed.
- Without a cgroup (rootless without delegation, or cgroup v1), containment is the extension's process group only. Limitation: a descendant that leaves the group (`setsid`, `setpgid`) and is reparented survives a crash or stop of its extension. Run untrusted extensions only with a cgroup parent.
- Signals go through the pidfd (`pidfd_send_signal`) and then to the process group, always before the leader is reaped. While it is unreaped its pid, which is also the group id, stays reserved, so neither signal can reach a recycled pid. After reaping, the daemon never signals by number.
- If the daemon itself dies, the direct child gets SIGKILL through `PR_SET_PDEATHSIG`. Grandchildren are covered by systemd: run the daemon from a unit with `KillMode=mixed` (as shipped) or `control-group`, and the extension cgroups sit under the daemon's own cgroup, so stopping or restarting the unit (or the daemon crashing, which ends the unit) kills every process in that cgroup tree, extensions and their escaped descendants included. Do not set `KillMode=process` or `KillMode=none` on the unit.
- It is never trusted to be well behaved:
  - If it crashes (stdout closes or the process exits), the daemon restarts it with backoff: 250 ms, doubling up to 30 s. The backoff resets after 10 s of good running.
  - If a handshake, hook or command misses its `timeout`, the extension counts as hung. The daemon kills its whole group and restarts it.
  - Writes never block. If more than 256 KiB is queued towards a slow extension, further events for it are dropped and counted.
  - A line over 1 MiB (terminated or not) is a protocol error: it is never parsed, the extension is killed and restarted, and `Info.frame_violations` counts it. A line that isn't JSON is logged and ignored.
  - Its output cannot hold the daemon's loop: each `pump` reads at most 64 KiB of stdout and 64 KiB of stderr per extension, then moves on. Exits are watched through a pidfd; the daemon never blocks in `waitpid`.
  - A `"pelican"` version other than 1 disables the extension, because a restart won't fix that.
- Unload: the daemon sends `shutdown`, closes the socket's write side, sends SIGTERM to the group, sends SIGKILL after 500 ms, writes `cgroup.kill` when it has a cgroup, and removes the cgroup.

## Protocol v1

Each message is one JSON object on one line, `\n` terminated, UTF-8. Every message carries `"pelican":1`. Unknown fields are ignored, so either side may add fields.

### Daemon to extension

| `type` | Fields | Reply |
| --- | --- | --- |
| `hello` | `daemon`, `hooks` (the hook names the daemon knows) | `hello` (required, within `timeout`) |
| `event` | `topic`, `source` (instance id, `ext:<name>`, or ""), `seq`, `payload` (any JSON, or null) | none |
| `hook` | `id`, `hook` (`on_spawn`, `on_sleep`, `on_resume` or `on_destroy`), `instance_id`, `instance_name`, `memory_max` (bytes or null) | `hook_result` with the same `id` |
| `command` | `id`, `name`, `args` (array of strings) | `command_result` with the same `id` |
| `shutdown` | | exit soon |

```json
{"pelican":1,"type":"hello","daemon":"pelican","hooks":["on_spawn","on_sleep","on_resume","on_destroy"]}
{"pelican":1,"type":"event","topic":"review.failed","source":"inst-3","seq":12,"payload":{"pr":7}}
{"pelican":1,"type":"hook","id":5,"hook":"on_spawn","instance_id":"inst-4","instance_name":"coding-agent","memory_max":3221225472}
{"pelican":1,"type":"command","id":6,"name":"ping","args":["a"]}
{"pelican":1,"type":"shutdown"}
```

Each message has `id` at most once, so `sed 's/.*"id":\([0-9]*\).*/\1/'` is enough to pull it out in sh.

### Extension to daemon

| `type` | Fields |
| --- | --- |
| `hello` | `name`, `version` (string), and what it registers: `subscribe` (topic globs), `hooks` (hook names), `commands` (command names), `emits` (topic globs it may emit; present = it is an event source) |
| `emit` | `topic` (`[A-Za-z0-9._-]`, at most 255 bytes, allowed by its config `emits`, and by its hello `emits` if it sent any), `payload` (any JSON) |
| `hook_result` | `id`, `allow` (boolean, required: missing or not a boolean is never approval), `reason` |
| `command_result` | `id`, `ok` (default true), `output` (string) |
| `log` | `level`, `msg`: written to the daemon log |

```json
{"pelican":1,"type":"hello","name":"github-webhook","version":"0.1.0","subscribe":[],"hooks":[],"commands":[],"emits":["github.*"]}
{"pelican":1,"type":"emit","topic":"github.pull_request.opened","payload":{"action":"opened","number":7}}
{"pelican":1,"type":"hook_result","id":5,"allow":false,"reason":"over quota"}
{"pelican":1,"type":"command_result","id":6,"ok":true,"output":"pong"}
```

Rules:

- Topic globs: `*` matches any run of characters, dots included. `?` matches one character.
- An extension never receives events it emitted itself.
- Emit rights are the operator's: `[extensions.<name>] emits` grants topics, and the hello's `emits` can only narrow them. With no `emits` in config, every emit is rejected. `pelican.*`, `instance.*`, `host.storage*` and `<instance>.completed` / `<instance>.failed` (two segments) are reserved for the daemon and instances and are always rejected.
- Emitted events go back into the daemon like any other event, so `[actions]` and other extensions see them. Their `source` is `ext:<name>`.
- Hooks fail open by default. A timeout or crash counts as `allow`, so a broken extension can't wedge instance lifecycles. The extension is restarted. Any one `allow:false` denies the step, and the first reason wins. Hooks run on every registered extension in parallel, so the wait is bounded by the largest `timeout` involved.
- `allow` must be a JSON boolean. A missing or non-boolean `allow` is never approval: from a `required` extension it denies the spawn; from any other extension the reply is logged and ignored.
- `required = true` makes `on_spawn` fail closed for that extension. Its hello must list `on_spawn` in `hooks`, or the handshake fails and the extension is restarted with backoff; spawns are denied until a hello registers it. Also, if it is not ready (starting, in backoff, disabled after a failure), its queue is full, or it times out or crashes during the hook, the spawn is denied with a reason naming it. Other hooks stay fail-open. Declarative denials (`deny_spawn`) always stand; no extension can turn a deny into an allow.
- One request per extension is outstanding at a time. Replies with a stale `id` are ignored, and so is a reply read after that extension's own deadline, checked when it is received.

## Capability `isolation` (IsolationBackend)

An extension can be the daemon's isolation backend (ADR 0002 §9). The operator selects it in `pelican.toml` (read at daemon start):

```toml
[isolation]
backend = "extension:setsid"     # default "namespaces": the built-in rungs

[extensions.setsid]              # here or in extensions.d
command = ["/usr/local/lib/pelican/iso-setsid"]
timeout = "3s"                   # bounds the probe hello and each launch reply
# privileged = ...              # removed for isolation helpers in v0.6: refused at load (below)
```

Extension backends need a **root daemon**. A rootless daemon refuses to start with one (rootless, the helper would run as the user that owns the delegated cgroup tree and could move itself out of the instance cgroup).

Extension backends also need **cgroup2 itself**: if the cgroup probe finds it unavailable the daemon refuses to start with a clear message, instead of the degraded "no memory limits" startup the `namespaces` backend keeps.

Extension backends also need the **cgroup2 mount to have `nsdelegate`** (the default under systemd). At start the daemon reads `/proc/self/mountinfo`, finds the cgroup2 mount that holds the cgroup tree it uses and refuses to start without `nsdelegate` on it (`mount -o remount,nsdelegate /sys/fs/cgroup`, or use `backend = "namespaces"`). Without it a helper's cgroup namespace is no delegation boundary.

**There is no privileged helper.** `privileged = true` on the extension that an `[isolation] backend` names is refused at load: `privileged isolation helpers were removed in v0.6: a helper runs as the sandbox user with no capabilities`. (The key still exists for ordinary hook extensions, which are not isolation helpers.)

The daemon runs the extension's `command` as a **helper**, once per process (the instance's program, each `exec`), and once at startup as a **probe**:

- The helper is born in its own cgroup with clone3 `CLONE_INTO_CGROUP | CLONE_NEWCGROUP`: the instance's group for the program, the exec's own leaf for an `exec` (a fresh `x-iso<n>` leaf below the instance when the caller has none). Its cgroup namespace is rooted there, and cgroupfs is mounted `nsdelegate`, so nothing it starts can migrate out (writing a pid to a parent's `cgroup.procs` fails, even as root). It and everything it starts is charged to the instance and dies with its `cgroup.kill`. A refused start kills that cgroup only: a failed `exec` never touches the rest of the instance. Without an instance cgroup, launches are refused.
- It has no network namespace of its own from the core. The seccomp filter the core picks (below) applies from its first instruction. `unix_sockets` is refused on extension backends: the core cannot verify the mount boundary before the helper runs.
- Its stdin, stdout and stderr are the process's. fd 3 is the control socket. Every other fd is closed.
- argv is the extension command followed by the workload argv. env is the extension's `env` plus `PATH`, `PELICAN_ISOLATION_OP` (`probe`, `launch` or `join`), `PELICAN_EXT_NAME` and `PELICAN_PROTOCOL=1`. The workload env is **not** in it: it arrives on fd 3 after `go` (below).
- The cwd: the core opens the workspace (`O_PATH|O_NOFOLLOW`), resolves the requested subdirectory below it with `openat2(RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS)` and the helper starts there (`fchdir`). A symlink anywhere on the way, a missing directory or `..` refuses the start.
- A root daemon drops it to the instance's sandbox ids (`security.sandbox_user` or the uid range, owners of nothing in cgroupfs), with no groups, so it holds **no capability** (nothing re-grants one: `no_new_privs`, and a uid change clears the permitted set). Every helper gets `no_new_privs`, `RLIMIT_CORE=0`, the instance's rlimits, and a seccomp filter the core picks (below). The filter also denies `mount`, `ptrace`, `bpf` and the rest of the sandbox denylist, so a helper can create namespaces with `unshare` (where the host allows unprivileged user namespaces) but cannot mount.

Probe (fd 3, at daemon start, no cgroup, own session, the strictest filter):

```json
{"pelican":1,"type":"hello","daemon":"pelican","op":"probe"}
{"pelican":1,"type":"hello","name":"setsid","version":"0.1.0","capabilities":["isolation"],"isolation":{"own_userns":false,"own_pidns":false,"own_mountns":false,"own_netns":false}}
{"pelican":1,"type":"shutdown"}
```

The hello must list `"isolation"` in `capabilities` and carry the `isolation` caps object. While the probe process waits for `shutdown`, the daemon compares its namespace inodes (`/proc/<pid>/ns/{user,pid,pid_for_children,mnt,net}`) with its own. A claim counts only if the inode really differs. The core never acts on a claim alone. A failed probe leaves the backend unavailable: every launch is refused, and `status` and `doctor` say why.

Launch and join (fd 3):

```json
{"pelican":1,"type":"isolation","op":"launch","instance":"a1","workspace":"/var/lib/pelican/instances/a1/workspace","cwd":"...","argv":["sh","-c","..."],"caps":{"own_netns":false,...}}
{"pelican":1,"type":"isolation_result","ok":true}
{"pelican":1,"type":"go"}
PATH=/usr/bin:/bin\0HOME=/workspace\0...EOF
{"type":"env_ok","bytes":N,"entries":M}
```

The daemon's end is non-blocking: the exec of the helper, the request and the reply share one deadline, the extension's `timeout`. After `ok`, the daemon freezes the helper's cgroup (`cgroup.freeze=1`, waiting for `frozen 1`), lists every process in it and its sub-cgroups, and checks each one: pinned with `pidfd_open`, its `/proc/<pid>` dir opened and its namespace inodes read, then a signal 0 through the pidfd proves the dir was that very process. Every process must have each namespace the verified caps promise, and **every thread** of it (`/proc/<pid>/task/<tid>/ns/*`, same pidfd-bound pattern) must be in the same namespaces as its process; one thread that differs refuses the launch. Listing and checking are bounded by the same handshake deadline: enumeration stops the moment it expires (it neither keeps draining `cgroup.procs` nor scans sibling cgroups), the deadline is checked again right before a verification reports success, and on expiry the launch is refused, the cgroup thawed and the helper's cgroup killed. The thaw's result is checked too: a failed thaw kills the helper's cgroup and refuses. The check is a **snapshot taken while frozen**: later forks inherit the verified namespaces, and the seccomp filter plus the absence of any capability keep a process from joining host namespaces afterwards.

The daemon then sends `go`, followed by the workload env as NUL-terminated `KEY=VALUE` entries (at most 1 MiB and 4096 entries in all; more is refused before the helper starts) and shuts its write end of fd 3 down: EOF ends the env. The helper must answer with one line, `{"type":"env_ok","bytes":N,"entries":M}`, within the deadline, then close fd 3 and run the workload. `bytes` is the number of bytes it read before EOF (every entry's text plus its terminating NUL) and `entries` the number of entries, and both must match exactly what the daemon sent: an ack that does not count (or counts something else) is not an acknowledgement. The helper must also stay silent until it has read the env: right before sending it the daemon polls fd 3 with timeout 0, and any readable data (an `env_ok` queued ahead of time) refuses the launch ("helper spoke before the env was sent"). No acknowledgement (or a different line) refuses the launch and kills the helper's cgroup. Once it has the ack, the daemon closes its end both ways, so a fd 3 that leaks into the workload is dead.

The network, decided by the core from the policy (never from the helper's claims):

| Instance network | Result |
| --- | --- |
| mode `host` | the host network namespace (the policy asks for it); seccomp `no_unix` |
| mode `deny` | seccomp: no socket family at all (socketpair only), from the helper's first instruction |
| any mode with `unix_sockets = true` | refused: the core cannot verify the mount boundary before the helper runs |
| mode `isolated` (egress proxy, forwards) | refused in v0.6: proxy and forward wiring into extension backends is not built yet |

Agent sessions (`--agent`) need the namespaces backend and are refused with an extension backend. `pelican status` and `pelican doctor` show the backend and its caps, marking a claim the core could not confirm as `claimed, unverified: not used`. The example helper `tests/e2e/p6_iso_setsid.sh` (plain `setsid` in the given cgroup, no caps) is exercised by `tests/e2e/t_p6_iso.sh`.

## Webhook security

`github-webhook` checks `X-Hub-Signature-256: sha256=<HMAC-SHA256(secret, body)>` on every request and answers 401, emitting nothing, when the header is missing, is not `sha256=` plus 64 hex digits, or does not match. The comparison XORs every digit pair into one accumulator and decides once at the end, so its time does not depend on where the digests differ. Set the same secret on GitHub and give it to the extension in a file:

```toml
env = { GITHUB_WEBHOOK_PORT = "8787", GITHUB_WEBHOOK_SECRET_FILE = "/etc/pelican/github-webhook.secret" }
emits = ["github.*"]
```

Keep the file readable only by the extension's uid (0600). The verifier reads it on every request; there is no environment fallback (`GITHUB_WEBHOOK_SECRET` is ignored with a warning). Without a readable, non-empty file the extension refuses to start.

The HMAC covers the body, not the headers, so the two unsigned headers get their own checks:

- `X-GitHub-Event` names the topic. It must agree with the signed body's top-level keys (for example `pull_request` needs a `pull_request` key and no `review`, `comment` or `thread`; `issue_comment` needs `issue` and `comment`). A mismatch, or an event the script doesn't know (see `shape_ok`), gets 400. This stops a signed body from being re-sent under another topic.
- `X-GitHub-Delivery` is required. The ids seen in the last `GITHUB_WEBHOOK_REPLAY_WINDOW` seconds (default 86400, last 4096 kept) are recorded in `$GITHUB_WEBHOOK_STATE_DIR` (default `$TMPDIR` or `/tmp`), and a repeat gets 409. The id is not authenticated either, so this only stops accidental replays (GitHub redeliveries, retrying proxies). An attacker who captured a signed body can send it again with a fresh id.

Local bypass risk: the listener is on loopback with no TLS, so a TLS proxy forwards GitHub's requests to it. Anyone who can connect to `127.0.0.1:<port>` can send requests too. The signature is the only thing standing between them and emitting `github.*` events, which can trigger `[actions]` (agents, commands). So:

- treat the secret like a password: anyone who can read it, or the extension's environment, can forge events;
- GitHub signatures carry no timestamp, so a captured delivery can still be replayed under a fresh delivery id. Keep the proxy-to-extension hop on loopback;
- grant only what the chain needs (`emits = ["github.pull_request.*"]`, not `["*"]`).

## Declarative

`[policies.*]` run as `on_spawn` hooks, before the portable extensions. Every policy whose `match` matches the instance name applies:

- `memory_max` takes the minimum of the request and every matching policy.
- `deny_spawn` refuses the spawn.
- `network` entries are collected into the outcome. Enforcing them comes later.

The `[actions]` glue passes each event through the actions dispatcher (src/actions) and then through the policies. A plan for a denied instance is dropped, and `memory_max` is capped. See `extensions.planEvent`.

## Daemon API (src/extensions/root.zig)

```zig
var host = extensions.Host.init(gpa, .{ .log = log_writer, .cgroup_parent = maybe_dir });
defer host.deinit();
try host.loadAll(io, config_dir);           // parse, start, wait for handshakes (bounded)
host.dispatchEvent(ev);                     // fire and forget
const o = try host.callHook(arena, .on_spawn, .{ .instance = .{ .id = id, .name = name }, .memory_max = req });
if (!o.allow) refuse(o.reason);             // o.memory_max is the capped limit
const out = try host.callCommand(arena, "ping", args);
const infos = try host.list(arena);         // state, pid, restarts, dropped, registrations
host.pump(0);                               // from the loop: on readable pollFds() and on a tick
for (try host.takeEvents(arena)) |e| route(e);
try host.unload("name"); try host.restart("name"); try host.reload(io, config_dir);
const plans = try extensions.planEvent(&dispatcher, host.policies, arena, ev);
```

The host is single threaded, and the daemon calls it from its loop. Nothing in it waits longer than an extension's `timeout`.
