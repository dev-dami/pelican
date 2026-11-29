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
- requires the directory and each file to be owned by the daemon's uid or by root, and not group- or other-writable. Anything else is skipped, and the daemon log says why (`extensions: config: <file>: owned by uid ...; refused`).
- honours root authority (`privileged = true`, `uid = 0`, `gid = 0`) only from `pelican.toml`, and only when that file is owned by root and not group- or other-writable (0644 or stricter). Otherwise the load fails.
- refuses, as a whole file, any drop-in that sets root authority or touches an extension that `pelican.toml` gave root authority (it could swap the command).

## The process

- The daemon launches the extension with a clean environment: your `env`, plus `PATH`, `HOME=/`, `PELICAN_EXT_NAME` and `PELICAN_PROTOCOL=1`. The cwd is `/`.
- stdin and stdout are one end of a Unix socket pair. stderr is captured line by line into the daemon log as `extensions: <name>: stderr: ...`.
- It runs unprivileged. A root daemon drops it to uid/gid 65534 (configurable) with no supplementary groups. Every extension gets `no_new_privs`, `RLIMIT_CORE=0`, `RLIMIT_NOFILE=256` and `RLIMIT_AS=memory_max`. With a cgroup parent, it also gets `ext-<name>/` with `memory.max` and `pids.max=64`. It gets its own session, and it gets SIGKILL if the daemon dies (and exits at once if the daemon died before that was armed).
- It inherits nothing else: every fd but 0, 1 and 2 is closed before exec. If a sandbox step fails (cgroup join, rlimit, dropping root, `no_new_privs`, the death signal, exec), the launch fails, the log names the step and errno, and the restart backoff applies.
- It is never trusted to be well behaved:
  - If it crashes (stdout closes or the process exits), the daemon restarts it with backoff: 250 ms, doubling up to 30 s. The backoff resets after 10 s of good running.
  - If a handshake, hook or command misses its `timeout`, the extension counts as hung. The daemon kills its whole group and restarts it.
  - Writes never block. If more than 256 KiB is queued towards a slow extension, further events for it are dropped and counted.
  - A line over 1 MiB (terminated or not) is a protocol error: it is never parsed, the extension is killed and restarted, and `Info.frame_violations` counts it. A line that isn't JSON is logged and ignored.
  - Its output cannot hold the daemon's loop: each `pump` reads at most 64 KiB of stdout and 64 KiB of stderr per extension, then moves on. Exits are watched through a pidfd; the daemon never blocks in `waitpid`.
  - A `"pelican"` version other than 1 disables the extension, because a restart won't fix that.
- Unload: the daemon sends `shutdown`, closes the socket's write side, sends SIGTERM to the group, and sends SIGKILL after 500 ms.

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
| `hook_result` | `id`, `allow` (default true), `reason` |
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
- Emit rights are the operator's: `[extensions.<name>] emits` grants topics, and the hello's `emits` can only narrow them. With no `emits` in config, every emit is rejected. `pelican.*`, `instance.*` and `<instance>.completed` / `<instance>.failed` (two segments) are reserved for the daemon and instances and are always rejected.
- Emitted events go back into the daemon like any other event, so `[actions]` and other extensions see them. Their `source` is `ext:<name>`.
- Hooks fail open by default. A timeout or crash counts as `allow`, so a broken extension can't wedge instance lifecycles. The extension is restarted. Any one `allow:false` denies the step, and the first reason wins. Hooks run on every registered extension in parallel, so the wait is bounded by the largest `timeout` involved.
- `required = true` makes `on_spawn` fail closed for that extension: if it is not ready (starting, in backoff, disabled after a failure), its queue is full, or it times out or crashes during the hook, the spawn is denied with a reason naming it. Other hooks stay fail-open. Declarative denials (`deny_spawn`) always stand; no extension can turn a deny into an allow.
- One request per extension is outstanding at a time. Replies with a stale `id` are ignored.

## Webhook security

`github-webhook` checks `X-Hub-Signature-256: sha256=<HMAC-SHA256(secret, body)>` on every request and answers 401, emitting nothing, when the header is missing, is not `sha256=`, or does not match. Set the same secret on GitHub and give it to the extension in a file:

```toml
env = { GITHUB_WEBHOOK_PORT = "8787", GITHUB_WEBHOOK_SECRET_FILE = "/etc/pelican/github-webhook.secret" }
emits = ["github.*"]
```

Keep the file readable only by the extension's uid (0600). `GITHUB_WEBHOOK_SECRET` also works but sits in the process environment. Without a secret the extension refuses to start.

Local bypass risk: the listener is on loopback with no TLS, so a TLS proxy forwards GitHub's requests to it. Anyone who can connect to `127.0.0.1:<port>` can send requests too. The signature is the only thing standing between them and emitting `github.*` events, which can trigger `[actions]` (agents, commands). So:

- treat the secret like a password: anyone who can read it, or the extension's environment, can forge events;
- GitHub signatures carry no timestamp, so a captured delivery can be replayed. Keep the proxy-to-extension hop on loopback, and dedupe on `X-GitHub-Delivery` in your actions if replays matter;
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
