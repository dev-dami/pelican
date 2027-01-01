# Installing Pelican Core

Pelican Core is one static binary plus a config file and a systemd unit. It
has no runtime dependencies: no Docker, no libc, no package manager.
Measured on x86_64 (`zig build -Doptimize=ReleaseSmall
-Dtarget=x86_64-linux-musl`, version `0.1.1`):

| What | Size |
| --- | --- |
| `pelican` binary (static, musl, stripped) | 3,289,760 bytes, about 3.14 MiB |
| release tree from `scripts/stage.sh` | 3,395,846 bytes (`du -sb`), about 3.24 MiB |
| that tree as a `.tar.gz` | about 1.5 MiB (1,547,399 bytes with plain `tar -czf`; the release tarball may differ slightly) |

Needs Linux 6.5 or later with cgroup v2, on x86_64 or aarch64. The daemon
checks for `SO_PEERPIDFD` (6.5) and `openat2` at startup and refuses to start
without them. Tested on Ubuntu 24.04 (kernel 6.8). Building the `minimal`
image needs a static busybox on the host (Ubuntu: `apt install busybox-static`).
The `agent` image, which Claude Code and Codex turns run on, also needs git and
CA certificates, and it picks up ssh and ripgrep if they are installed:

```sh
sudo apt install busybox-static git ca-certificates   # required for `pelican image create agent`
sudo apt install openssh-client ripgrep               # optional, copied when present
pelican doctor                                        # "agent image: can be built", plus claude/codex versions
pelican image create agent                            # about 36 MiB, copied from the host
```

claude (`curl -fsSL https://claude.ai/install.sh | bash`) and codex
(`npm install -g @openai/codex`) are installed on the host, not in the image.
Turns bind them read-only at `/opt/pelican/agents/<kind>`. Install claude before
building the image so that its exact libraries are copied (the common glibc set
is copied either way).

## Quick install

Releases are published as GitHub releases of the (private) `dev-dami/pelican`
repository, so the download needs `gh` signed in with access to it. Set `VER`
to the release version. `scripts/release.sh` names tarballs
`pelican-<VER>-<arch>-linux.tar.gz`, where `<VER>` is `.version` in
`build.zig.zon` (currently `0.1.1`).

The steps download into a fresh temp dir, check the tarball against
`sha256sums` before unpacking anything, and only then run the installer. Do
not pipe a download into a shell.

```sh
set -eu
VER=0.1.1
NAME="pelican-$VER-$(uname -m)-linux"
DIR="$(mktemp -d)"
gh release download "v$VER" --repo dev-dami/pelican --dir "$DIR" \
  --pattern "$NAME.tar.gz" --pattern sha256sums
# Exactly one line may mention our tarball, and it must be exactly
# "<64 hex digits><two spaces><tarball name>"; anything else stops here.
awk -v f="$NAME.tar.gz" '
  index($0, f) { n++; line = $0 }
  END {
    if (n != 1 || length(line) != 66 + length(f) || substr(line, 1, 64) !~ /^[0-9a-f]+$/ ||
        substr(line, 65, 2) != "  " || substr(line, 67) != f) exit 1
    print line
  }' "$DIR/sha256sums" >"$DIR/$NAME.sha256" ||
  { echo "sha256sums has no single well-formed line for $NAME.tar.gz" >&2; exit 1; }
(cd "$DIR" && sha256sum -c --strict "$NAME.sha256")
tar -xzf "$DIR/$NAME.tar.gz" -C "$DIR"

# As root: system service, started now
sudo sh "$DIR/$NAME/install.sh" --start
# Or as a normal user: rootless, no sudo
sh "$DIR/$NAME/install.sh" --start

rm -rf "$DIR"
```

Deleting the download is safe: the installer keeps a copy of itself for
`--uninstall` (see [Uninstall](#uninstall)).

`sha256sums` gives integrity only as far as you trust the release server: it
proves the tarball matches the list from the same server, not who published
it. Get the checksums over a channel you trust if you can. Signed releases
come later (see [Open questions](#open-questions)).

From a source tree, build first and run the installer from `packaging/`:

```sh
zig build -Doptimize=ReleaseSmall
sudo sh packaging/install.sh --start    # or without sudo for rootless
```

Without `--start` the service is installed but not running, and
`pelican status` below has no daemon to answer; start it later with
`systemctl enable --now pelican` (`--user` for rootless).

### First run

Run these as the daemon's user: root for a system install, yourself for a
rootless one (add `~/.local/bin` to your `PATH`, or use the full path).

```sh
pelican --help      # every command
pelican doctor      # host checks and the isolation rung you get; passes with the daemon running
pelican status      # the daemon answers on its socket
```

The README has a longer [quick start](../README.md#quick-start).

The installer is idempotent. Run it again to upgrade. It never overwrites a
`pelican.toml` that already exists. When an upgrade replaces the binary with a
different one, it runs `systemctl try-restart pelican` (`--user` for a
rootless install), which restarts the service only if it is running, so the
daemon never keeps running the old code.

`--start` enables the unit, then polls it until it has stayed active (same
main PID, no restart) for a few seconds, or gives up after 15 seconds and
exits non-zero. `--start` also exits non-zero when it cannot start anything
(no systemd, no user bus, or `--no-systemd`), except for a staged
`--prefix` install, where it is ignored.
Once the unit is settled, `--start` also asks the daemon itself
(`pelican status --json` on the run dir's socket): no answer, or
`launch.ok` false (the daemon refuses every full-rung launch: an unusable
uid range, a failed startup launch probe), exits non-zero with the reason
instead of printing "done"; other degraded notes are printed as warnings.
`PELICAN_START_WAIT` (default 15 seconds) bounds the whole wait, settling
and health check together.

**Trusted paths.** A shell script cannot work relative to an open directory,
so the installer only writes where nobody else can swap paths under it (the
sudo/sshd secure-path rule). Before every mkdir, rename, chown, chmod or rm it
checks each existing directory from `/` down: it must be a real directory, not
a symlink, owned by root (or by you, for a user install), and not group- or
other-writable unless it is root-owned and sticky like `/tmp`. Otherwise it
stops and names the directory. Files it replaces must be regular files.
Its scratch dir goes in `$TMPDIR` only if that path passes the same check;
otherwise it warns and uses `/tmp`. On `--uninstall` every recorded path is
checked before anything acts on it, so a bad path stops the run before
`systemctl`, `apparmor_parser` or the config checksum touch anything.

## Root or rootless

`install.sh` checks who runs it.

| | Root | Rootless (any user) |
| --- | --- | --- |
| Binary | `/usr/local/bin/pelican` | `~/.local/bin/pelican` |
| Config | `/etc/pelican/pelican.toml` | `$XDG_CONFIG_HOME/pelican/pelican.toml` (`~/.config/pelican`) |
| Data | `/var/lib/pelican` | `$XDG_DATA_HOME/pelican` (`~/.local/share/pelican`) |
| Socket | `/run/pelican/pelican.sock` | `$XDG_RUNTIME_DIR/pelican/pelican.sock` |
| Service | `pelican.service` (system) | `pelican.service` (systemd `--user`) |
| Group | `pelican`: members may use the socket | none |
| Sandbox user | `pelican-sandbox` (system, nologin, no home): instances drop to it | none |
| Instance ids | `pelican:<start>:65536` in `/etc/subuid` and `/etc/subgid`, and `security.uid_range` set to it (see "Instance ids") | none |
| Isolation | `full` | `full`, `light` or `limits_only`; see below |

**Root.** The unit sets `Delegate=yes`, so the daemon owns the cgroup subtree
below its unit and can give each instance its own limits. It sets
`KillMode=mixed`: a stop sends SIGTERM to the daemon alone (it hibernates its
instances and exits), then SIGKILL to every process left in that tree,
instances included; after a crash (`kill -9`) that SIGKILL comes at once, so
systemd restarts the daemon in about 3 s (2 s of it `RestartSec`). With the
default `control-group` mode a crash cost the whole `TimeoutStopSec` (about
32 s), because an instance's pid-namespace init ignores SIGTERM. Never set
`KillMode=process` or `none`: instances would outlive the daemon. Agent instances (`spawn --agent`) need nothing after a restart:
idle ones stay turn-ready, and a turn that was running is reported as a
failed turn (`<name>.agent.result`, `"error":"daemon restarted"`); send it
again. The unit sets no `Environment=`; the `PELICAN_*` environment
overrides (for example `PELICAN_CGROUP_BASE`) are for tests, not for the
service. The installer creates the unprivileged `pelican-sandbox` system user
if it does not exist, and records that it did, with its uid and gid. The unit
has no `ConfigurationDirectory=`, so systemd never changes the owner or mode
of `/etc/pelican`; the installer sets them (root, 0755). It also sets
`Restart=on-failure` and a hardening subset that still allows namespaces,
overlay mounts and cgroup writes, including `NoNewPrivileges=yes`. The unit
has no `User=root` line (root is systemd's default): with `User=` set, systemd
drops `CAP_SETUID` from the daemon when `NoNewPrivileges=yes` meets a seccomp
option (`LockPersonality`, `SystemCallArchitectures`, `ProtectClock`,
`RestrictRealtime`) or `ProtectKernelModules`, and the daemon then refuses to
start ("user namespace owner: switch effective uid: PERM"). Do not add
`User=root` in an override. The unit file lists the options it leaves out and
why. The installer starts nothing unless you pass `--start`.

**Rootless.** If you have a systemd user session, the installer adds a
`systemd --user` unit with `Delegate=yes`. On a headless VPS the user manager
stops when you log out. To keep it running, an admin runs this once:

```sh
sudo loginctl enable-linger <user>
```

With no user session (for example inside `su` or a container), there is no
unit. Run the daemon yourself:

```sh
~/.local/bin/pelican daemon --foreground
```

Add `~/.local/bin` to your `PATH` if it is not there already.

**`XDG_CONFIG_HOME` caveat.** The installer writes the user unit to
`$XDG_CONFIG_HOME/systemd/user/` and the config to
`$XDG_CONFIG_HOME/pelican/`. The systemd user manager only looks there, and
the daemon only finds that config, if the manager's own environment has the
same `XDG_CONFIG_HOME` (set it in `~/.config/environment.d/`). Your login
shell's value does not reach it. If you set a custom `XDG_CONFIG_HOME` only in
your shell, unset it while installing, or check `systemctl --user cat pelican`
after installing.

Install paths may contain spaces, `&` or `%`; the installer quotes `ExecStart`
for systemd. systemd allows no quotes or backslashes in an executable path, so
the installer refuses those when it writes a unit (`--no-systemd` still works).

### Agents (Claude Code, Codex)

Agent instances run the host's `claude` / `codex` binaries, bound read-only
into each instance (no copy). Install the CLIs on the host, then:

```toml
[agents]
claude = ""        # "" = found in the daemon's PATH; symlinks are resolved
codex = ""         # the native binary; an npm wrapper (codex.js) is resolved
# max_tokens_per_day = 0    # per instance (all its sessions together), input + output tokens per UTC day (0 = no budget)
creds.claude_api_key_file = "/etc/pelican/claude.key"
creds.openai_api_key_file = "/etc/pelican/openai.key"
# creds.claude_oauth_token_file = "/etc/pelican/claude.oauth"   # instead of the API key
# creds.codex_auth_json_file = "/etc/pelican/codex-auth.json"   # ChatGPT login: the instance CAN read it

[agents.gateway]
anthropic_upstream = ""     # "" = claude_base_url, else https://api.anthropic.com
openai_upstream = ""        # "" = codex_base_url, else https://api.openai.com/v1
# allow_http_loopback = false   # tests only: http:// to a loopback mock
# extra_paths = ["POST /anthropic/v1/messages/batches"]   # more calls to forward
# max_request_body = "8MiB"    # OpenAI bodies under a budget are buffered to send their new Content-Length; larger: 413

[limits]
turn_timeout = "10m"          # default for `pelican turn --timeout` (older configs: agents.turn_timeout, still read)
```

#### Custom agents (`[agents.<name>]`)

Any executable can be an agent: an `[agents.<name>]` table is an adapter
that `pelican spawn <n> --agent <name>` and `pelican turn` use like claude
and codex (one process per turn, cwd `/workspace`, in the instance's
cgroup and sandbox). claude and codex are built in; `[agents.claude]
command = "/path"` is the same as `agents.claude = "/path"` (keep one).

```toml
[agents.aider]
command = "/opt/aider/bin/aider"   # absolute, or a name in the daemon's PATH (as root: owned by root)
args = ["--yes-always", "--no-git", "--message-file", "{prompt_file}"]
resume_args = []                   # turns that resume a session; empty = args
env = ["AIDER_ANALYTICS=false"]
protocol = "text"                  # pelican-jsonl (default) | text
prompt = "file"                    # argv | stdin | file
session_id = "none"                # event | none
result = "exit-code"               # event | exit-code

[agents.pytest]                    # a non-LLM workload
command = "/usr/bin/python3"
args = ["-m", "pytest", "-q", "{prompt}"]   # the prompt is the test selector
protocol = "text"
result = "exit-code"
session_id = "none"
```

Placeholders: `{prompt}` (prompt = "argv"), `{prompt_file}` (prompt =
"file": a 0600 file in the agent home), `{session}` (the harness's session
id from its last turn; a token holding it is dropped on a fresh session),
`{model}` (spawn `--model`; dropped when unset), `{workspace}`, `{home}`. No
shell and no other expansion. `command`, `args` and `env` are operator
config: no client can set them. A harness that speaks pelican-jsonl v1
(PROTOCOL.md, `turn`) streams sessions, text, tool calls, usage and
progress; a `text` harness's stdout lines stream as text and its exit code
decides the result. On the full rung the binary's directory is bound
read-only at `/opt/pelican/agents/<name>` (every directory on its path must
be root-owned and not group/other-writable); a script's interpreter must
exist in the instance image. `pelican config check` names a bad key.
Not yet: `session = "persistent"`, `session_id = "file:..."`,
`home_template`. A custom adapter reaches an API through the credential
gateway with `provider = "<a [providers.*] table>"`, `key_env` and
`base_url_env` (below).

**Providers and secrets** (dx-secrets). `[secrets.<name>]` holds a value
the daemon reads at each turn from `file` (0600, owned by the daemon user,
one line: the v0.2 key file rules) or `from_env` (the daemon's own
environment). `grant` is required. Every entry matches a daemon record,
never what a caller chose to name an instance: `*`; `owner:<uid>` (the uid
that spawned it); `project:<p>`, a `[projects.<p>]` table you declare with
`owners = ["1000", "alice"]` (uids or user names): only a listed owner may
`pelican spawn <n> --project <p>`, the project is recorded in the
instance's launch record and `project:` grants match only that field (a
name like `web-1` grants nothing by itself); `instance:<id>`, the 16-hex id
`pelican status <name>` shows (a fresh one per spawn: a destroyed and
re-spawned name does not inherit the grant); `agent:<adapter>` only narrows
the others (`["owner:1000", "agent:aider"]`), and a list of `agent:`
entries alone is refused.
A secret's value never enters an instance (no env, no file): kinds are
`api-key` (a provider's key), `git-token` and `header`.

`[providers.<name>]` is an API the gateway serves at
`http://127.0.0.1:<port>/p/<name>/` (port 3129 in the turn's own net
namespace). `preset` fills the defaults: `openrouter`
(`https://openrouter.ai/api/v1`), `gemini` (Gemini's OpenAI-compatible
endpoint `.../v1beta/openai`), `glm` (`https://open.bigmodel.cn/api/paas/v4`),
all bearer auth, the chat-completions call list and `max_tokens` as the
output cap; `local` takes `upstream = "http://<IP>:<port>/v1"`: plain http
only to an IP address you wrote down (no name, no DNS), `auth = "none"`.
Without a preset set `upstream` (https), `auth` (`bearer`, `x-api-key`,
`header:<Name>`, `query:<param>`, `none`), `secret`, `calls` (`anthropic`,
`openai`, `openai-chat`, `any`; `extra_calls = ["METHOD /path"]` adds exact
calls), `output_field` (the body's output-limit field the gateway caps
under a token budget; `output_insert = "true"` adds it when absent, the
body is then buffered and sent with its new Content-Length), `models` (an
allowlist of the body's `model`), `headers` (non-secret, `"Name: value"`)
and `grant`. An https upstream (and a `git-token` / `header` host) that
resolves to a loopback, private, link-local or metadata address is refused
unless the table sets `allow_private = true`; the address checked is the
one connected to. With a model allowlist, or any token budget on the route,
the gateway buffers the whole request body (a chunked one too, sent on
with a Content-Length; at most `[agents.gateway] max_request_body`) and
parses it fully: a duplicate top-level key, a missing `model` (allowlist),
or an output cap that is not a plain non-negative integer or is written
with escapes (budget) is refused with 400. `usage = "none"` reads no token
counts, so it refuses the `*_tokens_per_day` keys (request budgets work).
Budgets: `budget_tokens_per_day` / `budget_requests_per_day`
(the provider over all instances), `project_*` and `instance_*` the same
per project and per instance; the strictest exhausted scope answers 429
naming it (`daily request budget for instance web-2 on or reached`). The
v0.2 `agents.max_tokens_per_day` still caps each instance over every
provider. The built-ins `anthropic` / `openai` keep their `[agents]` keys;
a `[providers.anthropic]` table may add only `grant`, `models` and budgets.
The day counters of every scope (provider, project, instance) are saved
to `<data_dir>/gateway-ledger.json` (atomic, 0600, read back only if it is
a regular file the daemon owns) during and after each turn and reloaded at
start: a restart does not reset a day's budget. Codex in auth.json mode
(`agents.creds.codex_auth_json_file` without `openai_api_key_file`) talks
to OpenAI past the gateway, so a `[providers.openai]` table (grants,
models, budgets) is refused while that mode is on: switch to the gateway
key mode. `pelican status` and `pelican doctor` name the mode.

A custom adapter with `provider = "openrouter"` gets the instance's
placeholder token in `key_env` and `http://127.0.0.1:<port>/p/openrouter` in
`base_url_env`. A `git-token` secret with `hosts = ["github.com"]` makes the
turn's git use the gateway: `GIT_CONFIG_*` sets
`url."http://127.0.0.1:<port>/git/<secret>/github.com/".insteadOf =
"https://github.com/"` and sends the placeholder to the gateway only
(`http.<gateway>/.extraHeader`); the gateway forwards git smart-HTTP (ref
discovery, upload-pack, receive-pack) to `https://github.com/` with
`Authorization: Basic x-access-token:<token>`. No TLS interception: the
gateway is the client of the real host. A `header` secret serves
`/h/<secret>/<host>/...` the same way with `auth`. Every wire form of a
route's key the gateway itself sends (the raw key, the percent-encoded
query value, base64 of a Basic credential, the full header value) is
scrubbed from that route's responses; an allowlisted response header that
echoes one is dropped whole. A git response is never altered (pkt-line
lengths): one whose head echoes the token is answered 502, one whose body
does is cut off, and git reports a broken transfer.

Key file paths must be absolute (the daemon and `pelican doctor` run in
different working directories). When the daemon cannot use a key file, the
turn's caller (any instance owner) gets only "the daemon's API key for
claude is unreadable or unsafe; ask the operator"; the path, the reason and
the errno go to the daemon log. `pelican doctor` checks the file as the
user running it: run it as root or as the daemon's user to see what the
daemon sees.

**Credential gateway.** The keys never enter an instance. For each turn the
daemon gives the CLI the instance's placeholder token (`sk-pelican-gw-` + 256
random bits; one per instance, minted by its first turn, dropped when it
hibernates, is destroyed or stops for storage, so a resume rotates it) as
`ANTHROPIC_API_KEY` / `CLAUDE_CODE_OAUTH_TOKEN` / `OPENAI_API_KEY`, and a base
URL on the gateway: `ANTHROPIC_BASE_URL=http://127.0.0.1:3129/anthropic`, codex's
provider `base_url = "http://127.0.0.1:3129/openai/v1"`. The gateway listens
inside the turn's own net namespace (full and light, also with
`network = "deny"`, where it is the only thing the instance can reach); with
`network = "host"` or on `limits_only` it listens on an ephemeral port of the
host's loopback. It accepts only that instance's token, swaps in the real
credential (`x-api-key`, or `Authorization: Bearer` for OAuth and OpenAI) and
forwards over TLS (system CA bundle, host name verified) to the upstream,
streaming the response. Only the API calls the CLIs make are forwarded:
`POST /anthropic/v1/messages`, `POST /anthropic/v1/messages/count_tokens`,
`GET /anthropic/v1/models[/<id>]`, `POST /openai/v1/responses`,
`POST /openai/v1/responses/compact`, `GET /openai/v1/models[/<id>]`, plus the
exact `"METHOD /prefix/path"` entries of `extra_paths`; any other method or
path, and any non-canonical path (empty, `.` or `..` segments, backslashes,
percent-encoded `/`, `\` or `.`), gets 403. Responses pass only an allowlist
of headers (content type, request ids, rate-limit and retry headers;
`Set-Cookie` and the rest are dropped) and are re-framed by the gateway; the
real key is replaced by `[REDACTED]` should it ever appear in a response
header or body. The upstreams are https only; `http://` is accepted only to a
loopback host with `allow_http_loopback = true` (test mocks), checked on the
resolved address too, and a legacy `claude_base_url` / `codex_base_url` is
used as the upstream when the `[agents.gateway]` key is empty. Usage
(requests, input/output tokens read from the responses, best effort) is kept
per instance in its `agent.json` and shown by `pelican status <inst>`. With
`max_tokens_per_day` each request reserves an estimate before it goes
upstream (its body size / 4 plus its top-level `max_tokens` /
`max_output_tokens`, else 4096 for Anthropic and 128000, the provider's
default, for OpenAI), capped at what is left of the day's budget, so one
large request (claude asks for tens of thousands of output tokens) never
needs the whole budget free. All in-flight reservations together never pass
what is left. When the cap leaves less output than the request asks for,
the forwarded body's `max_tokens` (Anthropic) / `max_output_tokens`
(OpenAI) is rewritten down to the reservation minus the input estimate (in
place, padded with spaces, nothing else in the body changes); an OpenAI
request without `max_output_tokens` gets it added as the last member. A
request body the client sent with `Content-Length` always goes upstream
with a `Content-Length`, never chunked: under a budget an OpenAI body is
buffered whole (up to `[agents.gateway] max_request_body`, default
`"8MiB"`, 64KiB to 32MiB; a larger one gets 413 and nothing goes upstream),
rewritten, and sent with its new length. All gateways in the daemon together
buffer at most 64MiB at once; a request past that gets 503 ("gateway busy",
`Retry-After: 1`, `x-should-retry: true`) before anything is reserved. A
buffered body must arrive whole within 30 s plus 1 s per MiB (else 408),
and its buffer is released as soon as it is upstream, before the response. Anthropic bodies are only
rewritten in place and are never buffered. A body the client sent chunked
is forwarded chunked. The upstream therefore
cannot spend past the day's budget by more than the input estimate's error
(body bytes / 4 against the real tokenizer; for a chunked request body, the
bytes seen when the cap was decided). What a request costs above its
reservation is recorded and the gateway refuses until the day's spend is
under the budget again (the next UTC day). A request whose input estimate
alone uses up what is left is refused. It is refused with 429 (`x-should-retry: false`) when less
than 1024 tokens (or a tenth of the budget, if smaller) are left. It is then
charged what the response reports, or the reservation when a complete 2xx
reported no usage. A request cut off mid-response (turn killed, revoked)
is charged the usage the upstream reported (input from the stream's
start, output at least the bytes relayed / 4), else its input estimate
plus the bytes relayed / 4, never more than the reservation. Usage is
saved to `agent.json` every 5 s during a turn, including a long stream's
input tokens before it ends, so a daemon killed mid-turn keeps it. The day is UTC and is
checked per request. Revoking a token (hibernate, destroy, a storage stop)
closes the gateway's listener and cuts its open requests at once. With
`network = "host"` (and on `limits_only`) the gateway port is on the host's
loopback, so the placeholder token in the CLI's environment is readable by
other processes of the same uid on the host, which could use it until the
turn ends or the instance is revoked; unauthenticated connections there get
5 s to send their request head and a small cap of their own. A ChatGPT login for codex
cannot be proxied: `codex_auth_json_file` copies it into the agent home, the
instance can read it, and `pelican doctor` / `status` warn; an
`openai_api_key_file` wins when both are set.

A system service's PATH does not include `~/.local/bin`: set the paths
explicitly, e.g. `claude = "/root/.local/bin/claude"`. `pelican doctor`
resolves claude and codex with the daemon's own resolver: the configured
path, else the running daemon's PATH (the daemon is the process on the
other end of its socket, SO_PEERCRED; its PATH comes from
`/proc/<pid>/environ`), else, as root with no daemon running, systemd's
service PATH. `/proc/<pid>/environ` is read to its end (procfs reports
size 0); an empty environment or one without PATH is named, with the
built-in PATH the daemon then searches. When the daemon's environment
cannot be read, doctor says so (path and errno; run it as root) instead of
guessing. Doctor also checks, per agent, the `[agents.creds]` key file the
daemon will read: present, a regular file (not a symlink), owned by the
daemon's user, mode 0600; or warns that no key is configured, in which case
that agent's turns are refused up front (`no API key configured for
claude: set [agents.creds] ...`) instead of the CLI's "Not logged in". A
turn the gateway refuses for `max_tokens_per_day` fails with `pelican:
daily token budget for instance X reached (max_tokens_per_day=N); resets
at 00:00 UTC`. A CLI only your shell finds is a
warning that names the `[agents]` line to add. An `agent` image built before
it carried bash is named by doctor, `spawn --agent` and `turn`, with the
rebuild command. As root, every
directory on the binary's path must be root-owned and not group/other
writable (it is bound into instances). Key files: one line, owned by the
daemon user, `chmod 600`; read at every turn, never stored, never given to
an instance. The gateway (below) sends the key to the configured upstream:
trusted config only. Turns reach the API through the gateway whatever
`security.network` says; `"allow"` adds the egress proxy for everything else.

```sh
pelican image create agent        # once; spawn --agent uses `agent`, else `host`
pelican spawn helper --agent claude
pelican turn helper "add a README with build steps"
pelican spawn coder --agent codex --model gpt-5.1-codex
```

The `agent` image carries bash (`/bin/bash`, `SHELL=/bin/bash` in every
turn): Claude Code runs its Bash tool only through bash or zsh. Codex
chooses its tools from what it knows about the model: name one with
`--model` (recorded in the instance's `agent.json`, passed on every turn).
Without it codex uses its own default, and when the provider does not
describe that model (a proxy, a mock) codex offers no shell tool at all.

#### MCP servers, hooks, instructions and settings

Each CLI's own features are written into its native config in the agent
home before every turn (formats checked against the installed CLIs:
claude 2.1.333 `--mcp-config` JSON and settings.json `"hooks"`; codex 0.171
`[mcp_servers.<name>]` in config.toml and `$CODEX_HOME/hooks.json`).

```toml
[agents]
hooks_file = "/etc/pelican/agent-hooks.json"   # every agent instance; a spawn's --hooks wins

[agents.mcp.docs]                  # every agent instance; a spawn's --mcp docs=... wins
command = "python3"                # stdio: runs inside the instance, cwd = the workspace
args = ["tools/mcp_docs.py"]
env = ["DOCS_DIR=/workspace/docs"]

[agents.mcp.github]
url = "https://api.githubcopilot.com/mcp/"     # remote, streamable HTTP
headers = ["Authorization: Bearer <token>"]
```

Per instance: `pelican spawn <n> --agent claude|codex --mcp NAME=SPEC
(repeatable) --hooks FILE --settings FILE --instructions FILE`.

- **MCP, stdio** servers run inside the instance, as its uid, with its
  isolation (the same as a tool's shell command). The program must exist
  in the instance: in the image or written to the workspace. Claude gets a
  `--mcp-config` file and `mcp__<name>` plus `ToolSearch` on its allowlist
  (claude defers MCP tools behind ToolSearch); codex runs them with its
  approvals off (`never`, or bypassed on full/light).
- **limits_only**: that rung has no containment (codex launches MCP
  servers and hooks outside its own sandbox; claude runs them as the host
  account), so stdio MCP servers and hooks are refused there for both CLIs,
  at spawn (`--mcp` with a command, `--hooks`) and at every turn
  (`[agents.mcp.*]` commands, `hooks_file`): "limits_only has no
  containment: stdio MCP servers and hooks are refused; use full or light".
  Remote (`url`) servers stay allowed.
- **MCP, remote** (`url`) servers are reached from inside the instance, so
  the network policy applies: with `security.network = "deny"` they are
  unreachable; with `"allow"` their host must be in `security.egress_allow`
  (an empty list allows any public host). `pelican doctor` and
  `pelican status <inst>` warn when a configured server is blocked. Headers
  you put in the config are written into the agent home, which the
  instance can read: use a token scoped to that server.
- **Hooks** use the Claude Code schema (`{"SessionStart":[{"hooks":[{"type":
  "command","command":"..."}]}]}`, bare or wrapped in `{"hooks":...}`).
  Each handler is `{"type":"command","command":"<non-empty>"}` with optional
  `timeout` (1..86400 s), `statusMessage`, `async`; `matcher` is an optional
  string; anything else is refused with the reason. They run inside the
  instance. Codex runs operator hooks only with
  `--dangerously-bypass-hook-trust`, which Pelican passes when hooks are
  configured. `hooks_file` must be a regular file (opened without following
  symlinks and non-blocking, so a FIFO is refused at once) owned by root or
  the daemon user, not group/other-writable, at most 16 KiB and a valid
  hooks object: it is checked at daemon start and at every `config reload`,
  and a bad one refuses the reload with the reason (old config kept).
- **Workspace configuration never applies.** The workspace is writable by
  the instance, so a turn could otherwise plant settings for the next one.
  Claude runs with `--setting-sources user --strict-mcp-config`: only the
  settings.json Pelican writes into the agent home before every turn, and
  only the `--mcp-config` servers, load; a workspace
  `.claude/settings.json`, `.claude/settings.local.json` (allow rules,
  hooks, helpers) or `.mcp.json` is ignored. `CLAUDE.md` still loads:
  `--setting-sources user` alone would drop it, so the workspace is added
  back with `--add-dir .` and `CLAUDE_CODE_ADDITIONAL_DIRECTORIES_CLAUDE_MD=1`
  (that loads its CLAUDE.md, not its settings).
  Codex reads a workspace's `.codex/config.toml` and `.codex/hooks.json`
  only for a project marked trusted (`[projects."<path>"] trust_level`) in
  `$CODEX_HOME/config.toml`, which Pelican rewrites every turn with no
  `projects` table (and a fragment may not set it), so the hook-trust bypass
  covers Pelican's own hooks file only. Verified against claude 2.1.333 and
  codex 0.171 (`tests/e2e/t_d5mcp_native.sh`).
- **Instructions**: both CLIs read `CLAUDE.md` / `AGENTS.md` from the
  workspace every turn, so `pelican write <n> CLAUDE.md < file` works at any
  time; `--instructions FILE` does that write right after the spawn.
- **Settings** fragments (JSON objects) are merged into claude's
  settings.json (deep; `env` merges) or rendered into codex's config.toml
  (nested objects become tables, merged with Pelican's). Only an
  **allowlist** of known-safe keys is accepted (both CLIs add
  security-relevant keys every release, so a denylist would lag); anything
  else is refused with a message naming the key and the allowlist:
  - claude: `env`, `model`, `alwaysThinkingEnabled`, `effortLevel`,
    `includeCoAuthoredBy`, `includeGitInstructions`, `attribution`,
    `outputStyle`, `language`, `respectGitignore`, `spinnerTipsEnabled`.
  - codex: `model`, `model_reasoning_effort`, `model_reasoning_summary`,
    `model_verbosity`, `model_context_window`,
    `model_auto_compact_token_limit`, `hide_agent_reasoning`,
    `show_raw_agent_reasoning`, `project_doc_max_bytes`,
    `project_doc_fallback_filenames`, `tool_output_token_limit`,
    `personality`, `web_search`, `shell_environment_policy` (`inherit`,
    `exclude`, `include_only`, `set`, `ignore_default_excludes` = false
    only), `features` (entries may only be `false`).
  - `env` / `shell_environment_policy.set` may not name the base URL,
    credentials or provider (`ANTHROPIC_*`, `OPENAI_*`, `CODEX_*`,
    `CLAUDE_CODE_USE_*`, `AWS_*`, ...), updater, telemetry, proxy, TLS,
    `LD_*`, `PATH`, `HOME`, `SHELL`, `BASH_ENV`, `ENV`, nor contain `=`.
  - Keys Pelican sets say so ("is set by pelican"): claude `permissions`,
    `*Helper`, `hooks`, `disableAllHooks`, `enableAllProjectMcpServers`,
    `enabledMcpjsonServers`, `enabledPlugins`, `statusLine`, `sandbox`,
    ...; codex `projects`, `notify`, `permissions`, `default_permissions`,
    `model_provider(s)`, `sandbox_mode`, `approval_policy`, `mcp_servers`,
    `profile(s)`, `hooks`, ...
- **MCP env and headers**: a name may appear once (headers compared
  without case), and an env name may not contain `=` (nor a header name
  `:`), so a spec reads back exactly as written.

A server or hook removed from the config stops applying at the next turn
(the old file is removed from the agent home).

#### Turn admission (`[governor]`)

Thousands of agent instances can share one box because only K turns run at
once; the others wait in a fair queue (`[queued] position N` on stderr) and
then stream as usual. Defaults suit most hosts:

```toml
[governor]
max_live_turns = 0            # 0 = auto: min(memory / per-turn memory, CPUs x turn time / CPU-s per turn)
turn_memory_estimate = "0"    # per-turn memory; "0" = per agent (claude 160MiB, codex 72MiB)
cpu_pressure_max = 40.0       # cpu.pressure full avg10 (%) of the pelican cgroup that holds the queue; 0 = off
memory_pressure_max = 20.0    # memory.pressure full avg10 (%) that holds the queue; 0 = off
max_queued_turns = 10000      # past it `turn` is refused (limit_reached)
queue_timeout = "10m"         # a turn queued this long fails; "0s" = never
```

Auto K starts from measured priors (per-turn memory: the real CLIs' turn
peak on the agent image, claude ~121 MiB and codex ~34 MiB, plus 40 MiB for
tools; CPU and turn length from the density spike, ADR 0001) and learns
each finished turn's CPU time, memory peak and length from its cgroup.
What it learned is kept in `<data_dir>/admission.json` (saved at most every
5 s and when the daemon stops), so a restart does not start over from the
priors; delete the file to start cold. While a kind is cold (fewer than 4
of its turns finished), its turns reserve their instance's memory_max, so a
first wave starts a few turns and prices the next ones on what their live
peaks showed (an explicit `turn_memory_estimate` is used as is). The CPU
budget is the smallest of `host.cpu`, the pelican cgroup's `cpu.max` and the
online CPUs; memory is `host.memory` minus the daemon, and each turn's
estimate must also fit under the high watermark and in the pelican cgroup's
real headroom (`memory.max` minus committed memory, its parents included),
the first turn too. Committed memory is `memory.current` without the
clean page cache (`active_file + inactive_file - file_dirty -
file_writeback` in memory.stat), so a busy file cache does not hold turns;
dirty and writeback cache and all slab still count. The PSI gate reads
`full` avg10, a starvation signal (every runnable task in the pelican
cgroup waited at once), not `some`: on a shared VPS `some` mostly reflects
the neighbours' load. `full` can stay near 0 while pelican's own turns fill
every CPU, so with an explicit `max_live_turns` above the learned CPU bound
new turns also wait while cpu.pressure `some` avg10 is 80% or more and live
turns are at that bound (`held: cpu.pressure some avg10 over 80% ...`). A
turn that would make one more resident instance while
`runtime.max_active_instances` are already resident waits (`held:
runtime.max_active_instances ...`) rather than evicting an idle one. With
no turn live the first turn may still take a slot, which evicts a resident:
a run of turns one at a time on non-resident instances would otherwise
evict, each time, the resident the previous turn made. So the first turn
takes a slot only from a resident idle for 60 s or more and otherwise waits
(`held: ... none idle for 60 s ...`); raise `max_active_instances` if turns
on many instances should not take turns being resident. Each turn's reservation (its kind's estimate when it is
admitted, at least `instance.memory_min`, at most the instance's memory_max)
is the governor's memory floor for its instance, so a running turn is
never squeezed below it; a turn waits while the floors in use (every
resident's minimum, live turns' reservations) plus its own would exceed
the governor's pool (minus `parent_reserve` in strict mode). The
reservation is a floor, not a ceiling: while the pool has room a live
turn's `memory.high` is its memory_max, and when a live turn's memory goes
past its reservation the reservation grows in place (its peak plus 1/8, at
most memory_max; daemon log `reservation grown to`), which holds new turns
until it is released. Live turns share the pool's room in proportion to
what each still lacks, and their `memory.high`s plus the other residents'
usage plus the daemon's own share stay under the parent's memory.max less
`lend_reserve`, checked every plan. A turn's reservation is never more
than what the pool could give it with no turn live (never less than the
kind's prior), so even a cold kind with memory_max = host.memory starts
its first turn. A turn that succeeds teaches the per-kind estimate; one
that fails teaches its memory peak once; one odd turn moves an estimate by
at most 1.41x, and estimates fade back toward the priors with a 6 h
half-life. They are kept in `<data_dir>/admission.json` (read only if it
is a regular file of the daemon's user, not group/other-writable). Under
real pool pressure the order is: grow live turns → evict idle residents →
hold new turns → fail a stalled turn. A live turn the pool starves (its
`memory.high` under its memory_max and its memory.max, pressing on it with
almost no CPU progress) sends `<instance>.turn.stalled` after 20 s and,
once no idle resident or older turn can give it room, fails after 120 s
with `turn stalled: out of memory headroom (pool X MiB, instance ...)`
instead of running to `limits.turn_timeout`. All keys apply live
(`pelican config set governor.max_live_turns=8`). `pelican status` shows
`turns: live L/K`, the queue, the learned numbers and the PSI gate.
`pelican turn --detach` returns once the turn is queued or started; follow it
with `pelican await '<name>.*'`.

### Services, exec and several sessions in one instance

An agent instance is a full environment: start a dev server next to the
agent, exec into it, and run more than one agent session:

```
pelican spawn helper --agent claude
pelican proc start helper web -- python3 -m http.server 8000
pelican exec helper -- curl -s http://127.0.0.1:8000/   # same loopback and pid space
pelican session open helper review --agent claude
pelican turn helper "review the last commit" --session review
pelican proc ls helper
pelican proc attach helper web       # replays its output, follows it
pelican proc kill helper web         # the namespace anchor exits with the last process
```

While something runs in an agent instance, a small namespace anchor
(`pelican __anchor`, the daemon binary itself) holds its namespaces; turns
join them. With nothing running it is gone, so an idle agent instance still
costs no process. On the full rung the anchor binary is bound read-only into
the instance, so every directory on the daemon binary's path must be
root-owned and not group/other-writable (true for /usr/local/bin).

The daily token budget (`agents.max_tokens_per_day`) counts every session
of the instance together (`instances/<n>/usage.json`); opening a new session
or closing one does not reset or reduce the day's total. Each session's own
counts are shown for information.

Named processes are contained by their cgroup leaf. On a host without an
instance cgroup (rootless without delegation) the instance has its own pid
namespace instead: when a named process exits, the rest of its session is
killed with it, and tasks that left their session (daemonized) count toward
the 32-process limit until the namespace anchor ends. The anchor is not
dumpable (no same-uid ptrace or /proc reads); without a pid namespace a
process of the workload uid could still signal it: the daemon then stops the
instance's processes and logs it, and the next `proc start` or turn starts
a fresh anchor. Terminals on the full rung get the instance's own devpts, so
`tty` prints `/dev/pts/N`; TIOCSTI and TIOCLINUX (typing into a terminal)
fail with EPERM in every sandbox.

`pelican term helper` opens an interactive shell in the instance (a pty;
Ctrl-] detaches). Services survive a daemon crash or upgrade restart: they
are re-adopted and listed (`pelican proc ls`), their output replayed; a
clean `pelican daemon stop` hibernates instances as before.

### Scheduler policy (`[scheduler] policy`)

The governor's ordering and sharing are pluggable (live on `config reload`):

```toml
[scheduler]
policy = "fair-share"   # default, v0.2 behaviour
# "priority":    [profiles.<name>] priority = -128..127, highest first
# "deadline":    `pelican turn --deadline 5m|<RFC3339>` (protocol `deadline_ms`), earliest first
# "bin-packing": largest turn/spawn that fits first
# "reserved":    the tables below
# "external":    your proposer process (below)

[scheduler.reserved.team-a]
owner = 1001            # a uid, or profile = "<name>" (default: the table name)
memory = "1GiB"         # guaranteed to its resident instances, never lent away
cpu_weight = 400        # least split/CPU weight

[scheduler.external]
socket = "/run/pelican-sched.sock"   # you run the proposer; root-owned 0600 is wise
timeout = "200ms"                    # 10ms..2s
```

Reservations must add up to at most `host.memory` (the load refuses more).
With `external`, the daemon writes one JSON line per tick
(`{"t":"sched.snapshot","epoch":N,...}`) to a new connection on `socket` and
reads one line back on a later tick (the exchange never blocks the governor;
a reply arriving after `timeout`, or for another epoch, is dropped) (`{"t":"sched.propose","epoch":N,"weights":{...},
"turn_order":[...],"admit_order":[...],"evict_order":[...]}`); see
ARCHITECTURE §3 "Scheduler policies". Pelican clamps every proposal and falls
back to fair-share on a timeout, an unreachable socket or garbage;
`pelican status` shows `scheduler: policy external; external ok|timeout|...`.

### Resource profiles (`[profiles.<name>]`)

A profile names per-instance limits; `pelican spawn <n> --profile <name>`
uses one, `[instance] profile = "<name>"` makes one the default (no profile:
the `[instance]` values, as before).

```toml
[instance]
profile = "small"            # default for spawns without --profile

[profiles.small]
memory_min = "64MiB"         # the governor's guaranteed floor for it
memory_max = "512MiB"        # its memory size; --memory may ask within min..max
storage_max = "2GiB"
cpu_weight = 50
cpu_max = 1.0                # cgroup cpu.max in CPUs; 0 = none
pids_max = 512
swap_max = "0"

[profiles.db]
memory_min = "256MiB"
memory_max = "2GiB"
hibernate = false            # never evicted or parked by the governor
lifecycle = "resident"       # a name, validated by the lifecycle feature
network = "backend"          # must name a [networks.backend] (see Networks)
```

- A key left out takes the `[instance]` value. Unknown keys are refused
  (a typo must not silently widen a limit).
- `[instance]` is the operator ceiling: every profile value is clamped to
  `instance.memory_max`, `storage_max`, `pids_max`, `swap_max`, raised to
  `instance.memory_min`, and `cpu_max` is clamped to `host.cpu`. The daemon
  log and `pelican config get` print a warning when a value is clamped.
- The governor still enforces the aggregate: a profile whose `memory_min`
  can never fit the pool is refused at spawn. `hibernate = false` instances
  count against the budget like any other; a spawn whose non-evictable
  floors would exceed the pool is refused (`limit_reached`).
- The resolved values are the instance's launch record (`profile` in its
  directory): restart and re-adopt keep them. `pelican config reload`
  re-resolves every recorded profile: memory (memory.max via the governor),
  cpu.weight, cpu.max, pids.max, memory.swap.max, storage_max and hibernate
  apply live to running instances, and the reload says which instances
  changed (`profiles applied live to: web (memory_max, cpu_max)`);
  lifecycle and network changes apply at the next launch. A profile removed
  from the config leaves its instances on their recorded values.
- `pelican list` has a PROFILE column; `pelican status <n>` prints
  `profile: <name>`. Profiles are edited in the file (`config set` does not
  write `profiles.*` keys), then `pelican config reload`.

### Networks and port forwarding (`[networks.<name>]`, `pelican port`)

Each instance gets a network policy: `pelican spawn <n> --network <name>`,
else its profile's `network`, else `[instance.network]` (same keys), else the
v0.2 `[security] network` / `egress_allow` (`allow` = mode `isolated` with
outbound `public`, or `allowlist` with the list; any CONNECT port). The name
`default` (spawn `--network default` or a profile's `network = "default"`)
always means that default policy and needs no table (it is recorded as
`default`, so it never falls back to the profile's network); `[networks.default]` is
refused as a reserved name.

```toml
[networks.backend]
mode = "isolated"            # isolated | deny ("host" only in [instance.network])
outbound = "allowlist"       # public | allowlist | none: the CONNECT proxy (127.0.0.1:3128)
allow = ["github.com", "*.npmjs.org"]
ports = [443, 22]            # CONNECT destination ports; default [443]; [] = none
forward = ["db.internal:5432"]   # TCP endpoints relayed into the instance
unix_sockets = false         # AF_UNIX inside the instance (full rung only)
project = true               # same-owner instances on it reach each other by name
expose = [8000]              # ports each member offers its peers
owners = [1000, 1001]        # uids that may pick it at spawn (default: anyone allowed to spawn)
```

- **owners**: without it, any user allowed to spawn may select the network
  (by `--network` or through a profile); with it, a spawn by another uid is
  refused with a message. Only on named networks.

- **forward**: for clients that ignore proxies (database drivers, ssh). On the
  full rung each endpoint listens inside the instance on `127.78.0.<i>:<port>`
  (i = its position, from 1) and its host name maps there in the instance's
  `/etc/hosts` (a daemon-owned file bound read-only; an IP literal gets no
  name); on light it listens on `127.0.0.1:<port>`. The daemon resolves and
  dials the endpoint from its own namespace. Forward entries are operator
  config and count as exact allow entries (private and loopback addresses are
  allowed, as for an exact `egress_allow` entry).
- **project**: instances of one owner on the same project network get
  `<instance>` and `<instance>.<network>.pelican` in `/etc/hosts`
  (127.77.x.y), served by a relay in the member's namespace that dials
  `127.0.0.1:<port>` inside the peer's own namespace, for the peer's `expose`
  ports only. Members never share a namespace; another owner's instances on
  the same network name are never linked or named. Links follow the
  instances: hibernate drops them, resume brings them back. Names need the
  full rung (light: no mount namespace, so no hosts file).
- **unix_sockets**: picks the seccomp filter that allows AF_UNIX for that
  launch only, and only on the full rung (own mount and net namespace: pathname
  sockets resolve inside the rootfs, abstract ones are per netns). On light
  or limits_only the spawn is refused with a message, never silently relaxed.
  A pathname socket reachable through a bind would still connect out
  (connect() on a socket inode crosses namespaces), and a live tree cannot be
  checked for that (a socket can appear right after a scan; host changes show
  through read-only binds). So **`unix_sockets = true` needs sealed images**:
  the launch binds only the instance's own dirs (workspace, agent home, hosts
  file) and image layers from the daemon's store that are sealed. An image
  is sealed when its build recorded `socket_free` in its manifest (the layer
  was scanned once, at `image create`: no socket, fifo or device node, no
  group/other-writable dir apart from the top-level `tmp` and `workspace`,
  which every launch covers with a tmpfs and the instance's own dir) and it
  binds no host dir; at launch every layer's manifest must carry it, and the
  pinned layer dir, its image dir and the store dir must be owned by root or
  the daemon's user and not writable by anyone else. `minimal`, `agent` and
  images extended from them are sealed; the `host` image (live host dirs),
  any `bind:` image, operator host binds and agent binaries bound from the
  host are not: the launch is refused with a message naming the path or the
  image. Images built before this release lack the record: rebuild them
  (`pelican image rm <name> && pelican image create <name>`).
- **deny**: no proxy, no forwards, no links.
- Bandwidth: `host.network_bandwidth` caps the proxy and, separately, all of
  an instance's relays together (per direction).
- Caps (`[network]`): `max_forwards` (256), `max_project_links` (1024),
  `max_relay_connections` (512, all relayed connections) with
  `max_relay_connections_per_owner` (128) for one owner's relays. A client of
  a token or private port forward first holds a slot of a separate small
  pre-auth pool, `max_relay_handshakes` (64; one forward takes at most min(8, max(1, N/4)) of
  them, so one forward's silent clients cannot starve the others), for at most
  `relay_handshake_timeout_ms` (3000, the private forward's peer lookup
  included); only once authenticated does it count against the quotas above,
  so unauthenticated clients cannot exhaust them. Per-owner counts free their
  slot when an owner's last connection ends; with 256 owners holding live
  connections at once, a new owner's connection is refused.
  `relay_idle_timeout_s` (300) closes relayed connections without traffic.
  Every connection into an instance's namespace forks a short-lived setns
  helper; `relay_dials_per_second` (20, per target instance; 200 daemon-wide)
  bounds that fork rate.

Port forwarding into an instance (never into the host namespace):

```sh
pelican port web 8000              # token: prints address + 256-bit token
pelican port web 8000 --private    # loopback, only your uid's connections
pelican port list
pelican port close web 8000
```

A token forward listens on `[instance.ports] bind` (default 127.0.0.1) and
relays a connection only after its first line equals the token. The token
travels in cleartext: a `bind` other than loopback is refused unless
`[instance.ports] insecure_bind = true` (prefer 127.0.0.1 and an SSH tunnel).
A private forward listens on 127.0.0.1 and relays only connections whose peer
socket belongs to the instance owner: per connection, the daemon finds its
own accepted socket by inode in `/proc/net/tcp` and exactly one ESTABLISHED
peer row mirroring it in `/proc/net/tcp` or `/proc/net/tcp6` (an IPv6 client
on `::ffff:127.0.0.1`); none or several: refused. Any doubt refuses too:
either table unreadable (a host booted with `ipv6.disable=1` has no tcp6, so
private forwards are refused there: use a token forward), a read error, an
over-long line, more than 1 000 000 rows, or the handshake timeout. Only the owner or an
admin opens or closes one; `[instance.ports] max` (8) per instance. Forwards
are saved with the instance (`instances/<n>/ports`, 0600: it holds the
tokens) and come back after a daemon restart with the same token and local
port (any free port if that one was taken meanwhile); they need a running program
or, for an agent instance, its namespace anchor (turns join the anchor's
namespace, so forward endpoints, project links and port forwards are there
for them). An instance re-adopted after a daemon restart gets its forward
endpoints and project links back in its verified namespace; saved
`pelican port` forwards listen again once the instance runs (`port list`
shows them meanwhile, not listening). Network changes in the
config apply at each instance's next launch.

### Lifecycle policies (`[lifecycle.<name>]`)

A lifecycle policy says when an instance is parked, hibernated, destroyed or
woken. `pelican spawn <n> --lifecycle <name>` picks one; else the profile's
`lifecycle`, else `[instance] lifecycle`; none = persistent (the v0.2
behaviour). The six mode names are built-in policies, so
`--lifecycle ephemeral` works without a table; a table of the same name
overrides the built-in. Unknown names and unknown keys are refused.

```toml
[instance]
lifecycle = "persistent"     # default for spawns without --lifecycle

[lifecycle.quick]
mode = "reactive"            # ephemeral | persistent | reactive | resident | scheduled | manual
idle_timeout = "2m"          # default hibernation.idle_timeout
auto_resume = true           # a turn or exec on a hibernated instance resumes it
eviction = "graceful"        # SIGTERM, wait `grace`, then kill | immediate
grace = "10s"

[lifecycle.nightly]
mode = "scheduled"
schedule = "0 3 * * *"       # 5-field cron (UTC: minute hour day month weekday) or "@every 10m"
turn = "review yesterday's commits"   # agent instances: the prompt each tick runs as a turn

[lifecycle.oneshot]
mode = "ephemeral"
max_lifetime = "1h"          # destroyed this long after spawn even if still running
keep_workspace = false       # true: hibernate (keep the files) instead of destroying
```

- **ephemeral**: destroyed when its program exits (an agent instance: when its
  first turn ends), when idle for `idle_timeout`, or at `max_lifetime`.
- **persistent**: idle → parked (if `[governor] park_after`) → hibernated
  after `idle_timeout`; evicted under pressure; resumed on request when
  `limits.auto_wake` (or the request's `wake`) says so.
- **reactive**: never parked; hibernated after `idle_timeout` (also after its
  program exited); a turn or exec resumes it first (`auto_resume`, default on).
- **resident**: never parked, never evicted by idle or pressure. Like a
  `hibernate = false` profile it counts in the non-evictable floor check: a
  spawn whose floor plus the other residents' floors exceeds the pool is
  refused (`limit_reached`).
- **scheduled**: a program instance runs at spawn, is hibernated when the
  program exits, and on each `schedule` tick is woken (its program runs again
  through admission); a tick while the last run still runs is skipped. An
  agent instance (`--agent`) has no program: with `turn = "<prompt>"` each
  tick queues that prompt as a detached agent turn (the instance is resumed
  first if the daemon evicted it; a tick while its last turn runs or waits is
  skipped; follow it with `pelican await --until result <name>`). The prompt
  is read from the config at each tick, so `config reload` changes it. Each
  tick publishes `<instance>.schedule.tick`.
- **manual**: never hibernated by idle, never auto-resumed: `pelican resume`.

Idle means no turn, no exec and no named process running: a dev server
started with `pelican proc start` keeps an instance (any mode, or none) from
idle hibernation and idle eviction, though `park_after` may still freeze it.
An ephemeral agent instance ends when its turn has ended and nothing it
started runs on. Hibernate and destroy stop every process of the instance
(the program, named processes, execs, the namespace anchor); named
processes are not restarted on resume unless started with
`pelican proc start --restart on-resume` (or `always`), which starts them
again when the hibernated instance is resumed.

The resolved policy is the instance's record (`lifecycle` in its directory);
a daemon restart reads it back and re-arms every timer from absolute times
(spawn time, last activity, the schedule grid). `pelican status <n>` shows
`lifecycle: <name> (<mode>), next: <transition> in <N>s`; `list --json`
rows carry `lifecycle`, `lifecycle_mode`, `next_transition` and
`next_transition_ms`. Policies are edited in the file, then
`pelican config reload`; a changed policy applies to new spawns (existing
instances keep their record).

### Protocol limits (`[limits]`)

Every protocol limit that was a constant in v0.2 is a key under `[limits]`
whose default is the v0.2 value. They are **ceilings**: a client asks per
connection (`hello.limits`, docs/PROTOCOL.md) and gets `min(asked, ceiling)`;
a client that asks nothing gets v0.2 behaviour.

```toml
[limits]
max_execs_per_connection = 64   # let clients ask for up to 64 running execs/turns per connection (default ask stays 16)
max_upload = "16GiB"            # one streamed upload (upload.begin)
max_turn_timeout = "12h"        # ceiling for `pelican turn --timeout`
on_disconnect = "detach"        # a dropped client's execs keep running (re-attach with proc.attach)
auto_wake = true                # a turn or exec on a hibernated instance resumes it first
```

- Prompts over `max_prompt` (124 KiB, one argv element) go by upload
  (`pelican turn <name> --prompt-file F` does it; on the wire
  `upload.begin {purpose: "prompt"}` then `turn {prompt_upload}`), up to
  `max_prompt_upload` (8 MiB). claude and codex get such a prompt on stdin;
  an `[agents.<name>]` adapter needs `prompt = "stdin"` or `"file"` (argv
  takes at most 124 KiB).
- Files of any size up to `max_upload` stream into the workspace in chunks
  (`pelican upload <name> <local-file> <path>`), checked against the
  instance's storage limit as they arrive, and resume by offset after a
  dropped connection for `upload_resume` (10 min): `pelican upload ...
  --resume <id>` (the id is printed when the upload starts).
- `pelican exec <name> --detach [--name P] -- cmd` starts a durable process
  that survives its client; `pelican attach <name> P [--since N]` replays its
  last `proc_ring` bytes of output and follows it to its exit code. At
  most `max_durable_procs` per instance; not kept across a daemon restart.
- `--wake` on `pelican turn` / `pelican exec` resumes a hibernated instance
  first (what `auto_wake = true` does for every request).
- `turn_timeout` is the default turn timeout; `agents.turn_timeout` stays an
  alias (used while `limits.turn_timeout` is left at "10m").
- `pelican status --json` shows the ceilings under `limits`.

### Monitoring: `pelican top` and metrics

`pelican top` is a live view over the daemon socket, refreshed every second.
It needs no curses: raw ANSI, so it works over plain ssh. Keys: `q` quit,
`s` / `S` next / previous sort key (instance, owner, kind, state, mem, cpu,
storage, tokens, last), `f` filter (`state=turn`, `owner=1000`,
`kind=codex`, or just `turn`), `F` clear the filter, space refresh now.

```text
pelican top - up 3h12m, 1500 instances, restarts 0
Mem: pool 3.1G/6.0G headroom 2.9G; host avail 3.3G/7.8G  Swap: 1.0G/8.0G
PSI some avg10: cpu 12.0% mem 0.4% io 1.1%  Storage: 41G/60G
Turns: live 19/19, queued 212 (wait p50 4.1s p95 38.0s), finished 18211
Gateway: 31.5 req/s, 410K requests, tokens today 52M
sort mem, filter none, 1500 shown   q quit  s sort  f filter
INSTANCE                    OWNER KIND   STATE              MEM   CPU% STORAGE TOK/DAY  TOKENS  LAST
review-0042                  1000 claude turn             182M   61.0     12M     41K    1.2M    0s
```

States: `running` (a program runs), `turn` (an agent turn runs now),
`queued` (waiting for a turn slot or a spawn), `hibernated` (evicted: no
RAM, session on disk), `evicted` (stopped by storage enforcement where there
is no cgroup to freeze), `frozen-storage` (frozen over `instance.storage_max`
or `host.storage`), `idle`, `failed` (the launch failed). `parked` and
`reclaimed` belong to the park ladder (v0.4) and appear once it lands.
CPU % is one CPU = 100, from two samples. LAST is the age of the last turn
(or last activity).

Without a TTY, or with `--once`, it prints one plain snapshot (two samples
500 ms apart, for CPU % and req/s) and exits; `--json` prints the raw
`metrics` answer (docs/PROTOCOL.md). Root and the daemon's user see every
instance; any other socket user sees only their own rows (the header's
host-wide numbers still count all, and say how many rows are hidden).

Note that those host-wide numbers tell a non-admin socket user about other
owners' activity in aggregate: instance counts by state, how many rows are
hidden, turns finished and their results, queue depth and wait histogram,
gateway token totals, pool memory and PSI. Set
`[metrics] host_totals_for_owners = false` to hide them: non-admin callers
of `pelican top` / `pelican metrics` then get only their own instances'
counts and tokens (`top` says "Host totals hidden"), admins still get
everything.

`pelican metrics` prints Prometheus text (format 0.0.4). The daemon can also
serve it, off by default:

```toml
[metrics]
listen = "127.0.0.1:9464"   # "" = off; numeric host:port, IPv6 as "[::1]:9464"
token_file = ""             # absolute path of a 0600 file holding a bearer token
per_instance = false        # instance/owner labelled series (needs token_file over HTTP)
host_totals_for_owners = true
```

`GET /metrics` (or `/`) answers; other paths 404, other methods 405, a
malformed request (anything but exactly `METHOD SP PATH SP HTTP/1.0|1.1`
with CRLF line ends) 400.

Who can read what over HTTP: the endpoint cannot tell owners apart, so it
never serves instance names, owners, states or per-instance usage unless
`per_instance = true` AND `token_file` is set and the scraper sends
`Authorization: Bearer <token>` (compared in constant time). `per_instance =
true` with `listen` and no `token_file` is refused when the config is
loaded. Without a token the endpoint serves host-wide totals only, to anyone
who can connect: keep it on loopback (`pelican doctor` warns otherwise) and
scrape through an ssh tunnel or a local agent. With `token_file` set every
scrape needs the token (401 without). The token file must be a regular file
owned by the daemon user, mode 0600 (no group/other bits), one line; if it
is missing or unsafe the daemon logs why and leaves the endpoint off. Plain
HTTP: off loopback the token travels in clear. Owners always see their own
instances over the socket (`pelican metrics --per-instance`, `pelican top`).

```sh
head -c 32 /dev/urandom | base64 >/etc/pelican/metrics.token
chmod 600 /etc/pelican/metrics.token        # owned by the daemon user
# prometheus.yml: authorization: { credentials_file: /etc/pelican/metrics.token }
```

Load: one collection (status, list, owners, /proc readings) serves every
`metrics` request and scrape for 1 s, and the rendered scrape is cached as
long; at most 20 scrapes per second are answered (then 429 with
`Retry-After: 1`), at most 8 connections at once (an idle one is dropped to
make room; 503 when all are busy), 2 s to send the request head and 5 s for
the whole exchange. The `[metrics]` keys are read at daemon start (restart
to change them). Families: `pelican_turns_total{kind,result}`
(result `ok`, `failed`, `error`, `timeout`, `cancelled`),
`pelican_turn_queue_wait_seconds` (histogram), `pelican_turns_live`,
`pelican_turns_limit`, `pelican_turn_queue_depth`,
`pelican_instances{state}`, `pelican_memory_bytes{kind}` (budget, used,
host_total, host_available), `pelican_swap_bytes{kind}`,
`pelican_pressure_some_avg10{resource}`, `pelican_storage_bytes{kind}` (used,
limit), `pelican_gateway_tokens_total{kind}`,
`pelican_gateway_requests_total{kind}`, `pelican_gateway_tokens_today`,
`pelican_daemon_restarts_total`, `pelican_daemon_uptime_seconds`. With
`per_instance = true` (or `pelican metrics --per-instance`):
`pelican_instance_memory_bytes`, `pelican_instance_cpu_seconds_total`,
`pelican_instance_storage_bytes`, `pelican_instance_tokens_total` and
`pelican_instance_state`, each labelled `instance` and `owner` (one series
per instance each: mind the cardinality at 1500 instances). Gateway token
counters keep the totals of destroyed instances the daemon saw, so they only
go up while it runs; `pelican_daemon_restarts_total` counts starts on this
data dir (`<data dir>/daemon.starts`, a 0600 file owned by the daemon user,
written atomically; a file that is not that, a symlink or not a number is
reset to 1 with a warning in the log, never blocking the start).

Cost: nothing extra runs per tick (list rows reuse the tick's own cgroup
`cpu.stat` / `memory.current` sampling of running instances). A collection
lists every instance once (the same work as `pelican list`), at most once a
second however many clients ask. At
1500 instances (bench test in `src/daemon/metrics.zig`, ReleaseFast, this
4-CPU host) building the snapshot takes about 1.6 ms, encoding its 180 KB
JSON about 9 ms, and the per-instance Prometheus text (580 KB) about 2 ms,
on top of the `list` itself.

### Orchestration API (`[api]`, v0.6)

An external control plane (a scheduler, CI, a web backend) can drive the daemon
over HTTP instead of the unix socket: `POST /v1/<method>` with a JSON body, the
same methods, owner checks and error codes (full reference: PROTOCOL.md, "HTTP
API"). It is off by default.

```toml
[api]
listen = "127.0.0.1:7070"                # or "[::1]:7070", or "unix:/run/pelican/api.sock"
tokens_file = "/etc/pelican/api-tokens"  # "<sha256 hex of token> <uid> [admin]" per line
```

```sh
# one token per control plane, kept by the caller; the daemon stores only its hash
tok=$(head -c32 /dev/urandom | base64 | tr '+/' '-_' | tr -d '=\n')
printf '%s 1000\n' "$(printf %s "$tok" | sha256sum | cut -d' ' -f1)" | sudo tee -a /etc/pelican/api-tokens
sudo chmod 600 /etc/pelican/api-tokens && sudo kill -HUP "$(cat /run/pelican/pelican.pid)"
curl -s -H "Authorization: Bearer $tok" http://127.0.0.1:7070/v1/list -d ''
```

- **No TLS in the daemon.** A non-loopback TCP `listen` is refused when the
  config loads, with a message saying so: bind to loopback (or a unix socket)
  and put a TLS-terminating reverse proxy (nginx, Caddy, envoy) in front, which
  can also rate-limit and expire tokens.
- **The token is the identity.** A line `<hash> 1000` acts as uid 1000: it owns
  what it spawns and cannot touch other uids' instances (`403
  permission_denied`). `<hash> 0 admin` has admin authority (every instance,
  `config.reload`, `shutdown`); keep admin tokens few.
- **The tokens file** must be a regular file owned by the daemon user, mode
  `0600`, else the API stays off and the daemon log says why. A bad line refuses
  the whole file. `SIGHUP` or `pelican config reload` re-reads it (revoke a
  token by deleting its line; open connections using it are dropped).
- `GET /v1/health` needs no token and returns the version only. Bounds: 8 KiB
  head, ~1 MiB body (`413` beyond), 10 s to send a request, `max_connections`
  (default 64) open at once, of which one token may hold a quarter (at least 1; more get `429`).
- The unix socket form is created `0600` for the daemon user; the bearer token
  is still required.

### Changing settings on a running daemon

```sh
pelican config set host.cpu=2.5 host.pids_max=20000      # write + reload
pelican config set host.memory=4GiB instance.memory_max=2GiB instance.memory_default=512MiB
pelican config set --no-reload host.cpu=2                 # write only
pelican config reload                                     # after editing the file by hand
```

`config set` checks the whole resulting config before it writes anything, so
keys that depend on each other (host.memory, instance.memory_max,
instance.memory_default) can be changed together in any order. It writes the
file atomically and then reloads the daemon. A reload prints
`config reloaded` only when every changed setting is live. Otherwise it lists
each setting that is not live and why: exit 1 when one failed, exit 3 when
they are only pending (a memory shrink waiting for usage to drop, running
instances on the old launch policy, a needed restart). `pelican status` and
`pelican doctor` keep listing them until they really are live. `config set`
reloads only when the daemon reads the file it wrote; otherwise it says which
file the daemon reads and exits 1.

| Setting | On reload |
| --- | --- |
| `host.cpu`, `host.pids_max`, `host.swap` | written at once to the tree's `cpu.max`, `pids.max`, `memory.swap.max` |
| `host.memory`, `runtime.max_active_instances`, `[scheduler]` | the governor uses them from its next plan (a parent shrink waits until usage fits) |
| `instance.pids_max`, `instance.swap_max` | written at once to every running instance, and used for new ones |
| `instance.storage_max`, `instance.inodes_max`, `host.storage` | at once for every instance: project quota limits rewritten (a refused one fails the reload, exit code not_applied), RLIMIT_FSIZE of running processes updated, every instance re-judged on its next scan (see Storage quotas) |
| `instance.memory_*`, `instance.cpu_weight`, `host.network_bandwidth`, `[security]` network/egress_allow/egress_max_connections/privileged/allow_host_exec | instances launched after the change; the reload is pending (exit 3) and names the running instances that keep the old value; once the value is changed back to what they run with, they no longer count. An instance's size and weight (`instance.memory_default`/`memory_max`, `cpu_weight`) are those it was spawned with, also after a resume; each launch records what it ran with in `instances/<id>/launch-policy`, which a restarted daemon reads for the instances it re-adopts |
| `[agents]` max_tokens_per_day, base URLs, `[agents.gateway]` upstreams/extra_paths/allow_http_loopback, `[security]` network/privileged/egress_allow/egress_max_connections, `host.network_bandwidth` | agent turns started after the change; a running turn's gateway and proxy keep the old value, so the reload is pending (exit 3) and names those turns until they end |
| `[actions]`, `[hibernation]` | at once |
| `api.tokens_file` | re-read at once (a failed read fails closed: all API tokens and connections are dropped until a reload succeeds; connections of removed or changed tokens are closed once their current request is answered) |
| `[limits]` | the next request (read per request); requests in flight keep what they started with |
| `[governor]` park_after, reclaim_after, prefetch, no_park | at once, from the next tick: turning parking off or adding an instance to `no_park` wakes it |
| `runtime.data_dir`, `runtime.max_instances`, `security.sandbox_user`, `security.uid_range`, `security.socket_group`, `[metrics]`, `api.listen`, `api.max_connections` | need a daemon restart (the reload says so: pending, exit 3) |

### cgroup delegation

Host limits are written to the files of the daemon's cgroup tree, and the
kernel shows `cpu.max` or `pids.max` there only when the parent cgroup enables
that controller for its children. As root, Pelican never writes a cgroup it
does not own (the parent of its tree, often `/sys/fs/cgroup` itself): when a
controller is missing there, the reload names the setting (`host.cpu: cpu
controller not enabled on <parent>, which Pelican does not own; enable it
yourself`) and exits 1 on every reload until it is fixed. Enable it in every
ancestor's `cgroup.subtree_control` (`echo +cpu > <parent>/cgroup.subtree_control`),
then `pelican config reload`. Rootless, the delegated cgroup is Pelican's, so
a reload enables a controller there when systemd delegated it; otherwise
delegate it to the user manager (`systemctl edit user@<uid>.service`,
`[Service]` `Delegate=cpu cpuset io memory pids`) and restart the user
manager. Controllers the instances need (pids) are enabled in the tree's own
base. A daemon with no cgroup tree at all (rootless without delegation)
enforces no cgroup limit: `status` and `doctor` list them as not enforced, and
a reload that changes one exits 1.

A host `pids_max` must leave room for what already runs: a cap below the
tasks in the tree plus 64 (the daemon's own `runtime/` group sits under it)
is refused and not written.

### Installer options

```text
--start            enable and start the service after installing
--no-systemd       do not install a systemd unit
--prefix DIR       stage the files under DIR (for packaging and tests); a staged
                   install never runs systemctl, groupadd or apparmor_parser,
                   and --start is ignored (exit 0)
--unit-name NAME   install the unit as NAME.service (default: pelican)
--runtime-unit     root only: put the unit in /run/systemd/system (gone at
                   reboot) and enable it with --runtime; with --prefix the
                   files stay staged but systemctl runs for this one unit
--binary PATH      install this binary instead of the bundled one
--apparmor-userns  root only, opt-in; see "Rootless on Ubuntu" below
--uninstall        remove what was installed; keeps data, an edited config
                   and the kept copy of install.sh
--purge            with --uninstall: also remove config, the group, the
                   pelican subuid/subgid entry if the installer added it, the
                   kept copy of install.sh, what the daemon left in its run
                   dir, and the data dir if the installer created it
--purge-data       --purge, and remove the data dir even if the installer did
                   not create it (all instances, images and checkpoints)
```

The installer looks up every tool (`id`, `getent`, `useradd`, `systemctl`,
`apparmor_parser`, ...) on a fixed `PATH=/usr/sbin:/usr/bin:/sbin:/bin`, never
on the caller's `PATH` (which `sudo -E` or `su` can carry over). No
environment variable switches on account changes for a staged install, or any
other test behaviour; the e2e tests use their own patched copies under their
temp dirs.

## Upgrading

The data dir carries its format in `<data dir>/FORMAT` (`format = N`; none
means a v0.1/v0.2 dir). The daemon migrates the dir itself at start, before
it opens the journal or any instance, one numbered step at a time, and logs
every change (`migrate: ...` in the journal of the unit, or the daemon's
stderr). A crash or power loss mid-step is safe: each step stages the new
bytes and fsyncs them, installs them without replacing anything, and only
then moves FORMAT on; the next start redoes the step that did not finish.
Out of disk space, or any other error while converting one instance, is not
fatal either: the daemon logs it, leaves that instance as it was, starts with
FORMAT at the last finished step, and the next start redoes the rest (no
step is needed for this release to run).

**The daemon never rewrites your config file.** Deprecated keys keep working;
the daemon logs `config: ... is deprecated, use <new key>` at start. To move
to the new keys, run `pelican migrate --config` yourself (below).

Procedure:

1. Check first (optional, read-only, works while the old daemon runs):
   `pelican migrate --dry-run` with the **new** binary lists every step and
   every file the next start will change; `pelican migrate --check` exits 0
   (current), 3 (a migration is pending) or 1 (the daemon would refuse the
   dir). Both take `--data-dir` and `--config-dir` like the daemon.
2. Stop the daemon: `systemctl stop pelican` (`--user` for rootless).
3. Install the new binary (rerun the installer, or copy it).
4. Start it: `systemctl start pelican`. The installer's `try-restart` does
   steps 2 to 4 for a running service.
5. Check: `pelican status`, `pelican list`, `pelican migrate --check`
   (exit 0, "format N (current)").

Steps today:

| format | step | what it changes |
| --- | --- | --- |
| 1 | `layout-v02` | nothing: the v0.1/v0.2 layout is checked and kept (`instances/<n>/agent.json` stays where v0.2 reads it) |
| 2 | `journal-alpha1` | nothing: the journal itself reads a v0.1.0-alpha.1 single-slot `COMMIT` and reseals it on open |
| 3 | `config-keys` | nothing: kept as a no-op step so a data dir already at format 3 or 4 reads correctly. The config file is not touched at start; see `pelican migrate --config` below |
| 4 | `sessions` | per-session state (ADR 0002, dx-env): `instances/<n>/sessions/default.json` is created from a v0.2 `agent.json` (every field kept; `agent.json` stays until the daemon next saves the session) unless it already exists |

**Rewriting the config: `pelican migrate --config [--dry-run]`.** The only
way deprecated keys are ever rewritten, and only when you run it:
`agents.turn_timeout` moves to `limits.turn_timeout` (dropped if
`limits.turn_timeout` is already set to something other than 10m, since that
wins), a non-empty `agents.claude = "..."` / `agents.codex = "..."` becomes
`[agents.claude]` / `[agents.codex]` `command = "..."`. Comments and every
other line are kept (a legacy line's trailing comment moves with it, or is
appended to the kept line); the file is rewritten only if the result loads to
exactly the same settings, otherwise it is left as is and the output says
why. `--dry-run` prints the diff and writes nothing. A real run takes the
config lock, copies the original to `<config file>.pelican-bak` beside it
(`.pelican-bak.1`, ... if one exists; same mode), prints the diff and the
backup path, and replaces the file only while it still holds the bytes it
read. If the file was replaced but the directory fsync failed, it says so
and exits non-zero (the change may not survive a crash; run it again or
`sync`). Residual race: an editor that does not take the config lock and
saves in the few microseconds between that last re-read and the rename is
overwritten (its text is not in the backup, which holds what was migrated),
so run it while nobody edits the file. To undo, copy the backup back.

**Backups.** The sessions step only creates files, so a start keeps no
backup of its own now. A data dir an earlier alpha migrated may still hold
`<data dir>/migrate-backup/`; it stays until the next start that has nothing
to migrate comes up (it removes it and logs it), or until `pelican migrate
--prune`, which needs the daemon stopped and refuses while a step is still
pending. A removal whose directory fsync fails puts the backups back (and
says so only when that worked), and a leftover `migrate-backup.pruning` is
deleted only after its rename has been fsynced.

**One daemon per data dir.** The migration runs under the data dir's
`store.lock`, the lock the running daemon holds: a second daemon pointed at
the same data dir refuses to start before it changes anything.

**What the sessions step skips.** An instance whose `instances/<n>/`,
`sessions/` or `agent.json` is a symlink, not owned by the daemon's user, a
hard-linked `agent.json`, or one whose converted session the daemon would
not read, is left as it is (logged); its `agent.json` keeps working. The
session file is installed with `renameat2(RENAME_NOREPLACE)`, or, on a
filesystem without it, `linkat` + `unlinkat` (still never replacing). An
instance whose staging, install or directory fsync fails is skipped the same
way, its stage file removed; the step is then retried at the next start
(FORMAT stays below 4) and the daemon starts regardless.

**Downgrade is not supported.** A daemon refuses to start on a data dir
whose FORMAT is newer than it knows, and says so:
`data dir ... is in format 5 ...; this binary ... knows formats up to 4.
Downgrade is not supported`. Nothing is touched. Run the newer binary
again, or restore a copy of the data dir taken before the upgrade (stop the
daemon, `cp -a` the data dir and the config). An unreadable FORMAT is
refused too; if the dir was never run by a pelican newer than v0.2, removing
FORMAT makes the next start treat it as v0.1/v0.2 again (every step is
idempotent).

## Uninstall

The installer keeps a copy of itself, so uninstalling needs no release tree:
`/usr/local/share/pelican/install.sh` for a root install, and
`$XDG_DATA_HOME/pelican/install.sh` (`~/.local/share/pelican/install.sh`)
for a rootless one. The copy is listed in the install record like every other
file it installs.

```sh
# root install
sudo sh /usr/local/share/pelican/install.sh --uninstall           # keeps /var/lib/pelican, an edited config and the copy
sudo sh /usr/local/share/pelican/install.sh --uninstall --purge   # also removes the data dir it created, run-dir leftovers and the copy
sudo sh /usr/local/share/pelican/install.sh --uninstall --purge-data   # also a data dir that existed before the install

# rootless install
sh "${XDG_DATA_HOME:-$HOME/.local/share}/pelican/install.sh" --uninstall
sh "${XDG_DATA_HOME:-$HOME/.local/share}/pelican/install.sh" --uninstall --purge
```

Running `install.sh` from a release tree or `packaging/` works the same way.
For a staged install, pass the same `--prefix` again; the copy is then under
the prefix (`<prefix>/usr/local/share/pelican/install.sh` as root).

A plain `--uninstall` keeps the copy next to the data and the record, so you
can `--purge` later. `--purge` removes it last.

`--purge` removes only files the installer put in the config dir
(`/etc/pelican` as root). API key files you added there (`claude.key`,
`openai.key`, ...) and anything else stay, and the uninstall says so:
`kept /etc/pelican (config and API keys: claude.key ...); ... remove it by
hand if you want them gone: rm -r /etc/pelican`.

`--purge` also removes what the daemon leaves behind, which no record lists:
`pelican.toml.lock` in the config dir, and `pelican.pid`, `pelican.sock`,
`drift.json`, `payloads/` and finally `pelican.lock` in the run dir; then the run dir itself
if it is empty. The run dir is the one the installer resolved at install
time and wrote to the record (`rundir` line): `/run/pelican` for root,
`$XDG_RUNTIME_DIR/pelican` (or `/tmp/pelican-<uid>` when `XDG_RUNTIME_DIR` is
not a directory you own) for a rootless install, and `<prefix>/run/pelican`
for a staged one. `--uninstall` never recomputes it from the caller's
environment; a re-install that would resolve a different run dir is refused.
A staged `--runtime-unit` install runs its daemon under systemd with the live
`/run/pelican`, which a real install shares, so `--purge` refuses it: use
`--uninstall` and remove the prefix by hand.

After stopping the service and before removing anything, `--purge` takes the
daemon's own lock: it opens `<run dir>/pelican.lock` (creating the run dir if
needed) and holds `flock` on it while it removes the data dir and the run-dir files. A
daemon that starts meanwhile finds the lock taken and exits. The checks
guard against mistakes and stale state, not against another root process
changing these paths during the purge: don't run two purges at once. If a daemon
already holds it, the purge stops before removing anything, keeps the record
and the copy of `install.sh`, and exits non-zero: stop the daemon and re-run.
The run dir must pass the trusted-path check and have no mount point at or
below it (the same `/proc/self/mountinfo` check as the data dir); otherwise
the purge stops before removing anything.

Every removal is checked: the installer says "removed" only once the path is
gone. If one fails, it warns, keeps the data dir with the record and the copy
of `install.sh` (and keeps any recorded file it could not remove in the
record), and exits non-zero, so a re-run can finish.

The installer writes what it created to `<data dir>/.install-state` and removes
only those files and directories. It reads the record once, into a private
copy, and refuses the whole record if it is a symlink, is not owned by the
uninstalling user, is group- or other-writable, has a line it does not know
(or an unterminated last line), or names a path outside the expected
locations. Each path is removed only after the trusted-path check on its
parent and only while it is still the expected type. Directories that existed
before the install are never removed. `--purge` removes the data dir only if
the install created it and neither it nor anything below it is a mount point,
bind mounts included (checked in `/proc/self/mountinfo`; if that cannot be
read, it refuses). That check runs before anything is stopped or removed, so a
refused purge leaves the install as it was.

Whether the install created the data dir is decided at install time: only
when the installer itself made the directory does the record get a
`data_created <device>:<inode>` line, and `--purge` deletes the data dir
recursively only while that line matches the directory that is there now. A
data dir that already existed (the installer says so when it installs), a
record from an older installer, or a record whose claim does not match is
kept by `--purge`, together with the record and the kept copy of
`install.sh`; run `--uninstall --purge-data` to remove it anyway. A plain
`dir` line in the record never allows more than `rmdir` of an empty
directory.

With no record, `--uninstall` lists the files it would
remove and needs `--force`.

`--uninstall` removes the `pelican-sandbox` user only if the record says this
installer created it, and only while the name still has the uid and gid the
record took when the user was created; a user that existed before, or one
recreated later under the same name, is never removed (the installer warns and
drops its claim). `--purge` treats the `pelican` group the same way, by gid.
If `userdel` or `groupdel` fails (for example, processes still run as the
user), the uninstall exits non-zero, the record keeps the entry, and `--purge`
keeps the data dir that holds the record, so a later run can retry. Files under
a kept data dir that belonged to that user then show a bare uid.

`--purge` removes the `pelican` line of `/etc/subuid` and `/etc/subgid` only
if the record has the `subid_created <start>:<count>` line the installer wrote
when it added that entry, and only while the line in each file is still
exactly `pelican:<start>:<count>`; only its first exact match goes, every
other line stays. It holds the same locks as the install, checks both files
(the filtered copy must have exactly one line fewer) before it changes either,
and keeps each file's owner, mode, ACLs and SELinux context. A failed check
or edit keeps the claim in the record and the data dir, exits non-zero, and a
re-run retries. An entry you added yourself is never removed. A plain `--uninstall` keeps the entry (instances
hibernated on disk still hold ids in it). If the installer created the file
itself, `--purge` removes it once nothing else is in it.

## If the daemon refuses to start: "journal corrupt"

The daemon refuses to start, rather than guess, when its journal
(`<data dir>/journal/`) is damaged. The message names the file and, for a
segment, the byte offset, e.g. `journal corrupt: seg-0000000000000003.log
offset 81920: bad frame inside the committed (fsynced) part of the segment`
or `journal corrupt: journal/MANIFEST: MANIFEST checksum mismatch`. Whatever
a crash leaves past the last acknowledged write (a torn or unacknowledged
batch) is dropped by itself and never gets here.

1. Keep the files. Do not delete or edit anything under the data dir yet.
2. Take a copy of the whole data dir first, with the daemon stopped:
   `cp -a /var/lib/pelican /var/lib/pelican.bak-$(date +%s)` (rootless:
   `~/.local/share/pelican`).
3. Then pick one:
   - Restore the data dir from your own backup, if you have a recent one.
   - Move the journal aside: `mv <data dir>/journal <data dir>/journal.bad`.
     The daemon starts with an empty journal and adopts every instance from
     its `instances/<id>/meta.json`; workspaces are untouched. New event
     seqs continue above the old ones (the floor is kept in
     `<data dir>/journal.seq`, outside `journal/`; leave it in place). You lose the
     event history and any state change newer than that instance's last
     `meta.json` (an instance can come back in an older state, e.g.
     hibernated instead of active).
   - Report it with the message and the copied `journal/` directory if
     you want it looked at before choosing.

## Parking idle programs

A long-running program in an instance (a dev server, an interactive
session) can be parked when it goes idle instead of hibernated (which kills
it). Off by default:

```toml
[governor]
park_after = "30s"       # idle this long -> frozen (cgroup.freeze); thaw takes ms
reclaim_after = "10m"    # idle this long -> its memory goes to swap while frozen
prefetch = true          # on wake, read it back before thaw (much faster wake)
no_park = ["db", "web-*"]   # never park these (names, or "prefix*")

[instance]
swap_max = "2GiB"        # reclaim needs swap: host swap free and swap_max > 0
```

Rules: `park_after` must be shorter than `hibernation.idle_timeout` (a parked
instance is then exempt from idle hibernation), and `reclaim_after` is 0 or at
least `park_after`. Without host swap, or with `instance.swap_max = 0` (the
default), instances are only frozen. An `exec`, `turn`, `resume` or action
wakes a parked instance first (`pelican resume NAME` prints the wake time); if
the thaw fails it is refused with "instance could not be woken: <reason>".
`no_park` entries are instance names or a prefix with one trailing `*`; other
glob syntax is rejected at load. Under memory
pressure the daemon parks and reclaims idle programs before the governor
evicts anything. `pelican list` / `status NAME` show `parked` or `reclaimed`
and the resident memory; await `instance.parked` / `instance.woken` for
events. Parking needs an instance cgroup (root, or rootless with cgroup
delegation); rootless, the prefetch is refused by the kernel (no
CAP_SYS_NICE) and a wake from swap is slower. Per-turn agents are never
parked during a turn.

## Storage quotas

`instance.storage_max` (bytes) and `instance.inodes_max` (files, dirs and
links; default 1,000,000) cap what one instance can write: every tree under
`<data dir>/instances/<id>/` it or its agent turns can write: `workspace/`,
the rootfs `upper/` and its overlay `work/`, the agent home `agent/` (a
turn's `$HOME`) and the light rung's `tmp/`. `host.storage`
caps the total. At startup the daemon probes the data filesystem and picks
the strongest mechanism it has; `pelican status` says which:

- **hard** (root daemon, data dir on ext4 or XFS mounted with `prjquota`):
  each instance's trees get their own project id and a kernel quota on
  blocks and inodes. Writes past it fail ("Disk quota exceeded" on ext4,
  "No space left on device" on XFS); the instance keeps running and can
  delete files. Usage comes from the kernel (exact). On XFS the kernel
  refuses a writer a little under the cap (its preallocation): there an
  instance whose usage grew and then stood still within 1/32 of the cap
  (at most 4 MiB) counts as at its limit; an instance that merely sits
  near the cap does not, and on ext4 only the cap itself counts.
  Existing trees are tagged at each daemon start, with two exceptions
  that keep their old project id and are charged to the instance by the
  daemon instead (until the next start): a regular file with more than
  one hard link (another link may lie outside the instance, and re-tagging
  as root would move that host file into the instance's quota; the daemon
  logs how many), and symlinks, fifos and devices from before the tree
  was tagged (they cannot be opened for the tag; ones made later inherit
  the id from their directory).
- **soft** (everything else, rootless always): the daemon measures the
  trees itself. The scan is incremental (one instance at a time, a bounded
  number of directory entries per tick, resumed on the next tick), opens one
  directory level at a time (no path-length limit; depth capped at 256),
  counts allocated blocks (sparse files cost what they occupy), counts a
  hard link once, never follows a symlink, skips other mounts, and adds
  files the instance's processes still hold open after deleting them. A
  running instance is rescanned every 2 s, others every 30 s; `pelican
  write` counts its bytes at once and asks for a rescan. Between scans a
  write watch reads each running instance's cgroup write counter
  (`io.stat` wbytes + `memory.stat` file_dirty) every 50 ms while it
  writes; a quiet one is checked every 100 ms by `memory.current` alone
  (page-cache writes raise it) and in full every 500 ms. Once it has
  written a quarter of what is left under its limit (at least 1 MiB), it
  is rescanned at once and, if over, frozen. The watch never stalls the
  daemon: one pass only reads counters (a read budget per pass; instances
  left over come first in the next pass), a rescan advances 256 entries
  per pass, and a stop is requested (cgroup.freeze, SIGKILL of a running
  turn) and confirmed on a later pass, never waited for. Measured: a pass
  over 200 instances takes about 1 ms. An instance in an agent turn
  counts as running. The residual overshoot is what the instance writes
  in one watch interval plus one scan of its tree, at its write rate:
  about rate x (50 to 150 ms + scan time). Measured here (six parallel
  `dd` writers, 256 MiB memory limit, against 64MiB): 70 to 110 MiB at the
  freeze (it was 361 MiB with scans alone); a turn writing 80 MiB into
  `$HOME`: 65 to 80 MiB. No single file passes the limit (RLIMIT_FSIZE).
  Without an instance cgroup (rootless without delegation) there is no
  write counter and only the 2 s rescans apply; `fallocate` reserves
  blocks without dirtying pages, so it is seen
  only by the next rescan. A scan that
  cannot finish counts against the instance: a tree deeper than the cap at
  once, any other error after 3 failures in a row (`status` and the event
  give the reason).

Over a limit in soft mode, the instance is stopped: its cgroup is frozen,
or, with no instance cgroup to freeze (rootless without a delegated
cgroup), it is evicted (processes killed, files kept).
`instance.storage_exceeded` is published, and `exec`, `resume`, queued
launches, action execs and growing `write`s are refused with a message
saying how to recover. An `exec` still running when the instance is frozen
does not hang with it: every process of that exec's session is killed (the
background children of `sh -c 'dd ... & ...; wait'` too, so none of them
keeps a file open), and the client gets `exec stopped: instance frozen:
storage limit exceeded (...)` (non-zero exit). A running agent turn is
stopped and ends with `turn stopped: instance over its storage limit (X of
Y)`. RLIMIT_FSIZE (= storage_max) stops any single file
from growing past the limit between scans; on a root daemon soft = hard, so
the instance cannot raise it.

To recover (the refusal lists the ways that work for that instance):

- empty workspace files: `pelican write <name> <file> < /dev/null`;
- agent instances (no `exec`; their turns write into the agent home, the
  turn's `$HOME`): `pelican write <name> --home <file> < /dev/null` empties
  a file there (path relative to `$HOME`; `--home` takes only an empty
  write);
- deleting under the data dir as root works too;
- or raise `instance.storage_max` / `instance.inodes_max` and run `pelican
  config reload`: the verdict follows the new limit at once (from the last
  measurement), the rescan confirms it.

The next scan publishes `instance.storage_ok` and
thaws the instance (also when its stop never completed, e.g. a turn that
did not die in time; a failed thaw is retried every tick) (an evicted one is resumed with `pelican resume`). The
daemon only thaws a freeze it made: it records it in the instance dir
(`storage-frozen`), so a daemon restarted after a crash keeps and later
releases it, and never thaws a freeze someone else made.

`pelican status <name>` shows the instance's line:

```
storage: 1.2GiB / 5GiB (soft, scanned 3s ago)
storage: 21MiB / 20MiB (soft, scanned 1s ago) OVER LIMIT: frozen, exec refused (storage_max)
```

`host.storage`: admission counts what instances use now (the last
measurement), not their `storage_max`, so 1,000 instances x 5GiB against a
60GiB budget is allowed (overcommit, like memory). `spawn` is refused once
the measured total reaches `host.storage`, `resume` once it passes it. At
runtime, when the total passes `host.storage`, the instances that grew the
most past what they used when admitted are stopped (as above) until the
total is back under, with `host.storage_exceeded` / `host.storage_ok`
(admins only). The journal and images are not counted; user checkpoints
(`pelican checkpoint`, below) are counted with the instance they belong to,
both when one is taken and by the runtime scan. After a
daemon restart usage is re-measured within a few ticks (unscanned instances
first); until then they count 0.

A reload applies new limits at once (project quota, RLIMIT_FSIZE of running
processes, rescan). If the kernel refuses a project quota change, `config
reload` fails with the instances that keep their old limit.

To get hard quotas on a dedicated data disk: `mkfs.xfs /dev/sdX` (or
`mkfs.ext4 -O quota,project`, which needs the kernel's `quota_v2` module),
mount it with `prjquota`, and point `runtime.data_dir` at it, then restart
the daemon. The data dir is chosen as `--data-dir` > `PELICAN_DATA_DIR` >
`runtime.data_dir` > the default (`/var/lib/pelican` as root), for root and
rootless daemons, `pelican image` and `pelican doctor` alike; `pelican
status --json` shows the one in use (`data_dir`). The daemon refuses to
start when `runtime.data_dir` names another dir while the default one still
holds instances (they would vanish from view): stop the daemon, move the
old dir's contents (`mv /var/lib/pelican/* /mnt/pelican/`), then start it.
A move between two configured dirs is not detected: move the data first.
`pelican doctor [--data-dir <dir>]` applies the same rules (absolute path,
instances stranded under the old dir) and fails where the daemon would.

The shipped unit runs with `ProtectSystem=full` (`/usr`, `/boot`, `/etc`
read-only for the daemon). A custom `runtime.data_dir` under one of those
trees needs a unit override, or the daemon cannot write there:

```
sudo systemctl edit pelican
# [Service]
# ReadWritePaths=/usr/local/pelican-data
```

`install.sh --uninstall [--purge|--purge-data]` records and removes only the
default data dir (`/var/lib/pelican`, which also holds the install record);
a custom `runtime.data_dir` is left alone and the uninstall says so.

## Checkpoints, restore, fork

`pelican checkpoint <name> [<checkpoint>]` copies an instance's writable
state into `<data dir>/instances/<name>/checkpoints/<checkpoint>/` (default
names c1, c2, ...): the overlay `upper/`, the `workspace/`, and for an
agent instance its home (`agent/`, with the Claude Code / Codex session
files) plus `agent.json` (the session id).

```sh
pelican checkpoint helper before-refactor
pelican turn helper "refactor the parser"
pelican restore helper before-refactor     # files and session as they were
pelican fork helper helper-b --from before-refactor
pelican checkpoint list helper
pelican checkpoint rm helper before-refactor
pelican checkpoint create list c1           # explicit form: an instance named "list"
```

- A checkpoint is taken only between turns (`busy` while a turn runs). An
  instance with a running program is frozen (`cgroup.freeze`) for the copy
  only (measured before) and thawed after; the result and the daemon log
  say how long (`frozen_ms`). One without an instance cgroup has to be
  hibernated first.
- Files are reflinked (FICLONE: btrfs, XFS with reflink) where the data
  filesystem shares extents, else copied in the kernel (`copy_file_range`).
  On ext4 a checkpoint costs the full size. Overlay whiteouts are kept;
  only `user.*` and `trusted.overlay.*` xattrs are copied (never
  `security.*` or ACLs); hard links become separate files; device nodes
  and sockets are skipped (never opened). Credential files in the agent
  home (`.codex/auth.json`, `.claude/.credentials.json`, `.git-credentials`,
  `.netrc`, `.config/gh/hosts.yml`) are never copied. The copy runs on the daemon thread: a large workspace on a
  filesystem without reflink holds the daemon while it copies.
- Limits: the instance's live usage + its checkpoints + the new one must fit
  `instance.storage_max`, all instances + all checkpoints must fit
  `host.storage` (checked before and after the copy), one checkpoint holds
  at most `instance.inodes_max` entries, and an instance keeps at most 32.
  The storage scan counts checkpoints in the instance's usage. A checkpoint is
  committed by renaming it into place after its `manifest.json` is fsynced,
  so a crash leaves a whole checkpoint or a leftover the next checkpoint
  removes.
- `pelican restore <name> <checkpoint>` stops the instance (a running turn
  is killed), copies the checkpoint into a stage beside the live trees,
  swaps them in by rename and resumes it if it was running. A failed copy
  changes nothing; a crash during the swap is finished at the next daemon
  start. It needs free space for one more copy of the checkpoint while it
  runs. Credential files of the live instance are kept. The next agent turn resumes the checkpointed session. Gateway
  usage counters are not rolled back.
- `pelican fork <name> <new> [--from <checkpoint>]` creates `<new>` (owned
  by you) from a checkpoint or the current state, with the same image,
  limits and agent config. As root on the full rung it runs as its own pool
  uid, and the copied files are handed to it. It gets its own gateway token
  and its own CLI session: its first turn forks the copied session (`claude
  --resume <id> --fork-session`, `codex exec fork <id>`), so both instances
  go on from the same history with different session ids. Setuid/setgid
  bits are cleared on the copy, and no credential file is copied. Instances with a
  program are not forked yet (checkpoint and restore work for them).
- `pelican status <name>` shows `checkpoints: N (bytes)`; `pelican status`
  the total. `destroy` removes an instance's checkpoints with it. Events:
  `instance.checkpointed`, `instance.restored`, `instance.forked`.

## Storage backend: export, import, offload (`[storage]`)

Archives that leave an instance's live trees go to a StorageBackend. The
journal, the live workspace and cgroups never do: they stay on local disk.

```toml
[storage]
backend = "local"          # local (<data_dir>/store) | s3
offload_after = "0s"       # evicted this long -> workspace archived, local copy freed; "0s" = never
max_transfers = 4         # storage transfers at once, daemon-wide; one more is refused (busy)
max_transfers_per_owner = 2 # the same per instance owner (admins exempt)

[storage.s3]               # only with backend = "s3"
endpoint = "https://s3.eu-central-1.amazonaws.com"   # any S3-compatible endpoint (MinIO, R2, ...)
bucket = "pelican"
region = "eu-central-1"
prefix = "host-a/"
credentials = "s3-main"    # a [secrets.s3-main] with kind = "aws-keys"
# credentials_file = "/etc/pelican/s3-credentials"   # or an AWS shared-credentials file
path_style = false         # true for https://endpoint/bucket/key (MinIO)
part_size = "64MiB"        # multipart upload above this size (5MiB..5GiB)

[secrets.s3-main]
kind = "aws-keys"          # value: "<access key id>:<secret access key>" on one line
file = "/etc/pelican/s3-main.key"   # 0600, owned by the daemon user (or from_env = "VAR")
```

- Keys (behind `prefix` on S3):
  `instances/<iid>/checkpoints/<ck>.tar.zst` (an export),
  `instances/<iid>/checkpoints/<ck>.json` (its integrity record) and
  `instances/<iid>/workspace.tar.zst` (an offload). `<iid>` is the
  instance's store identity (`instance_id` in `pelican status --json`): 16
  hex chars drawn at spawn and never reused. Keys never use the instance
  name, so a name freed by `destroy` and spawned again (maybe by another
  user) cannot reach the old instance's objects. An instance spawned before
  v0.6 has no identity and cannot export or offload; fork it.
- An archive is a POSIX tar (owners, modes, symlinks, overlay whiteouts,
  `user.*` and `trusted.overlay.*` xattrs) in a zstd frame. Pelican writes it
  with stored (uncompressed) zstd blocks: std Zig has no zstd compressor
  yet. `zstd -d` and `tar --zstd` read it, and `import` also reads archives
  made by real zstd. Fifos, sockets and device nodes are not archived.
- `pelican checkpoint export <name> <ck>` copies a checkpoint to the
  backend. The local copy stays. The integrity record (exporting owner's
  uid, size, sha256) is written to `instances/<name>/exports/<ck>.json` and
  beside the object. `pelican checkpoint import <name> <ck>` fetches it
  back as a new checkpoint, and is refused when a checkpoint of that name
  exists, when the record's owner is not the caller (admins excepted), when
  the object's size (checked before downloading) or sha256 differ from the
  record, or when it does not fit `instance.storage_max` / `host.storage`
  (admitted before the download, which is capped at that size). Extraction
  is hardened: nothing lands outside the checkpoint dir or goes through a
  symlink; every entry belongs to the instance's own uid/gid, whatever the
  archive says; setuid/setgid bits are cleared; only `user.*` xattrs are
  set (never `security.*`); device nodes, block devices and fifos refuse
  the import; PAX headers are capped at 64 KiB per entry and count against
  the budget. The checkpoint's size is measured from the extracted files
  (the archive's manifest is not trusted for accounting).
- `offload_after`: an instance evicted (hibernated, nothing running) for
  this long has its `workspace` and `upper` archived to the backend, on a
  worker thread: meanwhile `status`/`list` show it as `transferring`, and
  resume, destroy, checkpoint ops, exec, read/write, turns and processes on
  it answer `busy`. Before the upload an intent record
  (`instances/<name>/offload-intent.json`) is synced; once the object is
  stored and its size checked on the backend,
  `instances/<name>/offloaded.json` (with the archive's size, sha256 and
  trees) is written and synced with its directory (a failed directory sync
  fails the offload and keeps the trees), then the local trees are emptied
  and the intent removed. An intent found without a marker when the daemon
  starts (a crash between the upload and the marker) has its object
  deleted. An entry the archive reader would refuse (PAX attributes over
  64 KiB, a path over 4 KiB) fails the offload; the trees stay. A daemon
  stop cancels a running transfer between parts (a multipart upload is
  aborted) and keeps the local trees; `status`/`list` then show `offloaded`. The agent home
  stays local, because it holds credential files. `resume`, or a turn that
  auto-resumes, brings the archive back: its recorded size must be free
  under `host.storage` and `storage_max` (else `limit_reached`); the
  object's size is checked before downloading and its sha256 after; a
  replaced or damaged object refuses the resume and changes nothing local
  (the marker stays). Only after the trees are extracted and synced and the
  marker's removal is durable is the remote object deleted. `exec`,
  processes, `write`, `read` and uploads into an offloaded instance are
  refused with a message to resume it (`write --home` is not: the agent
  home stays local); `checkpoint`, `restore` and `fork` too. A turn or an
  auto-wake on an offloaded instance starts the download and answers
  `busy` until it is back. `destroy`
  deletes the remote workspace object after the local destroy committed
  (best effort, logged).
- S3: requests are signed with AWS SigV4, and the payload hash is the
  body's real SHA-256. https uses the system CA bundle. `http://` is
  accepted only to a loopback endpoint (a local MinIO, tests). Each
  request opens a new connection, and every socket wait has a 30 s limit.
  The tests run against `tests/mock/s3_mock.py`, a stdlib-only mock that
  checks every signature.
- Transfer caps: at most `max_transfers` transfers (offload, resume
  download, checkpoint export / import) run at once, and at most
  `max_transfers_per_owner` per instance owner (admins are exempt from the
  second). One more is refused before any work with `busy` ("too many
  storage transfers in progress (N/M)"); a transfer outlives a client that
  disconnects, so the caps are what bounds the worker threads. Running
  resumes reserve the bytes they were admitted for against `host.storage`
  until they end, so two resumes never count the same free space. A resume
  is admitted for the larger of the archive's allocated and its logical
  size (file data plus PAX headers, recorded in the marker at pack time:
  what the extraction charges); an offload whose logical size exceeds the
  instance's `storage_max` is refused before the upload and keeps the
  local trees. A cancel (daemon stop) is checked per chunk while packing,
  unpacking, uploading and downloading, also inside one huge file. A local
  put fsyncs every directory it creates and the parent of each. The daemon
  does not start if its completion eventfd cannot be created.
- `backend`, the `s3.*` keys and the credentials are read when the daemon
  starts (a reload reports them as pending until a restart).
  `offload_after` applies live. Every transfer (offload, export, import,
  the download on resume) runs on a worker thread with its own copy of the
  backend settings: the daemon keeps serving, the request that started it
  waits for its reply, and the instance is `transferring` meanwhile.

## Session transcript GC (`[gc]`, `pelican gc`)

A long-running agent instance grows without bound: every session leaves its
transcript in the agent home (`$HOME` of a turn, `<data dir>/instances/<name>/agent`).
Claude Code keeps them at `.claude/projects/<cwd>/<session id>.jsonl`, Codex at
`.codex/sessions/<Y>/<M>/<D>/rollout-<time>-<session id>.jsonl`, and the CLI
resumes a session from exactly that file. The daemon deletes the ones nothing
will resume. Per instance, in this order:

1. the transcript of a **closed** session (`pelican session close` notes its
   id) older than `closed_session_keep_days` (default 7);
2. a transcript that belongs to **no live session** older than
   `transcript_keep_days` (default 30);
3. still above `transcript_max_bytes_per_instance` (default 256MiB, all
   transcripts counted): the oldest non-live ones, until under it.

```toml
[gc]
enabled = true                                   # the periodic run; `pelican gc` works either way
transcript_keep_days = 30
transcript_max_bytes_per_instance = "256MiB"     # 0 = no cap
closed_session_keep_days = 7
interval = "1h"                                  # at least 1s
```

All five are operator ceilings, read live (`pelican config reload`). What is
never touched:

- the transcript of a **live** session (the one `session ls` shows as its
  harness session, which a resume needs), however old or big; a session
  whose records cannot all be read makes the instance be skipped;
- anything modified in the last 5 minutes;
- the workspace, `sessions/*.json`, credentials, anything that is not a
  plain `*.jsonl` transcript at the CLI's own path depth;
- symlinks (never followed, never removed), files owned by another uid than
  the instance's, files with more than one hard link;
- an instance with a running turn (skipped; the next run takes it).

Files are deleted whole. There is no compaction: a compressed transcript
could not be resumed, so the choice is keep or delete. The walk goes by file
descriptors (`openat` with `O_NOFOLLOW`, `statx` without following), and each
removal re-checks the file (same size and mtime, still the instance's) just
before it unlinks it.

The governor tick runs a pass every `interval`, starting the first one
shortly after the daemon starts, a few instances per tick under an entry
budget (20000 directory entries a tick), so a host with thousands of
instances never stalls a tick. A tree above 200000 entries is cut off: its
age rules apply to what was read, its byte cap does not.

On demand:

```
pelican gc                    # every instance you own (an admin: all)
pelican gc helper --dry-run   # what would go, and how many bytes, deleting nothing
pelican gc helper --json
```

It prints, per instance, the files removed (or that would be) with the rule
that picked each, and the bytes freed. A non-owner gets `permission_denied`
for someone else's instance. `pelican status` has a `gc:` line (when the last
run was, by whom, files and bytes, and the total freed); `pelican metrics`
has `pelican_gc_files_removed_total`, `pelican_gc_bytes_freed_total` and
`pelican_gc_last_run_timestamp_seconds`. After a removal the instance's
storage is measured again at the next scan, so `status <name>` and the
storage quota follow within a tick or two.

## Disk full

When the data dir's filesystem is full, commands fail with "no space left on
device" and `pelican status` shows `journal: blocked`. The pending journal
batch is held in memory (lost only if the daemon dies before space is
freed) and is written by the next change once space is freed, which clears
`blocked` without a restart. That holds wherever the disk fills up: at the
write, at the fsync (delayed allocation) or at the COMMIT marker. Events
emitted meanwhile say `(not durable)`; their seqs are never handed out
again (also not after a restart). An emit fails outright only if the seq
floor `<data dir>/journal.seq` cannot be written either. A
`hibernate` that stops the process but cannot write its checkpoint leaves
the instance `evicted` (its workspace files are kept), so `list` matches
what runs.

The daemon also starts on a full data dir (startup does not rewrite the
journal MANIFEST): `status` and `list` answer, and a spawn fails with "no
space left on device" until space is freed, then works without a restart.
A brand-new data dir (no journal yet) on a full disk cannot start: the
daemon exits with `store <dir>: NoSpaceLeft no space left on device: a new
journal in <dir> needs about 64 KiB free on that filesystem (N KiB free)`.
Free that much and start it again.

## Isolation rungs

Pelican picks the strongest isolation the host allows when the daemon starts.
`pelican doctor` and `pelican status` report the result.

| Rung | When | What an instance gets |
| --- | --- | --- |
| `full` | root, or rootless where unprivileged user namespaces keep their capabilities | user, pid, mount, net, ipc and uts namespaces (own net namespace with every network setting but `host`; `allow` = egress proxy); a private overlay rootfs with `pivot_root`; Landlock; seccomp; cgroup limits |
| `light` | rootless where user namespaces are restricted (Ubuntu 24.04 by default) | user (unmapped), pid, net, ipc and uts namespaces; no private filesystem view, so Landlock pins the workspace; network `deny`: own net namespace plus Landlock TCP bind/connect denial (ABI 4+), network `allow`: own net namespace reached only through the egress proxy (Landlock leaves TCP alone; a host that refuses the namespace refuses `allow`); seccomp (also blocks creating unix sockets, which Landlock does not cover); `no_new_privs`; rlimits; cgroup limits if delegated |
| `limits_only` | no usable namespaces | resource limits only. **This is not a security boundary.** Instances can see and touch everything the daemon's user can. |

**Instance ids (root).** Each full-rung instance runs as its own host
uid/gid, taken from `security.uid_range = "<start>:<count>"` or, when that
is empty, the `pelican` entry of `/etc/subuid` and `/etc/subgid`. The daemon
logs which range it uses at startup.

The root installer sets this up: when neither file has a `pelican` entry it
appends `pelican:<start>:65536` to both, with the lowest start from 100000 up
that overlaps no other subordinate range and no uid or gid in `/etc/passwd`,
`/etc/group`, or what `getent passwd` and `getent group` list. It records that
it added the entry before it edits either file, so a re-install completes an
entry it left one-sided and `--purge` can undo it. A re-install keeps the
entry; an existing `pelican` entry is used as it is, and the config is not
touched. If only one of the two files has an entry the installer did not add,
it warns and adds nothing. A staged install (`--prefix`) edits
`<prefix>/etc/subuid` and `<prefix>/etc/subgid`. `--uninstall --purge`
removes the entry (see "Uninstall"). A rootless install never touches them.

While it reads and edits the files, the installer holds the per-file locks
shadow's tools take (`/etc/passwd.lock`, `/etc/group.lock`,
`/etc/subuid.lock`, `/etc/subgid.lock`: a hard link made with `ln`), so a
concurrent `useradd` or `usermod` waits or fails instead of racing it. An
existing lock stops the installer before it changes anything; it never breaks
one, even a stale one. It does not take shadow's `fcntl` lock on
`/etc/.pwd.lock` (no shell tool can); shadow's tools take the per-file locks
as well. Each file is replaced by a rename of a copy that carries its owner,
group, mode, ACLs and SELinux context. CRLF line ends and a missing newline at
the end are tolerated.

`security.uid_range` is set to the same range in `pelican.toml` only when the
key is unset and the file has a layout the installer edits safely: one
`[security]` table, the key as a plain `uid_range = "..."` line (indentation,
comments and the header's comment are kept), no dotted or quoted `security`
or `uid_range` keys, no multi-line strings, no CRLF. The edited file must pass
the binary's own config check before it replaces the old one. Otherwise the
config is left as it is and the installer prints the line to add.
A line the installer adds to a config it did not install is recorded
(`config_range_added` in the install record), and `--uninstall --purge`
takes exactly that line back out (with the `[security]` header it added
with it), leaving the admin's file as it was.

Residual risk: accounts that NSS (LDAP, SSSD, ...) serves but does not
enumerate are invisible to `getent passwd`, so the installer cannot rule out
that one of them has an id in the range. The daemon (a static binary with no
NSS) checks the flat files only. On such hosts, pick a range your directory
does not use and set `security.uid_range` yourself. By hand:

    echo pelican:2100000000:65536 >>/etc/subuid
    echo pelican:2100000000:65536 >>/etc/subgid

No account, group or other user's subordinate range may use those ids (the
daemon refuses full launches and says why). One id is reserved for the
daemon's startup probe, so `count` ids serve `count - 1` instances. The
instance's user namespace is owned by that id, so only the instance holds
capabilities in it, and the kernel's per-user counts (inotify instances
and watches, nested user namespaces) are its own budget, never host
root's. Each instance may nest at most 64 user namespaces. Without a
range every instance shares `security.sandbox_user` and the daemon warns
at startup: a process running as that user could enter every instance.
An instance spawned before the range existed (v0.1: the shared sandbox
uid) keeps that uid, since its files are owned by it; `pelican status
<name>` and `pelican doctor` say "legacy shared uid: respawn to move to the
uid pool" for it. Destroy and spawn it again to give it its own uid.
When every slot is held, a spawn fails with `no free instance uid in range
<start>:<count> (<n> instances hold them); widen security.uid_range`.
Changing `security.uid_range` (or the subuid entry) needs a daemon restart.

**Network.** With `security.network = "deny"` (the default) an instance
gets its own empty net namespace (loopback only).

With `network = "allow"` on the `full` and `light` rungs the instance still
has its own net namespace; its only way out is the daemon's egress proxy, which listens
on `127.0.0.1:3128` inside the instance. Every instance process gets
`HTTPS_PROXY`/`HTTP_PROXY` (and lowercase) set to it and
`NO_PROXY=localhost,127.0.0.1,::1`, so Claude Code, Codex, git, curl, npm and
pip use it without setup. The listener exists before the instance's program
starts. The proxy speaks HTTP `CONNECT` only (https and any other TCP);
plain `http://` requests get `405` (use https). It resolves names on the
host from `/etc/hosts` and the `/etc/resolv.conf` name servers (names as
given, no search domains, 5 s limit; the instance needs no DNS), and
connects from the host. It refuses destinations that
resolve to loopback, `0.0.0.0/8`, link-local (including the cloud metadata
address 169.254.169.254), RFC 1918, CGNAT, IPv6 ULA, multicast, or any
address of a host interface, unless an exact `security.egress_allow` entry
names that host. `egress_allow = []` (the default) allows any public host;
`["api.anthropic.com", "*.openai.com", "github.com"]` allows only those
(`*.domain` covers subdomains, not the apex; IP literals work). Each instance
may hold 64 proxied connections at once and the whole host
`security.egress_max_connections` (default 512); past either the proxy
answers `503`. `host.network_bandwidth` caps each instance's proxied traffic
per direction (0 = no cap). Programs that ignore proxy variables, raw UDP
and ICMP get no network. After a daemon crash, re-adopted instances get
their proxy back; one found in the host net namespace while `network` is
not `"host"`, split across net namespaces, or whose proxy cannot be
restarted is refused (stopped), and resume starts it isolated.

On the `light` rung (rootless where user namespaces are restricted) the
instance's net namespace sits in its unmapped user namespace; the rootless
daemon owns that user namespace, so its helper joins it (user, then net),
brings loopback up and binds the same listener. Policy, `egress_allow`,
bandwidth and the connection caps are the same as on `full`. If the host
does not let the daemon's user create a net namespace, `network = "allow"`
spawns fail with a message saying so (the startup probe reports it too);
pelican never falls back to the host network silently. Choose
`network = "host"` explicitly, or run the daemon as root.

`network = "host"` is the legacy behaviour, kept as an explicit opt-in: the
instance shares the host net namespace on every rung, with the same host
loopback and abstract unix socket exposure. The daemon log, `pelican status`
and every `spawn` print a warning while it is set.
In the `full` and `light` rungs seccomp lets an instance create only inet,
inet6 and netlink sockets; unix, vsock and other families fail with EPERM,
because vsock reaches the host from any net namespace. `limits_only` has no
seccomp and no network policy: instances there use the host network freely.

Nested user namespaces. Pelican does not block `unshare(CLONE_NEWUSER)`
inside an instance: seccomp has no rule against it, because agents'
own sandboxes (bubblewrap in Claude Code and Codex) need it. In the `full`
rung the instance's namespace caps how many it may create at 64
(`/proc/sys/user/max_user_namespaces`, written before the capabilities
are dropped, so the program cannot raise it), and each instance is owned
by its own uid, so one instance cannot use up another's budget. Nested
namespaces only hold capabilities over themselves, so they add no access
to the host. In the `light` rung the instance's namespace is unmapped and
the kernel (or Ubuntu's AppArmor restriction) decides: where it refuses
user namespaces for unprivileged processes, bubblewrap fails inside the
instance and the agent's own sandbox must be switched off (the instance's
Landlock and seccomp still apply).

Instance processes in `full` and `light` start with umask `022`, whatever
the daemon's own umask (the unit sets `UMask=0027`).

### Isolation backend (`[isolation]`)

The rungs above are the built-in `namespaces` backend, the default. `[isolation] backend = "extension:<name>"` hands process startup to a portable extension instead (for example a microVM or gVisor wrapper). It needs a root daemon (a rootless daemon refuses to start with one). The daemon runs that extension's command as a helper for every instance process. The helper is born in the instance cgroup (an exec: its own leaf) inside a cgroup namespace rooted there, so nothing it starts can move out, and runs under the core's seccomp filter, dropped to the sandbox user (a `privileged` helper stays root without `CAP_SYS_ADMIN`). The network is the core's: `deny` is enforced by seccomp (no sockets at all) from the helper's first instruction, `unix_sockets` gets a network namespace the core creates, and an `isolated` network (egress proxy, forwards) is refused. Before the workload may run, the core freezes the helper's cgroup and checks every process in it against the verified caps. Agent sessions need the namespaces backend. The setting is read at daemon start. `pelican status` and `pelican doctor` show the backend and its verified caps. The protocol is in [EXTENSIONS.md](EXTENSIONS.md#capability-isolation-isolationbackend).

### Rootless on Ubuntu

Ubuntu 23.10 and later set `kernel.apparmor_restrict_unprivileged_userns=1`.
Rootless instances then get `light`. A root install can opt in to `full` for
rootless users. Run this from the unpacked release tree (or `packaging/` in
a built source tree), because it installs: it needs `bin/pelican` next to
the script, which the kept copy in `/usr/local/share/pelican` does not have.

```sh
cd pelican-<VER>-<arch>-linux       # the unpacked release tree; keep it for this step
sudo sh ./install.sh --apparmor-userns
```

This adds `/etc/apparmor.d/pelican`, which lets the pelican binary create
user namespaces. Know the cost before you use it:

- Ubuntu restricts user namespaces because they give unprivileged code access
  to kernel features that used to need root. Many recent local root exploits
  go through them.
- With the profile, **any local user who can run the pelican binary**, and
  every process an instance starts, gets that access back.
- A root daemon does not need it. Use it only if you need rootless `full` and
  you trust the local users. To limit who can use it:
  `sudo chgrp pelican /usr/local/bin/pelican && sudo chmod 0750 /usr/local/bin/pelican`.

- The profile attaches to the resolved path of `/usr/local/bin/pelican` only.
  A rootless install's own copy in `~/.local/bin` gets no exception, so
  rootless users who want `full` must run the root-installed binary.
- Re-running the installer keeps any mode on the binary that grants no more
  than `0755` (for example `0750`), and its group, so an upgrade does not
  widen who may use it. A wider mode is reset to `0755`, group root.

`--uninstall` removes the profile and unloads it if it is loaded. A failed
unload is reported and makes `--uninstall` exit non-zero. The installer never
changes sysctls.

## Security: the honest version

- **Instances share the host kernel.** Namespaces, cgroups, Landlock and
  seccomp reduce what an instance can do, but one kernel bug can let it
  escape. Pelican Core is not a VM and gives no hardware isolation.
- **Untrusted code belongs in a VM.** If you run code from strangers, run
  Pelican Core inside a VM and treat the whole VM as the boundary.
- The root daemon runs as root. Anyone in the `pelican` group can drive it
  through the socket, so treat membership like sudo for instance workloads.
- `limits_only` is a resource limit, not isolation.
- Keep the kernel patched. Everything above depends on it.

## Building releases

```sh
scripts/release.sh                 # dist/current/pelican-<ver>-{x86_64,aarch64}-linux.tar.gz + sha256sums
scripts/release.sh --arch x86_64   # one arch only
```

Every run writes a new generation dir,
`dist/generations/<ver>-<commit>-<UTC time>-<id>/`, that is never rewritten,
and then switches the `dist/current` symlink to it in one rename. Rebuilding
the same version therefore never mixes tarballs and `sha256sums` from two
builds; publish from `dist/current/` (or a named generation). Delete old
generations by hand. A failed gate leaves `current` where it was.

`scripts/stage.sh` (used by `release.sh` and the tests) lays out one release
tree. It rejects an out-dir with a newline, never replaces anything that
appears at the out-dir after its checks (it claims the name with `mkdir`),
and keeps the old tree in a backup dir until the new one is in place: a
failed promotion puts it back, or names the backup dir if the name was taken.

The script cross-compiles static musl `ReleaseSmall` binaries with Zig, packs
the binary, the default config, both units, `install.sh`, `LICENSE`, `README`
and `BUILD-INFO`, and fails if an unpacked tree is over 300 MB.

## Open questions

- Public release hosting: releases (the alpha tags and v0.1.1) are GitHub releases of the private repo.
- Signed releases: until then, `sha256sums` is only as trustworthy as the
  server it came from.
- License: builds, v0.1.1 included, are all rights reserved; a license is
  chosen before the first public release.
