# Pelican Core

> **v0.1.1**, the first release that is not a pre-release. Codename: Project Sail.
> Early software: read [Security](#security-read-this) before you run it on a
> machine you care about. Release notes: [docs/releases/v0.1.1.md](docs/releases/v0.1.1.md).

**Pelican Core is a programmable, elastic execution runtime optimised for AI
agents, written in Zig.** It turns the slice of a Linux server you give it
into a pool of persistent, isolated environments. An environment (an
*instance*) can hold an agent, a terminal, a dev server or any process you
bring. You decide how instances behave; Pelican decides when and where they
run, and keeps every one of them inside the budget you set.

A server per agent is wasteful. Idle instances hibernate and hold no RAM, so
only the ones doing work use compute.

```
Host (8 GiB VPS)
└── pelican               6 GiB budget you set
    ├── runtime
    ├── instance-001      128 MiB   active
    ├── instance-002      2.4 GiB   active
    ├── instance-003      64 MiB    active
    └── instance-004…1000           hibernated, 0 RAM
```

One static binary (Zig 0.16, musl, about 3 MiB) is both the daemon and the
CLI. It needs no Docker, KVM, Firecracker, Redis or Kubernetes, and runs as
root under systemd or rootless in your own account.

## What you get

- **An instance is an environment.** Each one has its own workspace on a
  shared read-only image. Run commands in it (`exec`), keep services running
  (`proc start`), open terminals (`term`), hold several agent sessions, and
  stream files in and out (`read`, `write`, `upload`).
- **Claude Code and Codex are first-party adapters.** `spawn --agent claude`
  or `--agent codex`, then `pelican turn`. Each turn runs the CLI once and
  resumes its own session, so an idle agent holds no process. Any other
  executable can be an agent through an `[agents.<name>]` table.
- **Isolation per instance.** On the `full` rung each instance gets its own
  host uid, cgroup, user/pid/mount/net namespaces, Landlock rules and a
  seccomp filter. `pelican doctor` tells you which rung this host allows
  (`full`, `light` rootless, or `limits_only`, which is not a security
  boundary). Instances share the host kernel; see [Security](#security-read-this).
- **A governor that keeps the budget.** A parent cgroup v2 caps memory and
  CPU. Agent turns are admitted on CPU and memory headroom through a fair
  queue, and idle instances are parked or hibernated under pressure.
- **Hibernate, resume, checkpoint, restore, fork.** A hibernated instance
  holds no RAM. Named checkpoints copy the workspace and the agent's session,
  `restore` rolls back in place, `fork` starts a new instance from the same
  state with its own uid and session.
- **Policy you configure.** Resource profiles (`[profiles.<name>]`),
  lifecycle policies (ephemeral, persistent, reactive, resident, scheduled,
  manual), scheduler policies (fair-share, priority, deadline, bin-packing,
  reserved, external) and protocol limits, all clamped to the operator's
  ceilings.
- **Networking.** Every instance has its own net namespace. Outbound traffic
  goes through the daemon's egress proxy with an allowlist; `[networks.<name>]`
  adds forwards of host services, project networks between one owner's
  instances, and `pelican port` forwards a daemon-side port to an instance
  port with token or same-uid auth.
- **Keys stay outside.** Model API keys and other secrets (`[agents.creds]`,
  `[providers.<name>]`, `[secrets.<name>]`) never enter an instance. A
  credential gateway swaps a per-instance placeholder for the real key and
  meters requests and tokens against budgets.
- **Storage backends.** Per-instance storage quotas, and a `[storage]`
  backend (local or any S3-compatible store) for checkpoint export/import and
  offloading hibernated workspaces.
- **An orchestration API.** `[api] listen` serves the same protocol over HTTP
  with bearer tokens, for a scheduler, CI or a web backend.
- **Events, actions and extensions.** `emit`/`await`, declarative
  `[actions]` rules, and portable extensions (any executable speaking
  versioned JSON lines).
- **Observability.** `pelican top` (a live view), `pelican metrics`
  (Prometheus text) and an optional metrics endpoint.

```toml
[actions.review]
on = "github.pull_request.opened"
instance = "review-agent"
command = ["agent", "review"]
hibernate_after = true
```

## Security: read this

Pelican isolates instances with Linux namespaces, cgroups v2, overlayfs,
Landlock and seccomp. **Instances share the host kernel.** One kernel
privilege-escalation bug can let an instance escape. Pelican is **not** a
microVM and offers no hardware isolation. If you run untrusted code, run
Pelican inside a VM.

Network: on the `full` and rootless `light` rungs every instance has its own
net namespace. With `security.network = "allow"` it reaches out only through
the daemon's egress proxy (`HTTPS_PROXY`), which refuses host loopback,
private, link-local and metadata addresses and can be limited to
`security.egress_allow` hosts. A light host that cannot create a net
namespace refuses `"allow"` rather than share the host network. The legacy
`network = "host"` shares the host network namespace on any rung, so
instances can reach services on the host's 127.0.0.1 (ssh, databases). Keep
the default `network = "deny"` where you can; see
[docs/INSTALL.md](docs/INSTALL.md#isolation-rungs).

Agent credentials: the provider API keys (`[agents.creds]`) never enter an
instance. Each turn's CLI gets a random per-instance placeholder token and
talks to the daemon's credential gateway on `127.0.0.1:3129` inside its own
net namespace; the gateway swaps in the real key and forwards over TLS. An
agent told to print its environment shows only the placeholder, which no
other instance's gateway accepts and which dies when the instance hibernates
or is destroyed. Usage is metered per instance (`pelican status`, optional
`agents.max_tokens_per_day`). The exception is a ChatGPT login for codex
(`creds.codex_auth_json_file`, off by default): it is copied into the
instance, which can read it.

## Install

Needs Linux 6.5 or later with cgroup v2, on x86_64 or aarch64 (tested on
Ubuntu 24.04, kernel 6.8). Releases are GitHub releases of the
`dev-dami/pelican` repository with a tarball per architecture and a
`sha256sums` file; [docs/INSTALL.md](docs/INSTALL.md#quick-install) has the
download-and-verify script, rootless installs, upgrades and uninstall.

From source, with Zig 0.16.0:

```sh
zig build -Doptimize=ReleaseSmall    # one static binary: zig-out/bin/pelican
sudo sh packaging/install.sh --start # or, rootless: sh packaging/install.sh --start
```

The images below need a static busybox on the host, plus git and CA
certificates for the `agent` image:

```sh
sudo apt install busybox-static git ca-certificates
```

## Quick start

Run these as the daemon's user (root for a system install, yourself for
a rootless one; a rootless install puts `pelican` in `~/.local/bin`):

```sh
pelican --help                       # every command
pelican doctor                       # what this host allows, and the isolation rung
pelican status                       # the daemon is up
pelican image create minimal         # the base rootfs for instances; needs a static busybox on the host (Ubuntu: apt install busybox-static). A `host` image, if built, takes precedence
pelican image create agent           # rootfs for Claude Code / Codex turns: busybox + bash + git + CA certs (+ ssh, rg), copied from the host (apt install git ca-certificates busybox-static); ~38 MiB
pelican spawn hello -- sleep 3600    # an instance with one long-running process
pelican list
pelican exec hello -- echo hi
pelican write hello notes.txt        # stdin becomes notes.txt: type hello, then Ctrl-D
pelican read hello notes.txt         # prints hello
pelican hibernate hello              # evicted: holds no RAM
pelican resume hello
pelican destroy hello
```

In a script, pipe the content in instead: `echo hello | pelican write hello notes.txt`.
`pelican help <command>` shows each command's options.
`tests/e2e/t_docs_commands.sh` checks that these lines still parse, and as
root runs them against a temporary daemon.

## Agents: Claude Code and Codex

An agent instance runs no process between turns; each `pelican turn` runs the
CLI once, headless, resuming its own session. Install `claude` and/or `codex`
on the host and put the API key files in `[agents.creds]` (see
[docs/INSTALL.md](docs/INSTALL.md#agents-claude-code-codex)).

```sh
pelican image create agent                     # once: busybox + bash + git + CA certs; claude/codex are bound in per turn
pelican doctor                                 # claude/codex: what the daemon will run (set [agents] paths if it cannot find them)
pelican spawn helper --agent claude            # or: --agent codex --model gpt-5.1-codex
pelican turn helper "list the files and write a short README"
pelican turn helper "now add a build section"  # resumes the same session
pelican hibernate helper                       # the session survives on disk; resume before the next turn
pelican checkpoint helper before               # files + CLI session, named
pelican restore helper before                  # roll back in place
pelican fork helper helper-b                   # same history, new session, own uid
```

`spawn --agent` uses the `agent` image (else `host`) unless you pass
`--image`. Codex needs a model it knows to offer its shell tool: pass
`--model` (e.g. `gpt-5.1-codex`); without one the instance uses codex's
own default. Claude's reply streams to stdout as it is written; codex prints
each message whole. Tool calls go to stderr; `--json` prints every
`helper.agent.*` event. A turn started with `--detach` is followed to its end
with `pelican await --until result helper` (exit 0 when the turn succeeded).
Without a key file in `[agents.creds]` turns are refused up front, and
`pelican doctor` checks each key file the daemon will read.

Getting a repo in:

```sh
tar czf - -C ~/src/myrepo . | pelican write helper repo.tgz   # up to 16 MiB per write
pelican upload helper ./big.tar data/big.tar                  # larger files, resumable
pelican exec helper -- tar xzf repo.tgz                       # or let a turn unpack or clone it
```

Each CLI's own features work per instance, written into its native config
before every turn:

```sh
pelican spawn helper --agent claude \
  --mcp 'docs=python3 tools/mcp_docs.py' \
  --mcp 'gh=https://api.githubcopilot.com/mcp/' \
  --hooks hooks.json --settings settings.json --instructions RULES.md
```

`--mcp` takes a command line (a stdio server, run inside the instance with
the same isolation), an http(s) URL (a remote server, reached through the
instance's network policy) or JSON. `--hooks` is Claude Code hooks JSON
(codex reads the same schema), `--settings` a fragment merged into the CLI's
settings (only an allowlist of known-safe keys), `--instructions` becomes
CLAUDE.md (AGENTS.md for codex). Configuration a turn writes into its
workspace never applies to the next turn.

## More than agents: processes, terminals, ports

An agent instance is an environment like any other. Services, terminals and
commands run beside the agent and share its files:

```sh
pelican proc start helper web -- python3 -m http.server 8000   # a named service
pelican proc ls helper
pelican port helper 8000 --private        # daemon-side port, relayed into the instance
pelican term helper                       # interactive shell; detach and reattach later
pelican session open helper review --agent codex
pelican turn helper "review the last commit" --session review
```

Profiles, networks and lifecycles are config tables you pick at spawn
(`--profile`, `--network`, `--lifecycle`):

```toml
[profiles.small]
memory_max = "512MiB"
storage_max = "2GiB"
cpu_max = 1.0
network = "backend"

[networks.backend]
mode = "isolated"
outbound = "allowlist"
allow = ["github.com", "*.npmjs.org"]

[lifecycle.quick]
mode = "reactive"
idle_timeout = "2m"
```

Every key is described in [docs/INSTALL.md](docs/INSTALL.md); `pelican config
init` writes a commented default `pelican.toml`.

## Watching the host: `pelican top` and metrics

```sh
pelican top                          # live view, refreshes every second (q quit, s sort, f filter)
pelican top --once --sort mem        # one plain snapshot (also what you get without a TTY)
pelican top --json                   # the raw numbers
pelican metrics                      # Prometheus text
```

The header shows pool memory and headroom, swap, host PSI, live turns, the
turn queue with its p50/p95 wait, storage, and gateway requests and tokens;
one row per instance. A non-admin sees only their own instances. An optional
Prometheus endpoint (`[metrics] listen`, off by default) is described in
[docs/INSTALL.md](docs/INSTALL.md#monitoring-pelican-top-and-metrics).

## Swarm: sub-agents from Claude Code or Codex (contrib)

[`contrib/swarm`](contrib/swarm/README.md) holds two stdlib-only Python
tools for a host running Pelican. `pelican-mcp` is an MCP server: with it,
Claude Code or Codex hands sub-agents to Pelican, each in its own instance,
all running at once. `pelican-dash` is a live terminal dashboard of every
agent you can see (turns, tool calls, tokens, CPU, memory, admission wait).
They are contrib tools, not part of the binary.

## Docs

- [Install](docs/INSTALL.md): root and rootless installs, every config table, upgrades, isolation rungs, uninstall
- [Protocol](docs/PROTOCOL.md): the socket protocol the CLI speaks, and the HTTP API
- [Extensions](docs/EXTENSIONS.md): portable extensions, policies, isolation backends
- [Architecture](docs/ARCHITECTURE.md): the design, related projects, performance targets
- [Developer guide](docs/DEV.md): build, test, module map
- [Roadmap](docs/ROADMAP.md), [v0.1 scope](docs/SCOPE.md) and [decision records](docs/adr/README.md)
- [Changelog](CHANGELOG.md) and [release notes for v0.1.1](docs/releases/v0.1.1.md)

## Status

v0.1.1 is the first release that is not marked pre-release. Earlier
pre-releases were tagged v0.1.0-alpha.1 and then v0.2.0-alpha.1 through
v0.6.0-alpha.1; v0.1.1 contains all of that work (see
[CHANGELOG.md](CHANGELOG.md)).

Working end to end: `spawn`, `exec`, `read`/`write`/`upload`, `emit`/`await`,
`[actions]` rules, `checkpoint`/`restore`/`fork`, `hibernate`/`resume`,
`destroy`, `list`/`status`, `top`/`metrics`, `config`, `image`, `doctor`,
`migrate`, `turn` (Claude Code, Codex and any `[agents.<name>]` adapter),
agent sessions, named processes and terminals (`proc`, `term`), lifecycle
policies, resource profiles, scheduler policies, the secrets gateway, port
forwarding and project networks, checkpoint export/import and workspace
offload through a storage backend (local or S3), the HTTP orchestration API
(`[api]`), and extension isolation backends.

Known issues are listed in the [release notes](docs/releases/v0.1.1.md#known-issues).
The repository is private and has no license yet: builds are all rights
reserved until one is chosen.
