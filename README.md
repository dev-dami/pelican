# Pelican Core

> Codename: **Project Sail**. Alpha: tagged pre-releases, `v0.6.0-alpha.1` is the latest.

**Pelican Core is a programmable, elastic execution runtime optimized for AI agents, written in Zig.** It turns ordinary Linux servers into elastic pools of persistent, isolated environments (an agent, a terminal, a dev server, any process you bring), with event-driven scheduling, dynamic resource allocation and automatic hibernation. You define how your instances behave. Pelican Core decides when and where they run.

A server per agent is wasteful. Pelican Core takes the slice of a VPS that you give it and runs thousands of agent instances in it. Idle agents sleep and hold no RAM, so only the ones doing work use compute.

```
Host (8 GiB VPS)
└── sail                  6 GiB budget you set
    ├── runtime
    ├── instance-001      128 MiB   active
    ├── instance-002      2.4 GiB   active
    ├── instance-003      64 MiB    active
    └── instance-004…1000           evicted, 0 RAM
```

## Core ideas

- **You set the budget.** Pelican Core never assumes it owns the box. A parent cgroup v2 caps memory and CPU, and each instance gets its own child cgroup with memory, process and swap limits. Network access is allow or deny per host. Per-instance storage is capped (kernel project quota where the data disk has `prjquota`, otherwise a daemon scan that freezes an instance over its limit) and `host.storage` caps the total. Bandwidth caps are not enforced yet.
- **Primitives, not a platform.** `spawn` `exec` `read` `write` `emit` `await` `checkpoint` `hibernate` `resume` `fork` `destroy`. Everything else is an extension.
- **Event-driven.** Actions fire on events from HTTP, sockets, schedules, extensions or other instances. When an agent waits on an event, it is evicted.
- **No OS per agent.** Agents run as native processes on shared read-only toolchain layers, each with its own writable workspace. Pelican Core needs no Docker, KVM, Firecracker, Redis or Kubernetes.
- **Extensible three ways:** native Zig modules, portable executables over versioned IPC, and declarative config.

```toml
[actions.review]
on = "github.pull_request.opened"
instance = "review-agent"
command = ["agent", "review"]
hibernate_after = true
```

## v0.1 scope

| Milestone | Delivers | Must report |
| --- | --- | --- |
| M0 | `[host]` config, `sail` cgroup, spawn/exec/destroy | sandbox start: warm <25 ms, cold <100 ms; overhead <10 MiB |
| M1 | read/write/checkpoint; 1,000 dormant instances | register <1 ms; metadata <16 KiB |
| M2 | emit/await, journal, `[actions]` | in-memory dispatch <100 µs; durable throughput reported separately |
| M3 | memory governor, evict/resume | 1,000 instances in 6 GiB, about 23 active; session resume <50 ms |
| M4 | portable and declarative extensions; review→fix→test chain | coding env ready <500 ms |

The targets are stretch goals, not measurements. Not in v0.1: suspend/hibernate levels (eviction only), native extensions, bandwidth caps. `checkpoint`/`restore`/`fork` of instance state landed early from v0.5 (see [docs/INSTALL.md](docs/INSTALL.md#checkpoints-restore-fork)). See [docs/SCOPE.md](docs/SCOPE.md).

## Security: read this

v0.1 isolates instances with Linux namespaces, cgroups v2, overlayfs, Landlock and seccomp. **Instances share the host kernel.** One kernel privilege-escalation bug can let an instance escape. Pelican Core is **not** a microVM and does not offer hardware isolation. If you run untrusted code, put Pelican Core inside a VM.

Network: on the `full` and rootless `light` rungs every instance has its own net namespace. With `security.network = "allow"` it reaches out only through the daemon's egress proxy (`HTTPS_PROXY`), which refuses host loopback, private, link-local and metadata addresses and can be limited to `security.egress_allow` hosts. A light host that cannot create a net namespace refuses `"allow"` rather than share the host network. The legacy `network = "host"` shares the host network namespace on any rung, so instances can reach services on the host's 127.0.0.1 (ssh, databases). Keep the default `network = "deny"` where you can; see [docs/INSTALL.md](docs/INSTALL.md#isolation-rungs).

Agent credentials: the provider API keys (`[agents.creds]`) never enter an instance. Each turn's CLI gets a random per-instance placeholder token and talks to the daemon's credential gateway on `127.0.0.1:3129` inside its own net namespace; the gateway swaps in the real key and forwards over TLS, so an agent told to print its environment shows only the placeholder, which no other instance's gateway accepts and which dies when the instance hibernates or is destroyed. Usage is metered per instance (`pelican status`, optional `agents.max_tokens_per_day`). The exception is a ChatGPT login for codex (`creds.codex_auth_json_file`, off by default): it is copied into the instance, which can read it.

## Quick start

Build from source with Zig 0.16 and install. As root you get a system
service; as any other user, a rootless install in your home directory (see
[docs/INSTALL.md](docs/INSTALL.md)).

```sh
zig build -Doptimize=ReleaseSmall    # one static binary: zig-out/bin/pelican
sudo sh packaging/install.sh --start # or, rootless: sh packaging/install.sh --start
```

Then run these as the daemon's user (root for a system install, yourself for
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
CLI once, headless, resuming its own session (see
[docs/INSTALL.md](docs/INSTALL.md#agents-claude-code-codex) for `[agents]`
and the API key files).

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
own default. Claude's reply streams to stdout as it is written (text
deltas); codex prints each message whole (its `exec --json` has no
deltas). Tool calls go to stderr; `--json` prints every `helper.agent.*`
event. A turn started with `--detach` (or from elsewhere) is followed to
its end with `pelican await --until result helper` (exit 0 when the turn
succeeded); `pelican await 'helper.agent.*'` stops after the first event.
Without a key file in `[agents.creds]` turns are refused up front, and
`pelican doctor` checks each key file the daemon will read.

An agent instance is an environment like any other: `exec`, named
processes (`pelican proc`), terminals and dev servers run beside the agent
and share its files. Getting a repo in:

```sh
tar czf - -C ~/src/myrepo . | pelican write helper repo.tgz   # up to 16 MiB per write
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
instance's network policy) or JSON (`{"command","args","env"}` /
`{"url","headers"}`). `--hooks` is Claude Code hooks JSON (codex reads the
same schema), `--settings` a fragment merged into the CLI's settings.json /
config.toml, `--instructions` becomes CLAUDE.md (AGENTS.md for codex).

`[agents.mcp.<name>]` tables and `agents.hooks_file` give every agent
instance the same servers and hooks. A settings fragment may set only an
allowlist of known-safe keys (model, presentation, a checked `env`); the
spawn is refused otherwise and the message names the key. Configuration a
turn writes into its workspace (`.claude/settings*.json`, `.mcp.json`,
`.codex/`) never applies to the next turn. On the `limits_only` rung (no
containment) stdio MCP servers and hooks are refused. `pelican write helper CLAUDE.md < file`
works too: both CLIs read their instructions file from the workspace on
every turn.

## Watching the host: `pelican top` and metrics

```sh
pelican top                          # live view, refreshes every second (q quit, s sort, f filter)
pelican top --once --sort mem        # one plain snapshot (also what you get without a TTY)
pelican top --json                   # the raw numbers
pelican metrics                      # Prometheus text
```

The header shows pool memory and headroom, swap, host PSI, live turns / K,
the turn queue with its p50/p95 wait, storage, and gateway req/s and tokens
today; one row per instance (owner, agent kind, state, memory, CPU %,
storage, tokens, last turn). A non-admin sees only their own instances. An
optional Prometheus endpoint (`[metrics] listen = "127.0.0.1:9464"`, off by
default) serves the host-wide numbers, and per-instance series only to a
scraper holding the `[metrics] token_file` bearer token; see
[docs/INSTALL.md](docs/INSTALL.md#monitoring-pelican-top-and-metrics).

## Docs

- [Install](docs/INSTALL.md): root and rootless installs, isolation rungs, uninstall
- [Protocol](docs/PROTOCOL.md): the socket protocol the CLI speaks
- [Architecture](docs/ARCHITECTURE.md): the full design, related projects, performance targets, repo layout
- [v0.1 scope](docs/SCOPE.md): MVP cut, milestones, risks, open questions

## Status

Alpha, `v0.6.0-alpha.1`. One static binary (about 3 MiB, Zig 0.16, musl) runs the daemon and the CLI, as root under systemd or rootless in user mode.

Working end to end: `spawn`, `exec`, `read`/`write`, `emit`/`await`, `[actions]` rules, `checkpoint`/`restore`/`fork`, `hibernate`/`resume`, `destroy`, `list`/`status`, `top`/`metrics`, `config`, `image`, `doctor`, `turn` (Claude Code, Codex and any `[agents.<name>]` adapter), named processes and terminals (`proc`, `term`), lifecycle policies, resource profiles, scheduler policies, the secrets gateway, port forwarding and project networks, checkpoint export/import and workspace offload through a storage backend (local or S3), an HTTP orchestration API (`[api]`), and extension isolation backends. Isolation runs in three rungs (`full` as root, `light` rootless, `limits_only`) and `pelican doctor` reports which one you get and why.

Known open issues are tracked by the maintainers; install steps are in [docs/INSTALL.md](docs/INSTALL.md). Open questions: license (alpha builds are all rights reserved) and public release hosting.
