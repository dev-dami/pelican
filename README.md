<a id="top"></a>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/brand/pelican-logo-white.svg">
    <img alt="pelican" src="assets/brand/pelican-logo.svg" width="440">
  </picture>
</p>

# Pelican: a sandbox for every coding agent

**Run Claude Code, Codex and any agent in isolated sandboxes on one Linux server.**
Idle agents hibernate and hold no RAM. One static binary, no Docker, no VMs.

![release](https://img.shields.io/badge/release-v0.1.1-58a6ff)
![platform](https://img.shields.io/badge/platform-Linux%206.5%2B-58a6ff)
![arch](https://img.shields.io/badge/arch-x86__64%20%7C%20aarch64-58a6ff)
![written in](https://img.shields.io/badge/written%20in-Zig%200.16-58a6ff)
![binary](https://img.shields.io/badge/binary-~3%20MiB%20static-58a6ff)

Pelican turns the slice of a server you give it into a pool of persistent,
isolated environments called instances. An instance can hold an agent, a
terminal, a dev server or any process. Each one gets its own uid, cgroup,
namespaces, Landlock rules and seccomp filter. Your API keys never enter it.
Pelican decides when and where instances run, and keeps all of them inside
the budget you set.

```
8 GiB VPS
└── pelican                 6 GiB budget
    ├── reviewer   claude   410 MiB   running a turn
    ├── fuzz       codex    220 MiB   running a turn
    ├── docs       claude    64 MiB   dev server up
    └── 997 more                0 B   hibernated
```

## Install Pelican

Needs Linux 6.5 or later with cgroup v2, on x86_64 or aarch64. Tested on
Ubuntu 24.04 (kernel 6.8).

From a release tarball: [docs/INSTALL.md](docs/INSTALL.md#quick-install) has
the download, checksum and install steps, plus rootless installs, upgrades
and uninstall.

From source, with Zig 0.16:

```sh
zig build -Doptimize=ReleaseSmall          # one static binary: zig-out/bin/pelican
sudo sh packaging/install.sh --start       # as a systemd service
sh packaging/install.sh --start            # or rootless, in your own account
sudo apt install busybox-static git ca-certificates   # for the base images
```

## Quick start

```sh
pelican doctor                       # what this host allows, and the isolation rung
pelican image create minimal         # the base rootfs for instances
pelican spawn hello -- sleep 3600    # an instance with one long-running process
pelican exec hello -- echo hi
pelican list
pelican hibernate hello              # holds no RAM, files kept
pelican resume hello
pelican destroy hello
```

`pelican --help` lists every command, and `pelican help <command>` shows its
options.

## Why Pelican?

- **A sandbox per agent** — its own host uid, cgroup, user, pid, mount and
  network namespaces, Landlock rules and a seccomp filter.
- **Idle costs nothing** — between turns an agent runs no process, and a
  hibernated instance holds no RAM. Only working agents use compute.
- **Keys stay outside** — a credential gateway swaps a per-instance
  placeholder for your real API key, and meters requests and tokens.
- **A budget it keeps** — a parent cgroup caps memory and CPU, turns are
  admitted on real headroom through a fair queue, and idle instances are
  parked or hibernated under pressure.
- **State that survives** — hibernate, resume, checkpoint, restore and fork
  carry both the workspace and the agent's session.
- **One small binary** — about 3 MiB, static (musl), daemon and CLI in one.
  No Docker, KVM, Firecracker, Redis or Kubernetes.
- **Claude Code and Codex built in** — any other executable can be an agent
  through one config table.
- **Programmable** — resource profiles, lifecycle and scheduler policies,
  networks, event rules, extensions and an HTTP API, all in `pelican.toml`.

## Agents: run Claude Code and Codex in sandboxes

Install `claude` and/or `codex` on the host and put your API key files in
`[agents.creds]`. `pelican setup` does the first part for you on the server:
it checks the host can run a sandbox, reads your Claude API key from a hidden
prompt, installs it as `claude.key` beside `pelican.toml` (mode 0600, owned by
the daemon) and points `agents.creds.claude_api_key_file` at it (see
[Keep API keys out of the sandbox](#keep-api-keys-out-of-the-sandbox)). Then:

```sh
pelican image create agent                     # once: busybox + bash + git + CA certs
pelican doctor                                 # finds claude and codex
pelican spawn helper --agent claude            # or: --agent codex --model gpt-5.1-codex
pelican turn helper "list the files and write a short README"
pelican turn helper "now add a build section"  # resumes the same session
pelican hibernate helper                       # the session survives on disk
pelican checkpoint helper before               # files + CLI session, named
pelican restore helper before                  # roll back in place
pelican fork helper helper-b                   # same history, new session, own uid
```

Each `pelican turn` runs the CLI once, headless, resuming its own session.
Claude's reply streams to stdout, tool calls go to stderr, and `--json`
prints every event. Give each instance its own MCP servers, hooks, settings
and instructions at spawn:

```sh
pelican spawn helper --agent claude \
  --mcp 'docs=python3 tools/mcp_docs.py' \
  --hooks hooks.json --settings settings.json --instructions RULES.md
```

See [Agents](docs/INSTALL.md#agents-claude-code-codex) for models, sessions
and detached turns.

## Keep API keys out of the sandbox

```toml
[agents]
creds.claude_api_key_file = "/etc/pelican/claude.key"
creds.openai_api_key_file = "/etc/pelican/openai.key"
```

`pelican setup [--key-file PATH]` writes the Claude key file for you: it reads
the key from a hidden prompt (or a regular file), installs it beside the
config as `claude.key` (0600, owned by the daemon, atomically replaced), and
sets `creds.claude_api_key_file` in `pelican.toml` without touching anything
else. It refuses a host that cannot run a sandbox before it takes the key, and
it refuses to replace a key file that is not already private. An OAuth token
(`creds.claude_oauth_token_file`) and an API key cannot both be configured.
After a hand edit run `pelican config reload`; when the daemon is not running,
start it with `pelican daemon start` (and `pelican setup` says which).

The key files stay on the host. Each turn's CLI gets a random placeholder
token and talks to the daemon's credential gateway inside its own network
namespace. The gateway swaps in the real key and forwards over TLS. An agent
told to print its environment shows only the placeholder, which no other
instance accepts and which dies when the instance hibernates. Usage is
metered per instance (`pelican status`).

One opt-in exception: a ChatGPT login for Codex (`codex_auth_json_file`) is
copied into the instance, which can read it.

## Bring any agent or workload

```toml
[agents.aider]
command = "/opt/aider/bin/aider"
args = ["--yes-always", "--no-git", "--message-file", "{prompt_file}"]
protocol = "text"
prompt = "file"
result = "exit-code"
```

`pelican spawn pair --agent aider` then works like Claude Code or Codex. A
test runner or a build works the same way.

## Services, terminals and ports beside the agent

```sh
pelican proc start helper web -- python3 -m http.server 8000   # a named service
pelican port helper 8000 --private        # daemon-side port, relayed into the instance
pelican term helper                       # interactive shell; detach and reattach
pelican session open helper review --agent codex
pelican turn helper "review the last commit" --session review
```

Everything in an instance shares its files. Move files with `pelican read`,
`pelican write` (up to 16 MiB) and `pelican upload` (large and resumable).

## Profiles, networks and lifecycles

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

Pick them at spawn with `--profile`, `--network` and `--lifecycle`.
Lifecycles can be ephemeral, persistent, reactive, resident, scheduled or
manual. Scheduler policies are fair-share, priority, deadline, bin-packing,
reserved or external. The operator's ceilings clamp every value.

## Run an agent on an event

```toml
[actions.review]
on = "github.pull_request.opened"
instance = "review-agent"
command = ["agent", "review"]
hibernate_after = true
```

`pelican emit` raises events and `pelican await` waits for them. Extensions
are any executable that speaks versioned JSON lines.

## Watch every agent

```sh
pelican top                          # live view: pool memory, PSI, turn queue, one row per instance
pelican top --once --sort mem        # one plain snapshot
pelican metrics                      # Prometheus text
```

[`contrib/swarm`](contrib/swarm/README.md) adds `pelican-dash`, a live
terminal dashboard of every agent's turns, tool calls, tokens, CPU and
memory.

## Use Pelican from Claude Code or Codex

`pelican-mcp` (in `contrib/swarm`) is an MCP server that lets an agent hand
sub-agents to Pelican, each in its own sandbox, all running at once:

```sh
claude mcp add pelican -- /path/to/contrib/swarm/pelican-mcp
```

It gives the agent four tools: `spawn_agents`, `hibernate`, `destroy` and
`list_agents`. Codex setup is in the
[swarm README](contrib/swarm/README.md).

## Drive it from your own backend

```toml
[api]
listen = "127.0.0.1:7070"
tokens_file = "/etc/pelican/api-tokens"
```

The HTTP API speaks the same protocol as the CLI, with bearer tokens, for a
scheduler, CI or a web backend. See [Protocol](docs/PROTOCOL.md).

## Pelican vs Docker, microVMs and hosted sandboxes

| | Choose it for |
|---|---|
| **Pelican** | Many coding agents on your own Linux server, with idle ones costing no RAM, keys kept outside, and one binary to run |
| **Docker containers** | General app packaging and deployment, with the largest image ecosystem |
| **microVMs** (Firecracker and similar) | Hardware-level isolation for untrusted code, on hosts with KVM |
| **Hosted sandboxes** | No server to run, with sandboxes billed per use in someone else's cloud |

Pelican shares the host kernel, like containers. For untrusted code, run it
inside a VM (see [Security](#security)).

## Commands at a glance

| Command | What it does |
|---|---|
| `spawn`, `destroy`, `list`, `status` | create, remove and inspect instances |
| `turn`, `session` | run an agent turn, manage agent sessions |
| `exec`, `proc`, `term`, `port` | commands, services, terminals, forwarded ports |
| `read`, `write`, `upload` | files in and out |
| `hibernate`, `resume` | free RAM, bring it back |
| `checkpoint`, `restore`, `fork` | snapshots, rollback, copies |
| `emit`, `await` | events |
| `top`, `metrics`, `doctor` | live view, Prometheus, host check |
| `image`, `config`, `migrate`, `gc` | images, settings, upgrades, cleanup |

## Security

Pelican isolates instances with Linux namespaces, cgroups v2, overlayfs,
Landlock and seccomp. Instances share the host kernel, and a kernel
privilege-escalation bug can let one escape. Pelican is not a microVM. If you
run untrusted code, run Pelican inside a VM.

Networking is denied by default. When allowed, traffic leaves only through
the daemon's egress proxy, which refuses loopback, private and metadata
addresses and can be limited to an allowlist. `pelican doctor` reports the
isolation rung this host supports: `full`, `light` (rootless) or
`limits_only`, which is not a security boundary. The details are in
[Security: the honest version](docs/INSTALL.md#security-the-honest-version).

## FAQ

**How do I run Claude Code in a sandbox?**
`pelican spawn helper --agent claude`, then `pelican turn helper "<task>"`.
See [Agents](#agents-run-claude-code-and-codex-in-sandboxes).

**Can an agent read my API key?**
No. Keys stay on the host and the agent sees only a per-instance
placeholder. The exception is an opt-in ChatGPT login for Codex.

**How many agents fit on one server?**
Hibernated agents hold no RAM, so storage is the limit for those. Working
agents share the budget you set; by default up to 64 instances are resident
at once (`runtime.max_active_instances`).

**Is Pelican a Docker alternative for agents?**
For running agents, yes: no Dockerfiles, no daemon besides Pelican, and an
idle agent costs nothing. It is not a general container platform.

**Does it need KVM or root?**
No KVM. It runs as root under systemd, or rootless in your own account on
the `light` rung.

**Is it safe for untrusted code?**
Not on its own. Instances share the kernel; run Pelican inside a VM for
untrusted code.

**Can I use agents other than Claude Code and Codex?**
Yes. Any executable becomes an agent through an `[agents.<name>]` table.

## Flock

flock is a set of tools on top of pelican for working with AI helpers: a fiber
runtime and agent layer in Zig (`zig-out/bin/flock-agent`, built by `zig build`), a headless desktop an agent
can see and click (`contrib/desktop`), and a one-command setup with a plain
menu behind a restricted SSH login (`flock/`). Demos live in `examples/demos`.
Read [docs/FLOCK.md](docs/FLOCK.md) for what is tested and what is not.

## Documentation

| Section | Description |
|---|---|
| [Install](docs/INSTALL.md) | root and rootless installs, every config key, upgrades, uninstall |
| [Isolation rungs](docs/INSTALL.md#isolation-rungs) | what `full`, `light` and `limits_only` mean |
| [Protocol](docs/PROTOCOL.md) | the socket protocol and the HTTP API |
| [Extensions](docs/EXTENSIONS.md) | portable extensions, policies, isolation backends |
| [Architecture](docs/ARCHITECTURE.md) | the design, related projects, performance targets |
| [Developer guide](docs/DEV.md) | build, test, module map |
| [Flock](docs/FLOCK.md) | the agent runtime, desktop and SSH front door |
| [Roadmap](docs/ROADMAP.md) | what comes next |
| [Changelog](CHANGELOG.md) | every release, and [v0.1.1 notes](docs/releases/v0.1.1.md) |

## Status

v0.1.1 is the first release that is not a pre-release. It includes all the
work from the v0.1.0 and v0.2–v0.6 alpha tags. Known issues are in the
[release notes](docs/releases/v0.1.1.md#known-issues).

## License

No license has been chosen yet, so for now all rights are reserved.

[Back to top](#top)
