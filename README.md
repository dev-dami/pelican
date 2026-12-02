# pelican

**A sandbox for every coding agent.**

Pelican runs Claude Code, Codex, or any process you bring, each in its own
isolated environment on one Linux server. Agents that are working get CPU
and memory. Agents that are idle hibernate and hold no RAM, so one small
server can keep hundreds of them.

```
8 GiB VPS
└── pelican                 6 GiB budget
    ├── reviewer   claude   410 MiB   running a turn
    ├── fuzz       codex    220 MiB   running a turn
    ├── docs       claude    64 MiB   dev server up
    └── 997 more                0 B   hibernated
```

One static binary, about 3 MiB, is both the daemon and the CLI. No Docker,
no VMs, no Kubernetes.

> **v0.1.1** is the first release that is not a pre-release. Pelican
> isolates with namespaces, cgroups, Landlock and seccomp, not a VM. Read
> [Security](#security) before you run untrusted code with it.

## Quick start

Linux 6.5+ with cgroup v2, x86_64 or aarch64. Grab a release tarball (the
verify-and-install script is in [docs/INSTALL.md](docs/INSTALL.md#quick-install)),
or build it with Zig 0.16:

```sh
zig build -Doptimize=ReleaseSmall
sudo sh packaging/install.sh --start    # rootless: sh packaging/install.sh --start
```

Then:

```sh
pelican doctor                       # what this host allows
pelican image create minimal         # base rootfs (needs busybox-static)
pelican spawn hello -- sleep 3600    # an instance with one process
pelican exec hello -- echo hi
pelican list
pelican hibernate hello              # 0 RAM, files kept
pelican resume hello
pelican destroy hello
```

## Agents

Put your API key files in `[agents.creds]`, install `claude` or `codex` on
the host, and:

```sh
pelican image create agent                     # once
pelican doctor                                 # finds claude and codex
pelican spawn helper --agent claude            # or: --agent codex --model gpt-5.1-codex
pelican turn helper "list the files and write a short README"
pelican turn helper "now add a build section"  # same session, resumed
pelican hibernate helper                       # session kept on disk
pelican checkpoint helper before
pelican restore helper before                  # roll back files and session
pelican fork helper helper-b                   # same history, new sandbox
```

Between turns an agent runs no process at all. Each `pelican turn` starts the
CLI once, headless, resumes its session, and exits. MCP servers, hooks,
settings and instructions are set per instance at spawn
([details](docs/INSTALL.md#agents-claude-code-codex)).

## Why pelican

- **Real isolation per agent.** Its own uid, cgroup, user, pid, mount and
  network namespaces, Landlock rules and a seccomp filter.
- **Keys never enter the sandbox.** A credential gateway swaps a
  per-instance placeholder for your real API key and meters every token.
  (The one exception is opt-in: a ChatGPT login for Codex is copied in.)
- **A budget it keeps.** You give Pelican a slice of the machine. Turns are
  admitted on real CPU and memory headroom through a fair queue, and idle
  instances are hibernated under pressure.
- **State that survives.** Hibernate, resume, checkpoint, restore and fork
  carry the workspace and the agent's session.
- **More than agents.** Services (`proc start`), terminals (`term`),
  forwarded ports (`port`) and files (`read`, `write`, `upload`) live beside
  the agent and share its workspace.
- **Yours to shape.** Resource profiles, lifecycle and scheduler policies,
  egress allowlists, S3 offload, event rules and an HTTP API, all in one
  `pelican.toml`.

## Watch it

```sh
pelican top        # live view of every instance, the queue and host pressure
pelican metrics    # Prometheus text
```

[`contrib/swarm`](contrib/swarm/README.md) adds `pelican-mcp`, which lets
Claude Code or Codex hand sub-agents to Pelican, and `pelican-dash`, a live
dashboard of every agent's turns, tool calls, tokens, CPU and memory.

## Security

Instances share the host kernel. A kernel privilege-escalation bug can let
one escape. Pelican is not a microVM; for untrusted code, run it inside a VM.

Networking is off by default. When allowed, traffic leaves only through the
daemon's egress proxy, which refuses loopback, private and metadata addresses
and can be pinned to an allowlist. `pelican doctor` reports which isolation
rung this host supports. The full picture is in
[docs/INSTALL.md](docs/INSTALL.md#security-the-honest-version).

## Docs

| | |
|---|---|
| [Install](docs/INSTALL.md) | installs, every config key, upgrades, isolation rungs |
| [Protocol](docs/PROTOCOL.md) | the socket protocol and HTTP API |
| [Extensions](docs/EXTENSIONS.md) | portable extensions and policies |
| [Architecture](docs/ARCHITECTURE.md) | design and performance targets |
| [Developer guide](docs/DEV.md) | build, test, module map |
| [Roadmap](docs/ROADMAP.md) · [Changelog](CHANGELOG.md) · [v0.1.1 notes](docs/releases/v0.1.1.md) | |

No license has been chosen yet, so for now all rights are reserved.
