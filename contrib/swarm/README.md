# Swarm: sub-agents in Pelican sandboxes

Two small stdlib-only Python tools for a host running a Pelican daemon.

- **`pelican-mcp`** is an MCP server (stdio). With it, Claude Code or Codex
  can hand sub-agents to Pelican. Each sub-agent gets its own instance (its
  own user namespace, cgroup, netns, Landlock and seccomp) and runs one agent
  turn there, all of them at once.
- **`pelican-dash`** is a live terminal view of every agent the caller can
  see. It shows each agent's state, tool calls, speed, memory and current
  step, a per-half-second activity heatmap, the tool mix, host throughput and
  pool memory, and a feed of tool calls. It reads one
  `pelican await '*' --count 0` stream and polls `pelican top --json` once a
  second.

## Tools offered by pelican-mcp

| tool | input | does |
| --- | --- | --- |
| `spawn_agents` | `{agents: [{name, agent: claude\|codex, task, model?}], image?}` | spawns each missing instance, runs every turn in parallel, returns one line per agent |
| `hibernate` | `{names: [...]}` | frees the instances' RAM; files and CLI sessions stay |
| `destroy` | `{names: [...]}` | removes the instances |
| `list_agents` | `{}` | `pelican list` |

## Setup

Claude Code:

```sh
claude mcp add pelican -- /path/to/contrib/swarm/pelican-mcp
claude --allowedTools "mcp__pelican__spawn_agents,mcp__pelican__hibernate"
```

Codex (`~/.codex/config.toml`):

```toml
[mcp_servers.pelican]
command = "/path/to/contrib/swarm/pelican-mcp"
tool_timeout_sec = 600
default_tools_approval_mode = "approve"
```

Then, in another terminal, run `contrib/swarm/pelican-dash`. Press `q` to quit.

Both tools use `PELICAN` (the binary, default `pelican`) and the usual
`PELICAN_CONFIG_DIR`, `PELICAN_DATA_DIR` and `PELICAN_RUN_DIR`. The sub-agents'
model credentials come from the daemon's `[agents.creds]` through its
gateway. No key ever enters an instance.

Environment knobs for `pelican-mcp`:

- `PELICAN_MCP_CLAUDE_TOOLS` sets the Claude tools allowed without a prompt
  (default `Bash,Read,Write,Edit,Grep,Glob`).
- `PELICAN_MCP_CODEX_MODEL` sets the Codex model (default `gpt-5.1-codex`).
