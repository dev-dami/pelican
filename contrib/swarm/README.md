# Swarm: sub-agents in Pelican sandboxes

One small stdlib-only Python tool for a host running a Pelican daemon.

**`pelican-mcp`** is an MCP server (stdio). With it, Claude Code or Codex
can hand sub-agents to Pelican. Each sub-agent gets its own instance (its
own user namespace, cgroup, netns, Landlock and seccomp) and runs one agent
turn there, all of them at once.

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

## The orchestrator in a sandbox too

`pelican-mcp --http 127.0.0.1:28790` serves the same tools over streamable
HTTP (POST `/mcp`). A network policy relays that port, and nothing else of
the daemon, into an orchestrator's instance:

```toml
[networks.orch]
mode = "isolated"
outbound = "none"                       # or an allowlist for the model API
forward = ["127.0.0.1:28790"]           # seen inside as 127.78.0.1:28790
```

```sh
pelican spawn orch --agent claude --network orch    # binds the CLI in
pelican term orch -- /opt/pelican/agents/claude/<version> --mcp-config mcp.json
```

with `mcp.json` = `{"mcpServers": {"pelican": {"type": "http", "url":
"http://127.78.0.1:28790/mcp"}}}`. For Codex, `url = "http://127.78.0.1:28790/mcp"`
under `[mcp_servers.pelican]`, and start it with `codex --no-daemon`: its
app-server daemon talks over a Unix socket, which the sandbox refuses unless
the policy sets `unix_sockets = true`.

The tool uses `PELICAN` (the binary, default `pelican`) and the usual
`PELICAN_CONFIG_DIR`, `PELICAN_DATA_DIR` and `PELICAN_RUN_DIR`. The sub-agents'
model credentials come from the daemon's `[agents.creds]` through its
gateway. No key ever enters an instance.

Environment knobs for `pelican-mcp`:

- `PELICAN_MCP_CLAUDE_TOOLS` sets the Claude tools allowed without a prompt
  (default `Bash,Read,Write,Edit,Grep,Glob`).
- `PELICAN_MCP_CODEX_MODEL` sets the Codex model (default `gpt-5.1-codex`).
- `PELICAN_MCP_CLAUDE_MODEL` sets the Claude model (default: the CLI's).
- `PELICAN_MCP_CODEX_CATALOG` names a Codex model catalog (`{"models": [...]}`).
  Each Codex instance gets a copy and `model_catalog_json` pointing at it, so
  a model newer than the CLI's bundled list (Codex 0.171 knows up to
  gpt-5.5) keeps its tools.
