# Stable Hearts: a coding agent building an app inside a pelican sandbox

Operator (outside) wrote no app code. Claude Code 2.1.337 ran inside pelican
instance `stable` (image `agentdev` = agent + node + python, network policy
`default` = deny) and wrote everything in `/workspace/stable-hearts`
(Node, no dependencies: `server.js`, `server.test.js`, `public/`). Copy: `app/`.

## Auth wiring (no secret in the sandbox)
Host had a Claude CLI OAuth login (`/root/.claude/.credentials.json`), no
API keys; codex was ChatGPT-mode only (its auth.json would be readable inside
the instance, so not used); vibe had no usable key. The access token was written
(never printed) to `/etc/pelican/claude.oauth` (0600 root), and config got:

    [agents]            claude = "/root/.local/bin/claude"
    [agents.creds]      claude_oauth_token_file = "/etc/pelican/claude.oauth"

then `pelican config reload`; `pelican doctor` showed claude + key green.
The turn's CLI gets a random placeholder token and the daemon gateway swaps in
the real one. Note: the access token expires about 1.4 h after issue (refresh
is not wired), fine for this run.

## Operator commands
    pelican image extend agent --name agentdev --with node --with python
    # turn 1, native MCP: contrib/swarm/pelican-mcp over stdio JSON-RPC
    #   initialize -> tools/call spawn_agents {image:"agentdev",
    #   agents:[{name:"stable",agent:"claude",task:<verbatim task>}]}
    pelican turn stable "<layout fixes + write /workspace/sandbox-proof.txt>"   # turn 2
    cp -r /var/lib/pelican/instances/stable/workspace/stable-hearts app/

Turns: 3. Turn 1: 139 s, 6 tool calls, 7/7 tests passed, server up on
127.0.0.1:8080. Turn 2 fixed the phone overlap I saw in screenshots. Turn 3 (57 s)
applied judge fixes: confetti z-order, inline badge, Juniper framing, contrast,
desktop two-column matches/chat; tests still 7/7. Gateway usage for the
instance: 15 requests, 30 input + 29,379 output tokens.

## Isolation proof (from inside the agent's turn, `sandbox-proof.txt`)
    uid=0(root) gid=0(root); /proc/self/uid_map: 0 231075 1  (maps to one unprivileged host uid)
    /proc/self/cgroup and /proc/1/cgroup: 0::/   (own cgroup namespace; pid 1 is the sandbox init)
    hostname pelican; /proc/net/dev: only lo
    outbound 1.1.1.1:443: ENETUNREACH; GET 127.0.0.1:8080/api/horses -> 24 horses
Key check: the 20-char token prefix appears in 0 files under
`/var/lib/pelican/instances/stable` and in 0 files under this demo dir.

## Deviations (honest)
- `pelican port stable 8080 --private` was refused: the instance's network is mode
  `deny`. Adding an isolated `[networks.*]` to `/etc/pelican/pelican.toml` was
  blocked by a host-global write guard, so I did not. The `desktop` network needs
  sealed images (agentdev has host binds), so it was refused too.
- `pelican exec/proc start` on an `--agent` instance failed (`create bind mountpoint
  /opt/pelican/init: ACCES`); the in-sandbox server dies at turn end anyway.
- So screenshots (`shots/`, phone 390x844@2x and desktop 1280x800) and API checks
  by the operator ran against a host copy of `app/` on 127.0.0.1:18080 with
  headless chromium over CDP. The in-sandbox API check is the agent's own.
- Browser behaviour was never seen by the agent (no browser in the sandbox).
