# Pecks: the design we are building

**The one thing:** run Claude Code on your repo, in a peck on your own VPS, from your laptop.
A *peck* is a sandbox for one repo. Use the word "peck" in new commands, messages, docs and code.
The existing daemon calls it an instance; do not mass-rename old code yet.

Anything not needed for the one thing is being removed. Don't add options, modes or settings.

## What people type

```sh
pelican login you@vps      # once, on the laptop
pelican run ["prompt"]     # in a git repo: copy it over, open the real Claude Code screen in its peck
pelican diff               # what Claude changed
pelican apply              # bring it back as git branch pelican/<peck>
pelican preview [port]     # a one-time link to the dev server running in the peck
pelican list | rm | allow [domain]   # no domain lists them
pelican setup              # on the server
```

With no login saved, the same commands work directly on the server.

With a preview domain, any local account on the server can connect to the daemon's preview socket, and only the
preview's login protects what is behind it.

## Two halves

**Laptop:** one POSIX sh script, `src/client/pecks.sh`. It needs only `git` and `ssh`, and must work with macOS's
/bin/sh and BSD tools. The binary embeds the same file and runs it for these commands on the server, so there is one
implementation. `pelican client` prints it, which is how a laptop installs it.

**Server verbs** the script calls, locally or over ssh. They are plumbing: not shown in `pelican --help`.

| Command | Does | Owner |
|---|---|---|
| `pelican peck open <id>` | create the peck if missing, wake it if asleep. Prints one JSON line: `{"id","new","state","base"}`. `base` is the commit a peck with work was given, or `""`; the laptop believes it only if it sent that commit | path |
| `pelican peck put <id>` | git bundle on stdin becomes the peck's `/workspace`, checked out on branch `pelican` | path |
| `pelican peck get <id>` | commits Claude's leftover changes inside the peck, writes a git bundle to stdout | path |
| `pelican peck list [--json]`, `pelican peck rm <id>` | | path |
| `pelican peck live <id> [-- "prompt"]` | the live Claude screen on this terminal; starts Claude, or reconnects if it is running | engine |
| `pelican peck allow <id> [domain]` | let this peck reach one domain, without losing its files or conversation; without one, list them | engine |

`<id>` is `[a-z0-9-]{1,32}`: the folder name plus a short hash of machine and path. The machine is a random id made
once in the state dir (`~/.local/state/pelican/machine-id`), not the host name, which changes on a Mac.

**Wire contract:** `proc.start` accepts `"agent": true` with `"name": "claude"`, a `pty`, and `argv` holding only extra
CLI arguments (it may be empty). The daemon picks the binary, environment, gateway and home files itself.

## Rules that must hold

1. The real key never enters a peck: not its env, files, args or output. Claude gets a placeholder and the gateway.
2. A peck can do nothing outside itself except ask the daemon. Network is off by default. The daemon checks this
   itself, in one place, before it runs anything in a peck (`exec`, `proc.start`, a turn) or allows a domain: the
   default network is "deny", and a running peck has its own namespace and no proxy but the one for its grants.
3. The host never runs git, or any program, on files a peck wrote. Git runs inside the peck. On the laptop a returned
   bundle is fetched with `transfer.fsckObjects=true` into `refs/peck/<id>`; nothing is checked out and no hook runs.
4. The user's repo and working tree are never changed, except that `apply` creates a branch.
5. `run` sends uncommitted and untracked work too, but never git-ignored files.
6. Closing the terminal or losing ssh must not stop Claude. `run` reconnects.
7. No KVM, no VMs, no LVM, no special disk setup.
8. Never weaken an isolation, seccomp, Landlock, uid or path check to make something pass.

## What the laptop remembers

Outside the repo, per server and peck: the commit sent, every tree the peck is known to have held (sent, and each result
fetched back), and the commit the last `apply` made.

- A later `run` compares the working tree's id with those trees. No match prints one line: the peck has an older copy.
- `apply` moves an existing branch only if it is where the last `apply` left it, or is an ancestor of the new work, and no
  worktree is using it. Otherwise it refuses.
- A second `apply` builds on the last one, with a join commit whose parents are the fetched work and the commit the last
  `apply` made, so merging it cannot conflict with work already merged. Applying again with no new work moves nothing.

## Speed

- A peck that is waiting may be warmed up ahead of time, but Claude itself must start after the repo is in. A running
  Claude does not load a `CLAUDE.md` written later; a fresh launch does.

## Idle memory

- A peck with nothing running in it holds no process: its namespace holder stops about a third of a second after the
  last process ends, also after `resume`. Only reclaimable file cache stays charged to it.
- A Claude you have detached from is frozen once it has been quiet for 2 seconds: no output, no request to the model,
  no child process and next to no CPU. It uses no CPU then, and about 40 MB. `pelican run` wakes the same process.
- After 5 minutes frozen it is ended, and its memory is free. The next `pelican run` continues the conversation. Text
  typed but not sent is lost.
- A Claude that still has a program running, such as a dev server or an MCP server, is never frozen.
- After a server restart, Claude comes back awake and stays so until someone attaches and detaches. One that was frozen
  stays ended until the next `pelican run`.

