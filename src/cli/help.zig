//! Help text for every command. One table; `pelican help`, `pelican help <cmd>`
//! and `pelican <cmd> --help` all read from it, so the texts cannot drift apart.
const std = @import("std");

pub const Group = enum { instances, daemon, config, host, info };

pub const Command = struct {
    /// Command words as typed: "spawn", "config get".
    name: []const u8,
    group: Group,
    /// One line, no trailing period, shown in the overview.
    summary: []const u8,
    /// Everything after "pelican " on the usage line.
    usage: []const u8,
    /// Longer text: arguments, flags, examples. Ends with '\n' or is empty.
    body: []const u8 = "",
    /// Plumbing: `help <cmd>` answers, the overview does not list it.
    hidden: bool = false,
};

pub const commands = [_]Command{
    // Instances. Usage lines are checked against the client's parser
    // (client.flagSpec) by a test in client/root.zig.
    .{ .name = "spawn", .group = .instances, .summary = "create an isolated instance", .usage = "spawn <name> [--image NAME] [--memory SIZE] [--cpu-weight N] [--profile NAME] [--network NAME] [--lifecycle NAME] [--project NAME] [--agent KIND] [--model M] [--tools LIST] [--mcp NAME=SPEC] [--hooks FILE] [--settings FILE] [--instructions FILE] [--session NAME] [-- <command> [args...]]", .body =
    \\Creates instance <name> in its own cgroup with a private writable
    \\workspace on top of a read-only image. With `-- <command>`, starts
    \\that command as the instance's program. Without one the instance has
    \\no program: `exec` has nothing to enter. A name already in use is
    \\refused, so to give it a program `destroy` it and `spawn` it again
    \\with a command.
    \\
    \\  --image NAME      rootfs image to use (default: host, else minimal;
    \\                    with --agent: agent, else host)
    \\  --memory SIZE     memory cap (memory.max), e.g. 512M, 1G, 1.5GiB;
    \\                    within instance.memory_min..memory_max (or the
    \\                    profile's memory_min..memory_max)
    \\  --cpu-weight N    cgroup cpu.weight, 1..10000
    \\  --profile NAME    a [profiles.NAME] from the config: memory, cpu,
    \\                    pids, swap and storage limits, evictable or not
    \\                    (default: instance.profile, if set)
    \\  --network NAME    a [networks.NAME] policy (outbound, ports, forward
    \\                    endpoints, project, unix sockets); default: the
    \\                    profile's network, else [instance.network]
    \\  --lifecycle NAME  a [lifecycle.NAME] or a mode: ephemeral, persistent,
    \\                    reactive, resident, scheduled, manual (default: the
    \\                    profile's lifecycle, else instance.lifecycle)
    \\  --project NAME    join [projects.NAME] (only its listed owners may);
    \\                    project: grants for providers and secrets match it
    \\  --agent KIND      a per-turn agent instance (claude or codex): no
    \\                    program; each `pelican turn` runs the CLI once
    \\  --model M         agent model (default: the CLI's); codex offers
    \\                    its shell tool only for a model it knows, e.g.
    \\                    --model gpt-5.1-codex
    \\  --tools LIST      claude tools allowed without a prompt (a,b,c)
    \\  --mcp NAME=SPEC   an MCP server for this agent (repeatable). SPEC is a
    \\                    command line (stdio: runs inside the instance), an
    \\                    http(s) URL (remote: through the network policy), or
    \\                    JSON {"command","args","env"} / {"url","headers"}
    \\  --hooks FILE      Claude Code hooks JSON (codex reads the same schema);
    \\                    the hooks run inside the instance
    \\  --settings FILE   settings fragment (JSON) merged into the CLI's own
    \\                    config; only known-safe keys (model, presentation,
    \\                    checked env) are accepted, others are refused
    \\  --instructions FILE
    \\                    written to the workspace as CLAUDE.md (claude) or
    \\                    AGENTS.md (codex), which the CLI reads every turn
    \\
    \\Example:
    \\  pelican spawn review-agent --memory 1G -- sleep infinity
    \\  pelican spawn helper --agent claude
    \\
    },
    .{ .name = "exec", .group = .instances, .summary = "run a command inside an instance", .usage = "exec <name> [--detach] [--name PROC] [--wake] -- <command> [args...]", .body =
    \\Runs <command> in instance <name> next to its program and streams its
    \\output. The exit code of pelican is the exit code of the command.
    \\A command killed for exceeding the memory cap exits 137 and pelican
    \\says so; raise the cap with `spawn --memory`.
    \\
    \\  --detach      start it as a durable process and return at once; it
    \\                runs on with its output kept (limits.proc_ring) and
    \\                prints its name; follow it with `pelican attach`
    \\  --name PROC   name the durable process (default p<n>); with or
    \\                without --detach it survives this client exiting
    \\  --wake        resume a hibernated instance first
    \\
    \\Example:
    \\  pelican exec review-agent -- make test
    \\  pelican exec review-agent --detach --name build -- make all
    \\  pelican attach review-agent build
    \\
    },
    .{ .name = "attach", .group = .instances, .summary = "follow a durable process started with exec --detach/--name", .usage = "attach <name> <proc> [--since N]", .body =
    \\Replays the output a durable process kept (from byte N, default 0),
    \\then streams the rest live. Exits with the process's exit code once it
    \\ends. Attaching from another client takes the process over (this one
    \\then stops, exit 0). A process that ended is kept 10 minutes for one
    \\last attach. Durable processes are not kept across a daemon restart.
    \\Without a durable process of that name, attaches to the named
    \\process <proc> (same as pelican proc attach). Destroying or
    \\hibernating the instance ends the attach (exit 1).
    \\
    \\  --since N   start the replay at byte offset N of its output
    \\
    },
    .{ .name = "port", .group = .instances, .summary = "forward a daemon-side TCP port to an instance port", .usage = "port <name> <port> [--auth token|private] [--private] [--json] | port close <name> <port> | port list [<name>]", .body =
    \\Listens on the daemon side ([instance.ports] bind, default 127.0.0.1;
    \\the kernel picks the port) and relays each connection to 127.0.0.1:<port>
    \\inside the instance's own net namespace (never the host's). Only the
    \\instance's owner or an admin may open or close one.
    \\
    \\  --auth token   (default) prints a 256-bit token; every connection must
    \\                 send it as its first line, else it is closed
    \\                 (cleartext: a non-loopback bind needs [instance.ports]
    \\                 insecure_bind = true)
    \\  --private      loopback only, and only connections made by the
    \\                 instance owner's uid are relayed (checked per connection)
    \\
    \\The forward lasts while the daemon runs; it stops listening while the
    \\instance is stopped and listens again when it starts.
    \\
    \\Example:
    \\  pelican port web 8000 --private
    \\
    },
    .{ .name = "upload", .group = .instances, .summary = "stream a local file of any size into an instance", .usage = "upload <name> <local-file> <path> [--resume UPLOAD]", .body =
    \\Copies <local-file> to <path> in the instance workspace in chunks, up
    \\to limits.max_upload (4 GiB by default), checked against the
    \\instance's storage limit as it arrives. The file appears at <path>
    \\only once every byte arrived (it replaces a file there). The upload
    \\id is printed first (stderr); if the transfer is cut off, run the same
    \\command with --resume <id> within limits.upload_resume (10 min) to
    \\send only the rest.
    \\
    \\  --resume UPLOAD   continue an interrupted upload at the daemon's offset
    \\
    \\Example:
    \\  pelican upload helper ./dataset.tar data/dataset.tar
    \\
    },
    .{ .name = "turn", .group = .instances, .summary = "run one agent turn in an --agent instance", .usage = "turn <name> <prompt> [--prompt-file FILE] [--session S] [--timeout DURATION] [--deadline DURATION|RFC3339] [--wake] [--detach] [--json]", .body =
    \\Runs the instance's agent CLI (claude or codex) once, headless, on
    \\<prompt>, resuming the agent's session from the previous turn. The
    \\reply streams to stdout; tool calls and usage go to stderr. Between
    \\turns nothing runs in the instance. One turn at a time per instance.
    \\Only governor.max_live_turns turns run at once on the host (auto by
    \\default, from memory and CPU): a turn without a free slot waits in a
    \\fair queue (stderr shows `[queued] position N`) and then streams.
    \\Closing the client cancels a queued or running turn unless --detach.
    \\Exit code: 0 when the agent reports success, 1 otherwise, 124 on a
    \\timeout.
    \\
    \\  --prompt-file F   read the prompt from file F (then no <prompt>);
    \\                    one over 124 KiB is sent by upload (up to
    \\                    limits.max_prompt_upload, 8 MiB) and reaches the
    \\                    agent on stdin
    \\  --timeout D       kill the turn (its whole process tree) after D,
    \\                    e.g. 90s, 10m (default: agents.turn_timeout)
    \\  --deadline D|T    start the turn within D (90s, 5m) or by the RFC 3339
    \\                    instant T (2026-12-01T10:00:00Z); only the
    \\                    `deadline` scheduler policy orders by it
    \\  --wake            resume a hibernated instance first
    \\  --detach          return once the turn is queued or started; it
    \\                    runs on after the client exits (follow it to
    \\                    its end with pelican await --until result <name>)
    \\  --json            print every event as a JSON line
    \\  --session S       run in agent session S (pelican session open);
    \\                    default: `default`, or the instance's only one
    \\
    \\Example:
    \\  pelican spawn helper --agent claude
    \\  pelican turn helper "add a README with build steps"
    \\
    },
    .{ .name = "proc start", .group = .instances, .summary = "start a named process (a service) in an instance", .usage = "proc start <name> <proc> [--restart never|on-failure|on-resume|always] [--cwd DIR] [--env K=V,...] [--tty] [--rows N] [--cols N] -- <command> [args...]", .body =
    \\Starts <command> as process <proc> inside instance <name>: it joins the
    \\instance's namespaces (its program, or a small namespace anchor that
    \\an agent instance starts on demand) and its own cgroup leaf p-<proc>.
    \\It runs on after the client exits; its output is kept in a 1 MiB ring
    \\that `proc attach` replays (a service's output also goes to a file, so
    \\it survives a daemon restart). --cwd is relative to /workspace.
    \\--restart on-resume (or always) starts it again when the hibernated
    \\instance is resumed; a process you killed, or that exited 0 by itself,
    \\stays down (always restarts even that).
    \\--tty gives it a terminal (a pty, --rows x --cols, default 24x80)
    \\instead of pipes; `pelican term` attaches to one interactively.
    \\
    \\Example:
    \\  pelican proc start helper web -- python3 -m http.server 8000
    \\
    },
    .{ .name = "term", .group = .instances, .summary = "an interactive terminal in an instance", .usage = "term <name> [<proc>] [-- <command> [args...]]", .body =
    \\Attaches this terminal (raw mode) to terminal process <proc> of
    \\instance <name>; without <proc> it starts a new one, `term-<n>`,
    \\running <command> (default: sh). Window size changes follow. The
    \\process ends when its shell exits; closing the client detaches (the
    \\process runs on; `pelican term <name> <proc>` reattaches).
    \\
    \\Example:
    \\  pelican term helper
    \\
    },
    .{ .name = "proc ls", .group = .instances, .summary = "list an instance's processes", .usage = "proc ls <name> [--json]" },
    .{ .name = "proc attach", .group = .instances, .summary = "stream a process's output (replayed from its ring)", .usage = "proc attach <name> <proc> [--since OFFSET]", .body =
    \\Prints the output process <proc> kept (from byte OFFSET, default the
    \\oldest kept) and then what it writes, until it exits; exits with its
    \\exit code. Closing the client detaches; the process runs on.
    \\
    },
    .{ .name = "proc input", .group = .instances, .summary = "write to a process's stdin", .usage = "proc input <name> <proc> [<text>] [--eof]" },
    .{ .name = "proc kill", .group = .instances, .summary = "signal a process (default TERM)", .usage = "proc kill <name> <proc> [--signal TERM|KILL|INT|HUP|STOP|CONT]" },
    .{ .name = "session open", .group = .instances, .summary = "open another agent session in an instance", .usage = "session open <name> <session> --agent claude|codex [--model M] [--tools a,b]", .body =
    \\An instance holds any number of agent sessions, each with its own
    \\agent, model, harness session and usage; `turn --session S` runs in
    \\one. Turns of one instance still run one at a time.
    \\
    \\Example:
    \\  pelican session open helper review --agent codex
    \\  pelican turn helper "review the last commit" --session review
    \\
    },
    .{ .name = "session ls", .group = .instances, .summary = "list an instance's agent sessions", .usage = "session ls <name> [--json]" },
    .{ .name = "session close", .group = .instances, .summary = "forget an agent session", .usage = "session close <name> <session>" },
    .{ .name = "gc", .group = .instances, .summary = "delete old agent session transcripts", .usage = "gc [<name>] [--dry-run] [--json]", .body =
    \\Frees disk held by agent CLI session transcripts (claude's
    \\.claude/projects, codex's .codex/sessions) in the agent home. Removes,
    \\per instance: transcripts of closed sessions older than
    \\[gc] closed_session_keep_days, transcripts of no live session older
    \\than transcript_keep_days, then the oldest non-live ones while the
    \\total is above transcript_max_bytes_per_instance. A live session's
    \\transcript (the one a resume needs) and the workspace are never
    \\touched; an instance with a running turn is skipped. Files are
    \\deleted whole, never compressed.
    \\
    \\Without <name> it covers every instance you own (an admin: all).
    \\--dry-run prints what would go and deletes nothing. The daemon also
    \\runs this every [gc] interval.
    \\
    \\Example:
    \\  pelican gc --dry-run
    \\  pelican gc helper
    \\
    },
    .{ .name = "read", .group = .instances, .summary = "print a file from an instance", .usage = "read <name> <path> [--offset N] [--length N]", .body =
    \\Writes the contents of <path>, relative to the instance workspace,
    \\to stdout.
    \\
    \\  --offset N   start at byte N
    \\  --length N   stop after N bytes
    \\
    },
    .{ .name = "write", .group = .instances, .summary = "write stdin to a file in an instance", .usage = "write <name> <path> [--append | --home]", .body =
    \\Replaces <path>, relative to the instance workspace, with stdin.
    \\
    \\  --append   add to the end of <path> instead of replacing it
    \\  --home     <path> is in the agent home (a turn's $HOME) instead; only
    \\             an empty write (< /dev/null) is allowed: it frees space
    \\             in an agent instance over its storage limit
    \\
    \\An empty write is allowed while the instance is over its storage
    \\limit: it is how space comes back.
    \\
    \\Example:
    \\  echo 'hello' | pelican write review-agent notes.txt
    \\  pelican write review-agent --home .cache/big.log < /dev/null
    \\
    },
    .{ .name = "emit", .group = .instances, .summary = "deliver an event", .usage = "emit <topic> [<json>|@<file>]", .body =
    \\Publishes an event on <topic>. Matching [actions] in pelican.toml fire
    \\and clients waiting in `await` on <topic> wake up. The daemon records
    \\the event's source itself (uid:<n> of the caller).
    \\
    \\Example:
    \\  pelican emit review.failed '{"pr": 42}'
    \\
    },
    .{ .name = "await", .group = .instances, .summary = "wait for an event", .usage = "await <topic> [--timeout DURATION] [--count N] [--until EVENT] [--json]", .body =
    \\Blocks until an event on <topic> arrives (a trailing `*` matches a
    \\prefix, e.g. `review.*`), then prints it as a JSON line. Exits 124
    \\on timeout.
    \\
    \\  --timeout DURATION   give up after this long, e.g. 30s, 5m
    \\  --count N            wait for N events (default 1)
    \\  --until result       (EVENT is `result`; <topic> is then an agent
    \\                       instance's name) follow its running
    \\                       or queued turn to the end (agent output as
    \\                       `pelican turn` prints it, or JSON lines with
    \\                       --json); exit 0 if the turn succeeded, 1 if not.
    \\                       A turn that already ended: its last result
    \\                       (exit 0/1); none known: exit 3; --timeout
    \\                       before the result: exit 124
    \\  --json               JSON lines (already the output form)
    \\
    \\Example:
    \\  pelican await review.done --timeout 10m
    \\  pelican await --until result helper
    \\
    },
    .{ .name = "checkpoint", .group = .instances, .summary = "snapshot an instance's writable state", .usage = "checkpoint <name> [<checkpoint>] | checkpoint create <name> [<checkpoint>] | checkpoint list <name> [--json] | checkpoint rm <name> <checkpoint> | checkpoint export|import <name> <checkpoint>", .body =
    \\Copies the instance's writable state (overlay upper, workspace, agent
    \\home with the CLI session) into a named checkpoint (default c1, c2,
    \\...), reflinked where the filesystem allows. Only between turns; a
    \\running program is frozen for the copy. The instance's live usage plus
    \\its checkpoints must fit instance.storage_max, and everything must fit
    \\host.storage. `destroy` removes an instance's checkpoints.
    \\
    \\  create <name> [<ck>]    the explicit create form (an instance named
    \\                          list, ls, rm or create needs it)
    \\  list|ls <name>          the instance's checkpoints
    \\  rm <name> <checkpoint>  remove one
    \\  export <name> <ck>      copy it to the [storage] backend, as
    \\                          instances/<name>/checkpoints/<ck>.tar.zst
    \\  import <name> <ck>      fetch that archive back as checkpoint <ck>
    \\  --json                  JSON output
    \\
    \\Example:
    \\  pelican checkpoint helper before-refactor
    \\  pelican restore helper before-refactor
    \\
    },
    .{ .name = "restore", .group = .instances, .summary = "roll an instance back to a checkpoint", .usage = "restore <name> <checkpoint>", .body =
    \\Stops the instance (a running turn is killed), replaces its upper,
    \\workspace and agent home with the checkpoint's, and resumes it if it
    \\was running. An agent's next turn resumes the checkpointed session.
    \\
    },
    .{ .name = "fork", .group = .instances, .summary = "new instance from a checkpoint or the current state", .usage = "fork <name> <new> [--from CHECKPOINT]", .body =
    \\Creates instance <new> (yours) with a copy of <name>'s state: its
    \\current state, or checkpoint CHECKPOINT. The new instance gets its own
    \\uid, its own gateway token, and its own CLI session: its first turn
    \\forks the copied session (claude --fork-session, codex exec fork).
    \\Agent and workspace-only instances can be forked.
    \\
    \\  --from CHECKPOINT   fork that checkpoint instead of the current state
    \\
    },
    .{ .name = "hibernate", .group = .instances, .summary = "release an instance's compute", .usage = "hibernate <name>", .body =
    \\Checkpoints the instance and frees its memory. In v0.1 this is
    \\eviction: the processes stop and `resume` starts them from the
    \\checkpoint.
    \\
    },
    .{ .name = "resume", .group = .instances, .summary = "restore a hibernated instance", .usage = "resume <name>" },
    .{ .name = "destroy", .group = .instances, .summary = "remove an instance and its workspace", .usage = "destroy <name>" },
    .{ .name = "list", .group = .instances, .summary = "list instances and their states", .usage = "list [--json]" },
    .{ .name = "status", .group = .instances, .summary = "show daemon or instance status", .usage = "status [<name>] [--json]", .body =
    \\Without <name>: daemon status, budget use and isolation rung.
    \\With <name>: state, image, memory and last activity of one instance.
    \\
    },
    .{ .name = "top", .group = .daemon, .summary = "live view of the host and its instances", .usage = "top [--once] [--json] [--sort KEY] [--filter EXPR] [--interval 1s]", .body =
    \\Refreshes every second over the daemon socket (raw ANSI, works over
    \\plain ssh). Header: pool memory and headroom, swap, PSI, live turns /
    \\K, queue depth and wait p50/p95, storage, gateway req/s and tokens.
    \\Keys: q quit, s sort (S back), f filter, F clear filter, space refresh.
    \\KEY: instance owner kind state mem cpu storage tokens last.
    \\EXPR: state=turn, owner=1000, kind=codex (or just turn, 1000, codex).
    \\Not a terminal, or --once: one plain snapshot; --json: the raw answer.
    \\A non-admin sees only their own instances.
    \\
    },
    .{ .name = "metrics", .group = .daemon, .summary = "print Prometheus metrics", .usage = "metrics [--per-instance] [--json]", .body =
    \\The same text the optional [metrics] listen endpoint serves.
    \\--per-instance adds instance/owner labelled series ([metrics]
    \\per_instance turns them on for the endpoint too).
    \\
    },
    // Daemon.
    .{ .name = "daemon", .group = .daemon, .summary = "run the runtime daemon", .usage = "daemon [--foreground] [--config-dir DIR] [--data-dir DIR] [--run-dir DIR] [--cgroup-root PATH] | daemon stop", .body =
    \\Starts the daemon that owns the cgroup tree, the instances and the
    \\socket. Normally started by systemd (pelican.service, or the user
    \\unit pelican-user.service when rootless).
    \\
    \\  -f, --foreground    stay attached to the terminal; without it the
    \\                      daemon forks, waits for its socket, and returns
    \\  --config-dir DIR    read pelican.toml from DIR
    \\  --data-dir DIR      instances, images and the journal
    \\  --run-dir DIR       socket and pid file
    \\  --cgroup-root PATH  root only: cgroup base (default /sys/fs/cgroup/pelican)
    \\  stop                ask the running daemon to stop
    \\
    \\Paths:
    \\  root      /etc/pelican, /var/lib/pelican, /run/pelican/pelican.sock
    \\  rootless  $XDG_CONFIG_HOME/pelican, $XDG_DATA_HOME/pelican,
    \\            $XDG_RUNTIME_DIR/pelican/pelican.sock
    \\
    },
    // Config.
    .{ .name = "config get", .group = .config, .summary = "print a setting", .usage = "config get [--config PATH] [<key>]", .body =
    \\Prints the value of a dotted key from pelican.toml, or the whole
    \\effective configuration without <key>.
    \\
    \\Example:
    \\  pelican config get host.memory
    \\
    },
    .{ .name = "config init", .group = .config, .summary = "write a commented default pelican.toml", .usage = "config init [--config PATH] [--force]", .body =
    \\Writes the built-in defaults, with comments, to pelican.toml.
    \\Refuses to overwrite an existing file unless --force is given.
    \\
    },
    .{ .name = "config set", .group = .config, .summary = "change settings and apply them", .usage = "config set [--config PATH] [--no-reload] <key>=<value>... | <key> <value>", .body =
    \\Sets every key given, checks the whole resulting config (so related
    \\keys can change together in any order), writes pelican.toml atomically
    \\keeping comments, then reloads a running daemon (see config reload).
    \\Nothing is written if the result is invalid. --no-reload only writes.
    \\Exits non-zero when a setting did not take effect live.
    \\Sizes take units: 512M, 1G, 6GiB.
    \\
    \\Examples:
    \\  pelican config set host.cpu=2.5 host.pids_max=20000
    \\  pelican config set host.memory=4GiB instance.memory_max=2GiB instance.memory_default=512MiB
    \\
    },
    .{ .name = "config reload", .group = .config, .summary = "apply pelican.toml to the running daemon", .usage = "config reload", .body =
    \\Loads pelican.toml into the running daemon (an invalid file is refused
    \\and the old config kept). Host cpu, pids and swap limits are written at
    \\once; host memory follows the governor. Prints "config reloaded" only
    \\when every setting is live; otherwise it lists each one and why, and
    \\exits 1 (a setting failed: a controller not enabled, a refused cap) or
    \\3 (pending: a memory shrink, instances on the old launch policy, a
    \\needed restart). `pelican status` and `doctor` show what is not live.
    \\
    },
    // Host.
    .{ .name = "image", .group = .host, .summary = "manage rootfs images", .usage = "image <create|extend|list|inspect|rm> [args] [--data-dir DIR]", .body =
    \\  image create minimal|host|agent [--name NAME]
    \\                       build a base image (alias: build, or build --base
    \\                       KIND); agent = busybox + bash + git + CA certs
    \\                       (+ ssh, rg) copied from the host, for
    \\                       claude/codex turns
    \\  image extend BASE --with SPEC... [--name NAME]
    \\                       add layers; SPEC: dir:/abs/path, host:<binary>,
    \\                       bind:/host/path:/dst, node, python, zig
    \\  image list                                 images, kind, size, layers
    \\  image inspect NAME                         manifest and resolved layers
    \\  image rm NAME                              refuses while in use
    \\
    },
    .{ .name = "doctor", .group = .host, .summary = "check this host and report the isolation rung", .usage = "doctor [--json] [--data-dir <dir>]", .body =
    \\Checks cgroup v2, delegation, user namespaces, Landlock and seccomp,
    \\and prints the isolation rung this host allows:
    \\
    \\  full         namespaces, private rootfs, Landlock, seccomp, cgroups
    \\  light        no private rootfs; Landlock pins the workspace files
    \\  limits_only  resource limits only: NOT a security boundary
    \\
    \\  --json   machine-readable report
    \\  --data-dir <dir>   check the data dir a daemon with that flag would
    \\           use (default: PELICAN_DATA_DIR, runtime.data_dir, then the
    \\           platform default; refused as the daemon refuses it)
    \\
    },
    .{ .name = "migrate", .group = .host, .summary = "report the data dir format and pending migrations; rewrite deprecated config keys", .usage = "migrate [--check | --dry-run | --prune] [--data-dir DIR] [--config-dir DIR]\n       migrate --config [--dry-run] [--config-dir DIR]", .body =
    \\The daemon migrates the data dir itself at start, before it opens
    \\anything (FORMAT names the format; see INSTALL "Upgrading"). It never
    \\rewrites your config file. This command reports, removes the backups a
    \\migration kept, or (--config) rewrites deprecated config keys on request.
    \\
    \\  --dry-run   (default) list every step and file the next start changes
    \\  --check     exit 0 when current, 3 when a migration is pending, 1 when
    \\              the daemon would refuse the dir (newer format, bad FORMAT)
    \\  --prune     remove <data dir>/migrate-backup now (the next start that
    \\              migrates nothing removes it anyway). Needs the daemon
    \\              stopped; refused while a migration step is pending
    \\  --config    rewrite pelican.toml: agents.turn_timeout -> limits.turn_timeout,
    \\              agents.claude / agents.codex = "..." -> [agents.<name>] command.
    \\              Prints the diff and the backup path (<file>.pelican-bak, beside
    \\              the file). With --dry-run only prints the diff. Takes the config
    \\              lock and replaces the file only while it still holds the bytes
    \\              it read; an editor that ignores the lock and saves in the few
    \\              microseconds before the rename is overwritten (the backup holds
    \\              what was migrated), so run it while nobody edits the file. Exits
    \\              non-zero if the file was replaced but the directory fsync failed
    \\              (the change may not be durable). The old keys keep working
    \\              until you run it; the daemon logs a deprecation warning.
    \\  --data-dir DIR, --config-dir DIR   as for `pelican daemon`
    \\
    },
    // Pecks (docs/PECKS.md).
    .{ .name = "run", .group = .instances, .summary = "run Claude Code on this repo, in its own peck", .usage = "run [\"prompt\"]" },
    .{ .name = "diff", .group = .instances, .summary = "show what Claude changed in this repo's peck", .usage = "diff" },
    .{ .name = "apply", .group = .instances, .summary = "bring the peck's work back as branch pelican/<peck>", .usage = "apply" },
    .{ .name = "allow", .group = .instances, .summary = "let this repo's peck reach one domain", .usage = "allow <domain>" },
    .{ .name = "rm", .group = .instances, .summary = "remove this repo's peck", .usage = "rm" },
    .{ .name = "login", .group = .host, .summary = "use a pelican server over ssh", .usage = "login <destination>" },
    .{ .name = "logout", .group = .host, .summary = "forget the saved server", .usage = "logout" },
    .{ .name = "client", .group = .host, .summary = "print the laptop script", .usage = "client" },
    .{ .name = "setup", .group = .host, .summary = "check this server and install the Claude key", .usage = "setup [--key-file PATH]" },
    .{ .name = "peck", .group = .host, .summary = "server verbs the laptop script calls", .usage = "peck open|put|get|list|rm|live|allow <id>", .hidden = true },
    // Info.
    .{ .name = "version", .group = .info, .summary = "print the version", .usage = "version [--verbose]", .body =
    \\  -v, --verbose   also print commit, target and build mode
    \\
    },
    .{ .name = "help", .group = .info, .summary = "show help for pelican or a command", .usage = "help [<command>]" },
};

const group_titles = [_]struct { Group, []const u8 }{
    .{ .instances, "Instances" },
    .{ .daemon, "Daemon" },
    .{ .config, "Configuration" },
    .{ .host, "Host" },
    .{ .info, "Info" },
};

/// Exact match on the command words, e.g. {"config", "get"}.
pub fn find(words: []const []const u8) ?*const Command {
    for (&commands) |*c| {
        if (wordsEql(c.name, words)) return c;
    }
    return null;
}

fn wordsEql(name: []const u8, words: []const []const u8) bool {
    var it = std.mem.tokenizeScalar(u8, name, ' ');
    var i: usize = 0;
    while (it.next()) |part| : (i += 1) {
        if (i >= words.len or !std.mem.eql(u8, part, words[i])) return false;
    }
    return i == words.len and i > 0;
}

/// True if `prefix` names a command group, e.g. "config".
pub fn isGroupPrefix(prefix: []const u8) bool {
    for (commands) |c| {
        if (c.name.len > prefix.len and std.mem.startsWith(u8, c.name, prefix) and c.name[prefix.len] == ' ')
            return true;
    }
    return false;
}

pub fn writeOverview(w: *std.Io.Writer, version: []const u8) !void {
    try w.print(
        \\pelican {s}: a minimal execution runtime for AI coding agents
        \\
        \\Usage: pelican <command> [args]
        \\
    , .{version});
    for (group_titles) |g| {
        try w.print("\n{s}:\n", .{g[1]});
        for (commands) |c| {
            if (c.group != g[0] or c.hidden) continue;
            try w.print("  {s}", .{c.name});
            try w.splatByteAll(' ', 16 -| c.name.len);
            try w.print("{s}\n", .{c.summary});
        }
    }
    try w.writeAll(
        \\
        \\Run 'pelican help <command>' or 'pelican <command> --help' for details.
        \\Config: /etc/pelican/pelican.toml (root) or ~/.config/pelican/pelican.toml.
        \\
    );
}

pub fn writeCommand(w: *std.Io.Writer, c: *const Command) !void {
    try w.print("Usage: pelican {s}\n\n{c}{s}\n", .{ c.usage, std.ascii.toUpper(c.summary[0]), c.summary[1..] });
    if (c.body.len > 0) try w.print("\n{s}", .{c.body});
}

const group_col = 30;

/// Help for every subcommand under `prefix` (e.g. "config").
pub fn writeGroup(w: *std.Io.Writer, prefix: []const u8) !void {
    try w.print("Usage: pelican {s} <subcommand>\n\n", .{prefix});
    for (commands) |c| {
        if (c.name.len <= prefix.len or !std.mem.startsWith(u8, c.name, prefix) or c.name[prefix.len] != ' ') continue;
        try w.print("  {s}", .{c.usage});
        // A long usage gets its summary on the next line, never glued on
        // ("[--force]write ...").
        if (c.usage.len + 2 > group_col) {
            try w.writeByte('\n');
            try w.splatByteAll(' ', group_col + 2);
        } else try w.splatByteAll(' ', group_col - c.usage.len);
        try w.print("{s}\n", .{c.summary});
    }
}

test "every command has usage starting with its name and a lowercase summary" {
    for (commands) |c| {
        try std.testing.expect(std.mem.startsWith(u8, c.usage, c.name));
        try std.testing.expect(c.summary.len > 0 and std.ascii.isLower(c.summary[0]));
        try std.testing.expect(c.summary[c.summary.len - 1] != '.');
        if (c.body.len > 0) try std.testing.expect(c.body[c.body.len - 1] == '\n');
        // Overview column is 16 wide.
        try std.testing.expect(c.name.len < 16);
    }
}

test "find matches whole words only" {
    try std.testing.expect(find(&.{"spawn"}) != null);
    try std.testing.expect(find(&.{ "config", "get" }) != null);
    try std.testing.expect(find(&.{"config"}) == null);
    try std.testing.expect(find(&.{ "spawn", "x" }) == null);
    try std.testing.expect(find(&.{}) == null);
    try std.testing.expect(isGroupPrefix("config"));
    try std.testing.expect(!isGroupPrefix("spawn"));
}

test "spawn help names the real recovery path for a taken name" {
    const c = find(&.{"spawn"}).?;
    try std.testing.expect(std.mem.indexOf(u8, c.body, "`destroy` it and `spawn` it again") != null);
    try std.testing.expect(std.mem.indexOf(u8, c.body, "until you spawn it again") == null);
}

test "group help keeps usage and summary apart" {
    var buf: [2048]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    try writeGroup(&w, "config");
    const o = w.buffered();
    try std.testing.expect(std.mem.indexOf(u8, o, "]write") == null);
    try std.testing.expect(std.mem.indexOf(u8, o, "[--force]\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, o, "]change") == null);
    try std.testing.expect(std.mem.indexOf(u8, o, "]print") == null);
}
