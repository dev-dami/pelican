# Pelican Core: developer guide

Codename Project Sail. The binary, cgroup and socket are all named `pelican`.

## Build and test

Zig 0.16.0 exactly (`zig version`).

```sh
zig build                                   # debug binary: zig-out/bin/pelican
zig build test                              # all unit tests (one test binary)
zig build test -Dtest-filter=governor       # only tests whose name contains the filter
zig build -Dcommit=$(git rev-parse --short HEAD)   # stamp the commit into `pelican version -v`
zig build e2e                               # tests/e2e/t_*.sh against zig-out/bin/pelican
bash tests/e2e/run.sh [filter]              # same, by hand; honours $PELICAN
zig build -Doptimize=ReleaseSmall -Dtarget=x86_64-linux-musl   # static release, about 3 MiB
zig build -Doptimize=ReleaseSmall -Dtest-hooks=true              # release + fault-injection hooks
```

Fault-injection hooks (`PELICAN_TEST_CRASH_AT=spawn`, used by
`t_jf2turn_restart.sh`) are compiled in only with `-Dtest-hooks`, which
defaults to on for Debug builds and off for every release build.

Run all four before you hand work back. On a small shared host, build with
`zig build -j2` to cap memory.

Running a daemon by hand (never against the real `/sys/fs/cgroup/pelican`):

```sh
pelican daemon --foreground \
  --config-dir /tmp/p/etc --data-dir /tmp/p/data --run-dir /tmp/p/run \
  --cgroup-root /sys/fs/cgroup/pelican-test-me    # root only; cgroup tree goes here
PELICAN_RUN_DIR=/tmp/p/run pelican status        # client finds the socket via the run dir
```

`--foreground` stays attached and logs to stderr (without it the daemon forks
and logs to `<run dir>/pelican.log`). The dir flags override
`PELICAN_CONFIG_DIR`, `PELICAN_DATA_DIR`, `PELICAN_RUN_DIR`; without them
`PELICAN_CONFIG` (a dir or a `.toml` file) picks the config. Stop it with
SIGTERM (pid in `<run dir>/pelican.pid`). `tests/e2e/t_i1_lifecycle.sh` is a
full lifecycle example (`--rootless` re-runs it as a temp user `pti1<pid>`).

Daemon invariants (src/daemon): lifecycle topics (`<id>.*`, `*.completed`,
`*.failed`) are published by the daemon only; awaiters see only events about
instances they own (admins see all); actions run with the publisher's rights.
A program runs only where the daemon can stop all of it (instance cgroup, or
its own pid namespace). Governor plans apply evict -> decreases -> (only if
those succeeded) increases, admits, parent. A cgroup that cannot be removed
keeps its instance recorded so destroy can be retried. Per-instance memory
lives in an arena freed on destroy.

## Reference notes

The maintainers keep a Zig 0.16 std cheatsheet and the isolation recipe
(root and rootless, and the rung ladder `full | light | limits_only`) in
local, gitignored notes under `.bench/notes/`. They are not part of the
repository; the rung ladder itself is documented in
[INSTALL.md](INSTALL.md#isolation-rungs).

## Module map and ownership

Each directory is one module with one owner. A change stays inside the module it belongs to; the integrator files below join them.

| Dir | Owns | CLI it serves |
| --- | --- | --- |
| `src/platform/` | syscalls, mode detect (root/rootless), paths, host probe, isolation `Rung` | `doctor` |
| `src/config/` | `pelican.toml` schema (§2, §5), parse, get/set | `config get`, `config set` |
| `src/cgroup/` | cgroup v2 tree `pelican/{runtime,i-<id>}` (root: `/sys/fs/cgroup/pelican`, or `--cgroup-root DIR`), limits, PSI | |
| `src/isolation/` | namespaces, overlay rootfs, Landlock, seccomp, launch/enter; `backend.zig` the IsolationBackend seam (namespaces, `extbackend.zig` extension helpers) | |
| `src/instance/` | registry, metadata (<16 KiB), lifecycle states | |
| `src/store/` | journal, checkpoints, evict/purge | |
| `src/events/` | event loop, bounded queue, `Event` | |
| `src/actions/` | `[actions]` matching to run plans | |
| `src/governor/` | memory policy decisions | |
| `src/protocol/` | JSON-lines wire types, `version`, encode/decode | |
| `src/daemon/` | daemon wiring, socket server, request handling; `turn.zig`: agent turns | `daemon` |
| `src/client/` | socket client, argv to params | spawn exec turn read write emit await checkpoint hibernate resume destroy list status, `config reload` |
| `src/extensions/` | extension host (portable, declarative); `isolation.zig` resolves an `[isolation] backend` extension | |
| `src/images/` | rootfs layers | `image` |
| `src/egress/` | egress proxy and its destination policy, credential and secrets gateway, port and forward relays | `port` |
| `src/agents/` | per-turn argv/env/home files for Claude Code and Codex, bounded stdout parser (pure: no spawning) | `turn` (via src/daemon/turn.zig) |
| `src/cli/` | usage, version, flag parsing | `version`, `help` |

Integrator only: `build.zig`, `build.zig.zon`, `src/main.zig`, `src/ctx.zig`, `tests/e2e/run.sh`, this file.

## Seam rules

1. **Entry point:** each module's public interface is `src/<mod>/root.zig`. Other modules import only that file: `@import("../config/root.zig")`. Never reach into another module's inner files.
2. **New files:** add them inside your own dir and import them from your `root.zig`. You never need to touch `build.zig` or `main.zig`: the whole tree is one Zig module rooted at `src/main.zig`.
3. **Tests:** every `root.zig` ends with `test { std.testing.refAllDecls(@This()); }`. Tests in your inner files run only if `root.zig` references the file: `pub const x = @import("x.zig");` or `test { _ = @import("x.zig"); }`.
4. **Commands:** a routed command has the signature `ctx.CmdFn`: `fn (*Ctx, args) anyerror!u8`. `args` excludes the command words. Return the exit code. While unbuilt, return `error.NotImplemented`: main prints `pelican: <cmd>: not implemented` and exits 2. Any other error prints its name and exits 1.
5. **Signatures are the contract.** Fill bodies freely. Adding a pub decl is fine. Changing or removing an existing pub signature needs the integrator, because other workers code against it.
6. **Stubs:** stub bodies `_ = param;` each parameter (Zig rejects unused parameters) and return `error.NotImplemented`.
7. **Layering:** platform, config and protocol import nothing above them. daemon is the only module that wires everything together. client talks to daemon only through protocol.
8. **Paths:** never hardcode `/var/lib/pelican` and the like. Use `platform.resolvePaths(arena, platform.detectMode(), ctx.env)`. Root: `/etc/pelican`, `/var/lib/pelican`, `/run/pelican`. Rootless: `$XDG_CONFIG_HOME/pelican`, `$XDG_DATA_HOME/pelican`, `$XDG_RUNTIME_DIR/pelican`, with fallbacks. Socket: `<run dir>/pelican.sock`.
9. **Isolation rung:** `platform.probe` finds the highest `Rung` the host allows (`full`, `light`, `limits_only`), and `doctor` reports it. `isolation.Spec.rung` chooses the recipe. Say plainly that `limits_only` is not a security boundary.
10. **e2e:** add `tests/e2e/t_<name>.sh`. It runs with `$PELICAN` set and a temp `HOME` and `XDG_RUNTIME_DIR`, and it passes when it exits 0.

## Zig 0.16 gotchas hit here

- `pub fn main(init: std.process.Init)`: use `init.gpa`, `init.arena`, `init.io`, `init.environ_map` and `init.minimal.args.toSlice(arena)`. `main` can return `u8` for the exit code.
- All I/O takes a `std.Io`. For stdout: `var w: std.Io.File.Writer = .init(.stdout(), io, &buf);`, then write to `&w.interface` and **flush it**. `std.io.getStdOut` and `std.fs.cwd` are gone (use `std.Io.Dir.cwd()`).
- In tests, use `std.testing.io` and `std.Io.Writer.fixed(&buf)`, and read the output with `w.buffered()`.
- `std.process.Environ.Map.get(key)` gives env lookups. In tests, use `Map.init(alloc)` and `put`.
- `build.zig.zon` rejects a made-up `.fingerprint`. Use the value `zig build` suggests.
- `addExecutable`/`addTest` take `.root_module = b.createModule(...)`. Pass the same module to both so the tests see the whole tree.
- `resume` and `await` are keywords. Write enum tags as `.@"resume"`. `.await` is accepted as a field name.
- `ArrayList` is unmanaged: `.empty`, and pass the allocator to each call.
