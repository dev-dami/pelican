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
};

pub const commands = [_]Command{
    // Instances.
    .{ .name = "spawn", .group = .instances, .summary = "create an isolated instance", .usage = "spawn <name> [--image NAME]", .body =
    \\Creates instance <name> in its own cgroup with a private writable
    \\workspace on top of a read-only image. Prints the instance id.
    \\
    \\  --image NAME   rootfs image to use (default: minimal)
    \\
    \\Example:
    \\  pelican spawn review-agent
    \\
    },
    .{ .name = "exec", .group = .instances, .summary = "run a command inside an instance", .usage = "exec <id> -- <command> [args...]", .body =
    \\Runs <command> in instance <id> and streams its output. The exit code
    \\of pelican is the exit code of the command.
    \\
    \\Example:
    \\  pelican exec review-agent -- make test
    \\
    },
    .{ .name = "read", .group = .instances, .summary = "print a file from an instance", .usage = "read <id> <path>", .body =
    \\Writes the contents of <path>, relative to the instance workspace,
    \\to stdout.
    \\
    },
    .{ .name = "write", .group = .instances, .summary = "write stdin to a file in an instance", .usage = "write <id> <path>", .body =
    \\Replaces <path>, relative to the instance workspace, with stdin.
    \\
    \\Example:
    \\  echo 'hello' | pelican write review-agent notes.txt
    \\
    },
    .{ .name = "emit", .group = .instances, .summary = "deliver an event", .usage = "emit <topic> [json]", .body =
    \\Publishes an event on <topic>. Matching [actions] in pelican.toml fire
    \\and instances waiting in `await` on <topic> wake up.
    \\
    \\Example:
    \\  pelican emit review.failed '{"pr": 42}'
    \\
    },
    .{ .name = "await", .group = .instances, .summary = "wait for an event", .usage = "await <id> <topic>", .body =
    \\Blocks until an event on <topic> arrives, then prints it as JSON.
    \\A waiting instance may be evicted and is resumed when the event comes.
    \\
    },
    .{ .name = "checkpoint", .group = .instances, .summary = "persist an instance's state", .usage = "checkpoint <id>" },
    .{ .name = "hibernate", .group = .instances, .summary = "release an instance's compute", .usage = "hibernate <id>", .body =
    \\Checkpoints the instance and frees its memory. In v0.1 this is
    \\eviction: the processes stop and `resume` starts them from the
    \\checkpoint.
    \\
    },
    .{ .name = "resume", .group = .instances, .summary = "restore a hibernated instance", .usage = "resume <id>" },
    .{ .name = "destroy", .group = .instances, .summary = "remove an instance and its workspace", .usage = "destroy <id>" },
    .{ .name = "list", .group = .instances, .summary = "list instances and their states", .usage = "list" },
    .{ .name = "status", .group = .instances, .summary = "show daemon or instance status", .usage = "status [<id>]", .body =
    \\Without <id>: daemon status, budget use and isolation rung.
    \\With <id>: state, memory and cpu of one instance.
    \\
    },
    // Daemon.
    .{ .name = "daemon", .group = .daemon, .summary = "run the runtime daemon", .usage = "daemon [--foreground] [--config-dir DIR] [--data-dir DIR] [--run-dir DIR] [--cgroup-root PATH] | daemon stop", .body =
    \\Starts the daemon that owns the cgroup tree, the instances and the
    \\socket. Normally started by systemd (pelican.service, or the user
    \\unit pelican-user.service when rootless).
    \\
    \\  --foreground     stay attached to the terminal (always true in v0.1)
    \\  --config-dir DIR read pelican.toml from DIR
    \\  --data-dir DIR   instances, images and the journal
    \\  --run-dir DIR    socket and pid file
    \\  --cgroup-root P  root only: cgroup base (default /sys/fs/cgroup/pelican)
    \\  stop             ask the running daemon to stop
    \\
    \\Paths:
    \\  root      /etc/pelican, /var/lib/pelican, /run/pelican/pelican.sock
    \\  rootless  $XDG_CONFIG_HOME/pelican, $XDG_DATA_HOME/pelican,
    \\            $XDG_RUNTIME_DIR/pelican/pelican.sock
    \\
    },
    // Config.
    .{ .name = "config get", .group = .config, .summary = "print a setting", .usage = "config get <key>", .body =
    \\Prints the value of a dotted key from pelican.toml.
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
    .{ .name = "config set", .group = .config, .summary = "change a setting in pelican.toml", .usage = "config set <key> <value>", .body =
    \\Edits pelican.toml on disk. Run `pelican config reload` to apply the
    \\change to a running daemon.
    \\
    \\Example:
    \\  pelican config set host.memory 6GiB
    \\
    },
    .{ .name = "config reload", .group = .config, .summary = "apply pelican.toml to the running daemon", .usage = "config reload" },
    // Host.
    .{ .name = "image", .group = .host, .summary = "manage rootfs images", .usage = "image <create|extend|list|rm> [args]", .body =
    \\  image create <name>               build the minimal base image
    \\  image extend <name> --with <tool> add a toolchain layer (node, python,
    \\                                    rust, zig)
    \\  image list                        list images
    \\  image rm <name>                   remove an image
    \\
    },
    .{ .name = "doctor", .group = .host, .summary = "check this host and report the isolation rung", .usage = "doctor", .body =
    \\Checks cgroup v2, delegation, user namespaces, Landlock and seccomp,
    \\and prints the isolation rung this host allows:
    \\
    \\  full         namespaces, private rootfs, Landlock, seccomp, cgroups
    \\  light        no private rootfs; Landlock pins the workspace
    \\  limits_only  resource limits only: NOT a security boundary
    \\
    },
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
            if (c.group != g[0]) continue;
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

/// Help for every subcommand under `prefix` (e.g. "config").
pub fn writeGroup(w: *std.Io.Writer, prefix: []const u8) !void {
    try w.print("Usage: pelican {s} <subcommand>\n\n", .{prefix});
    for (commands) |c| {
        if (c.name.len <= prefix.len or !std.mem.startsWith(u8, c.name, prefix) or c.name[prefix.len] != ' ') continue;
        try w.print("  {s}", .{c.usage});
        try w.splatByteAll(' ', 28 -| c.usage.len);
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
