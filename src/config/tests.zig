//! Schema-level tests for config/root.zig: mapping, units, validation,
//! warnings, get/set, diff, template, file I/O.
const std = @import("std");
const c = @import("root.zig");
const t = std.testing;

test "a2-turn: [agents] with an [agents.creds] table or dotted keys; dump round-trips" {
    var f = Fx.init();
    defer f.deinit();
    const cfg = try f.ok("[agents]\nclaude = \"/opt/claude\"\nturn_timeout = \"90s\"\n[agents.creds]\nclaude_api_key_file = \"/etc/pelican/claude.key\"\n");
    // d5-migrate r2: the deprecated spellings load, with a warning that
    // names the new key (the file itself is never rewritten by the daemon).
    try t.expectEqual(@as(usize, 2), f.d.warnings.len);
    try t.expect(std.mem.indexOf(u8, f.d.warnings[0], "agents.claude is deprecated, use [agents.claude] command") != null);
    try t.expect(std.mem.indexOf(u8, f.d.warnings[1], "agents.turn_timeout is deprecated, use limits.turn_timeout") != null);
    try t.expectEqualStrings("/opt/claude", cfg.agents.claude);
    try t.expectEqual(@as(u64, 90_000), cfg.agents.turn_timeout_ms);
    try t.expectEqualStrings("/etc/pelican/claude.key", cfg.agents.@"creds.claude_api_key_file");
    // jf2-author r1: relative key paths are refused (daemon and doctor
    // would resolve them against different working directories).
    try f.bad("[agents]\ncreds.openai_api_key_file = \"keys/k\"\n", 2, "must be an absolute path");
    const dotted = try f.ok("[agents]\ncreds.openai_api_key_file = \"/k\"\n");
    try t.expectEqualStrings("/k", dotted.agents.@"creds.openai_api_key_file");
    var aw: std.Io.Writer.Allocating = .init(f.a());
    try c.writeToml(&cfg, &aw.writer);
    const again = try f.ok(aw.written());
    try t.expect(!c.diff(&cfg, &again).any());
}

test "dx-harness: [agents.<name>] adapter tables, built-in command alias, validation" {
    var f = Fx.init();
    defer f.deinit();
    const cfg = try f.ok(
        \\[agents]
        \\turn_timeout = "90s"
        \\[agents.creds]
        \\claude_api_key_file = "/k"
        \\[agents.claude]
        \\command = "/opt/claude"
        \\[agents.aider]
        \\command = "/opt/aider/bin/aider"
        \\args = ["--yes-always", "--message-file", "{prompt_file}"]
        \\resume_args = ["--restore-chat-history", "--message-file", "{prompt_file}"]
        \\env = ["AIDER_ANALYTICS=false"]
        \\protocol = "text"
        \\prompt = "file"
        \\session_id = "none"
        \\result = "exit-code"
        \\max_line = "64KiB"
        \\[agents.pytest]
        \\command = "python3"
        \\args = ["-m", "pytest", "-q", "{prompt}"]
        \\protocol = "text"
        \\result = "exit-code"
        \\
    );
    try t.expectEqual(@as(usize, 1), f.d.warnings.len); // agents.turn_timeout
    // [agents.claude] command is the v0.2 path key; no adapter entry.
    try t.expectEqualStrings("/opt/claude", cfg.agents.claude);
    try t.expectEqualStrings("/k", cfg.agents.@"creds.claude_api_key_file");
    try t.expectEqual(@as(usize, 2), cfg.agent_adapters.len);
    const ai = cfg.agent_adapters[0];
    try t.expectEqualStrings("aider", ai.name);
    try t.expectEqualStrings("{prompt_file}", ai.args[2]);
    try t.expectEqualStrings("text", ai.protocol);
    try t.expectEqual(@as(u64, 64 * 1024), ai.max_line);
    try t.expectEqualStrings("pelican-jsonl", (try f.ok("[agents.x]\ncommand = \"/x\"\n")).agent_adapters[0].protocol);
    // Dump round-trips.
    var aw: std.Io.Writer.Allocating = .init(f.a());
    try c.writeToml(&cfg, &aw.writer);
    const again = try f.ok(aw.written());
    try t.expect(!c.diff(&cfg, &again).any());
    // The legacy scalar still works alone.
    try t.expectEqualStrings("/c", (try f.ok("[agents]\ncodex = \"/c\"\n")).agents.codex);
    try f.bad("[agents.claude]\ncommand = \"/c\"\nargs = [\"x\"]\n", 3, "takes only 'command'");
    try f.bad("[agents.x]\ncommand = \"/x\"\nprotocol = \"text\"\n", 0, "result = \"exit-code\"");
    try f.bad("[agents.x]\ncommand = \"/x\"\nprotocol = \"claude-stream-json\"\n", 3, "built-in claude/codex parser");
    try f.bad("[agents.x]\ncommand = \"/x\"\nprotocol = \"pelican_jsonl\"\n", 3, "protocol must be");
    try f.bad("[agents.x]\ncommand = \"/x\"\nargs = [\"{prompt_file}\"]\n", 3, "'{prompt_file}' is not a placeholder");
    try f.bad("[agents.x]\ncommand = \"/x\"\nargs = [\"{shell}\"]\n", 3, "'{shell}'");
    try f.bad("[agents.x]\ncommand = \"/x\"\nenv = [\"1A=b\"]\n", 3, "NAME=value");
    try f.bad("[agents.x]\ncommand = \"bin/x\"\n", 2, "absolute path or a bare program name");
    try f.bad("[agents.x]\nargs = [\"a\"]\n", 0, "needs command");
    try f.bad("[agents.Bad]\ncommand = \"/x\"\n", 0, "adapter name");
    try f.bad("[agents.x]\ncommand = \"/x\"\nsession = \"persistent\"\n", 0, "prompt = \"stdin\"");
    try f.bad("[agents.x]\ncommand = \"/x\"\nprovider = \"openai\"\n", 3, "serve the claude / codex adapters only");
}

test "dx-secrets: [providers.*] and [secrets.*] tables, presets, validation" {
    var f = Fx.init();
    defer f.deinit();
    const good =
        \\[projects.web]
        \\owners = ["1000", "alice"]
        \\[secrets.k]
        \\file = "/etc/k"
        \\grant = ["project:web"]
        \\[providers.or]
        \\preset = "openrouter"
        \\secret = "k"
        \\instance_requests_per_day = 2
        \\models = ["a/b"]
        \\[agents.x]
        \\command = "/x"
        \\provider = "or"
        \\key_env = "K"
        \\base_url_env = "B"
        \\
    ;
    const cf = try f.ok(good);
    try t.expectEqual(@as(usize, 1), cf.providers.len);
    try t.expectEqualStrings("openrouter", cf.providers[0].preset);
    try t.expectEqual(@as(u64, 2), cf.providers[0].instance_requests_per_day);
    try t.expectEqualStrings("project:web", cf.secrets[0].grant[0]);
    try f.bad("[providers.p]\nupstream = \"https://h\"\n", 0, "needs secret");
    try f.bad("[secrets.s]\nfile = \"/x\"\n", 0, "needs grant");
    try f.bad("[secrets.s]\nfile = \"/x\"\nfrom_env = \"V\"\ngrant = [\"*\"]\n", 2, "exactly one of file");
    try f.bad("[secrets.s]\nkind = \"env\"\nfile = \"/x\"\ngrant = [\"*\"]\n", 2, "never placed inside");
    try f.bad("[secrets.s]\nkind = \"git-token\"\nfile = \"/x\"\ngrant = [\"*\"]\n", 0, "needs 1 to 16 hosts");
    try f.bad("[secrets.s]\nfile = \"/x\"\ngrant = [\"team:x\"]\n", 3, "grant entry");
    try f.bad("[providers.l]\npreset = \"local\"\nupstream = \"http://ollama.lan:1/v1\"\n", 3, "IP address you write down");
    _ = try f.ok("[providers.l]\npreset = \"local\"\nupstream = \"http://10.0.0.5:11434/v1\"\n");
    try f.bad("[providers.p]\npreset = \"nope\"\n", 2, "preset must be");
    try f.bad("[providers.anthropic]\nupstream = \"https://h\"\n", 2, "built-in provider takes only");
    _ = try f.ok("[providers.anthropic]\ninstance_tokens_per_day = 5\ngrant = [\"owner:1000\"]\n");
    try f.bad("[secrets.k]\nfile = \"/k\"\ngrant = [\"*\"]\n[providers.p]\nupstream = \"https://h\"\nsecret = \"k\"\nheaders = [\"Authorization: x\"]\n", 7, "Name: value");
    try f.bad("[agents.x]\ncommand = \"/x\"\nprovider = \"nope\"\n", 3, "is not configured");
    // r1: projects are declared; instance: takes the unique id; agent: only narrows.
    try t.expectEqualStrings("alice", cf.projects[0].owners[1]);
    try f.bad("[secrets.s]\nfile = \"/x\"\ngrant = [\"project:web\"]\n", 3, "grant entry");
    try f.bad("[secrets.s]\nfile = \"/x\"\ngrant = [\"instance:web-1\"]\n", 3, "16-hex id");
    _ = try f.ok("[secrets.s]\nfile = \"/x\"\ngrant = [\"instance:0123456789abcdef\"]\n");
    try f.bad("[secrets.s]\nfile = \"/x\"\ngrant = [\"agent:aider\"]\n", 3, "agent: alone");
    _ = try f.ok("[secrets.s]\nfile = \"/x\"\ngrant = [\"agent:aider\", \"owner:1000\"]\n");
    try f.bad("[projects.web]\nowners = []\n", 2, "needs 1 to 64 owners");
    try f.bad("[projects.web]\nowners = [\"Bad Name\"]\n", 2, "not a uid or a user name");
    // usage = "none" cannot carry a token budget.
    try f.bad("[providers.l]\npreset = \"local\"\nupstream = \"http://10.0.0.5:1/v1\"\nusage = \"none\"\nbudget_tokens_per_day = 5\n", 4, "token budget cannot be enforced");
    _ = try f.ok("[providers.l]\npreset = \"local\"\nupstream = \"http://10.0.0.5:1/v1\"\nusage = \"none\"\nbudget_requests_per_day = 5\n");
    // codex auth.json mode: OpenAI controls cannot hold.
    try f.bad("[agents]\ncreds.codex_auth_json_file = \"/a\"\n[providers.openai]\nmodels = [\"gpt-5\"]\n", 0, "switch to the gateway key mode");
    _ = try f.ok("[agents]\ncreds.codex_auth_json_file = \"/a\"\ncreds.openai_api_key_file = \"/k\"\n[providers.openai]\nmodels = [\"gpt-5\"]\n");
}

const GiB: u64 = 1 << 30;
const MiB: u64 = 1 << 20;

const Fx = struct {
    arena: std.heap.ArenaAllocator,
    d: c.Diag = .{},
    fn init() Fx {
        return .{ .arena = std.heap.ArenaAllocator.init(t.allocator) };
    }
    fn deinit(f: *Fx) void {
        f.arena.deinit();
    }
    fn a(f: *Fx) std.mem.Allocator {
        return f.arena.allocator();
    }
    fn ok(f: *Fx, text: []const u8) !c.Config {
        return c.parseDiag(f.a(), text, &f.d) catch |e| {
            std.debug.print("unexpected {d}:{d}: {s}\n", .{ f.d.line, f.d.col, f.d.msg });
            return e;
        };
    }
    fn bad(f: *Fx, text: []const u8, line: u32, needle: []const u8) !void {
        try t.expectError(error.InvalidConfig, c.parseDiag(f.a(), text, &f.d));
        if (f.d.line != line or std.mem.indexOf(u8, f.d.msg, needle) == null) {
            std.debug.print("want line {d} '{s}', got {d}:{d} '{s}'\n", .{ line, needle, f.d.line, f.d.col, f.d.msg });
            return error.TestUnexpectedResult;
        }
    }
};

const arch_example =
    \\[host]
    \\memory = "6GiB"
    \\cpu = 3.0
    \\storage = "60GiB"
    \\swap = "2GiB"
    \\network_bandwidth = "100Mbps"
    \\
    \\[runtime]
    \\max_instances = 1000
    \\max_active_instances = 64
    \\max_pending_events = 100000
    \\data_dir = "/var/lib/sail"
    \\
    \\[instance]
    \\memory_default = "1GiB"
    \\memory_min = "32MiB"
    \\memory_max = "4GiB"
    \\memory_elastic = true
    \\cpu_weight = 100
    \\storage_max = "5GiB"
    \\
    \\[scheduler]
    \\policy = "fair-share"
    \\memory_high_watermark = 0.85
    \\memory_low_watermark = 0.65
    \\preemption = true
    \\
    \\[hibernation]
    \\enabled = true
    \\idle_timeout = "15s"
    \\hibernate_on_await = true
    \\compression = "lz4"
    \\lazy_restore = true
    \\
    \\[security]
    \\network = "deny"
    \\privileged = false
    \\
    \\[actions.review]
    \\on = "github.pull_request.opened"
    \\instance = "review-agent"
    \\command = ["agent", "review"]
    \\hibernate_after = true
    \\
    \\[actions.fix]
    \\on = "review.failed"
    \\instance = "coding-agent"
    \\command = ["agent", "fix"]
    \\memory_max = "3GiB"
    \\cpu_weight = 200
    \\
    \\[actions.test]
    \\on = "coding.completed"
    \\instance = "test-agent"
    \\command = ["make", "test"]
    \\
;

test "defaults match ARCHITECTURE.md §2" {
    const d: c.Config = .{};
    try t.expectEqual(6 * GiB, d.host.memory);
    try t.expectEqual(@as(u32, 1000), d.runtime.max_instances);
    try t.expectEqual(c.Network.deny, d.security.network);
    try t.expectEqual(@as(usize, 0), d.actions.len);
}

test "every §2 and §5 key parses" {
    var f = Fx.init();
    defer f.deinit();
    const cfg = try f.ok(arch_example);
    try t.expectEqual(@as(usize, 0), f.d.warnings.len);
    try t.expectEqual(6 * GiB, cfg.host.memory);
    try t.expectEqual(@as(u64, 100_000_000), cfg.host.network_bandwidth);
    try t.expectEqualStrings("/var/lib/sail", cfg.runtime.data_dir);
    try t.expectEqual(32 * MiB, cfg.instance.memory_min);
    try t.expectEqual(@as(u64, 15_000), cfg.hibernation.idle_timeout_ms);
    try t.expectEqual(c.Compression.lz4, cfg.hibernation.compression);
    try t.expectEqual(@as(usize, 3), cfg.actions.len);
    try t.expectEqualStrings("review", cfg.actions[0].name);
    try t.expect(cfg.actions[0].hibernate_after);
    try t.expectEqual(@as(?u64, null), cfg.actions[0].memory_max);
    try t.expectEqual(@as(?u64, 3 * GiB), cfg.actions[1].memory_max);
    try t.expectEqual(@as(?u32, 200), cfg.actions[1].cpu_weight);
    try t.expectEqualStrings("test", cfg.actions[2].command[1]);
    // Same values as the defaults apart from data_dir and actions.
    var want: c.Config = .{};
    want.runtime.data_dir = "/var/lib/sail";
    want.scheduler.preemption = true; // the §2 example predates the default change
    want.hibernation.idle_timeout_ms = 15_000; // so does its idle_timeout (default now 5m)
    want.actions = cfg.actions;
    try t.expect(!c.diff(&want, &cfg).any());
}

test "keys requested by other modules: defaults, parse, validation, dump" {
    var f = Fx.init();
    defer f.deinit();
    const d: c.Config = .{};
    try t.expect(!d.security.allow_host_exec);
    try t.expectEqualStrings("pelican-sandbox", d.security.sandbox_user);
    try t.expectEqual(@as(?[]const u8, null), d.security.socket_group);
    try t.expect(!d.scheduler.preemption);
    try t.expectEqual(c.HardLimitMode.overcommit, d.scheduler.hard_limit_mode);
    try t.expectEqual(@as(u64, 10_000), d.scheduler.cooldown_ms);
    try t.expectEqual(@as(f64, 0.10), d.scheduler.lend_reserve);
    try t.expectEqual(@as(u64, 60_000), d.scheduler.backfill_window_ms);
    try t.expectEqual(@as(u64, 180_000), d.scheduler.head_timeout_ms);
    try t.expectEqual(@as(u64, 30_000), d.scheduler.resume_backoff_ms);
    try t.expectEqual(@as(u32, 3), d.scheduler.calm_ticks);
    try t.expect(!d.hibernation.suspend_enabled);

    const text =
        \\[scheduler]
        \\hard_limit_mode = "strict"
        \\cooldown = "5s"
        \\lend_reserve = 0
        \\backfill_window = "30s"
        \\head_timeout = "0s"
        \\resume_backoff = "1m"
        \\calm_ticks = 5
        \\[hibernation]
        \\suspend_enabled = true
        \\[security]
        \\allow_host_exec = true
        \\sandbox_user = "agents"
        \\socket_group = "pelican"
        \\[actions.a]
        \\on = "e"
        \\instance = "i"
        \\command = ["x", "${event.payload.v}"]
        \\allow_unsafe_operands = true
        \\
    ;
    const cfg = try f.ok(text);
    try t.expectEqual(@as(usize, 0), f.d.warnings.len);
    try t.expectEqual(c.HardLimitMode.strict, cfg.scheduler.hard_limit_mode);
    try t.expectEqual(@as(u64, 5_000), cfg.scheduler.cooldown_ms);
    try t.expectEqual(@as(f64, 0), cfg.scheduler.lend_reserve);
    try t.expectEqual(@as(u64, 0), cfg.scheduler.head_timeout_ms);
    try t.expectEqual(@as(u64, 60_000), cfg.scheduler.resume_backoff_ms);
    try t.expectEqual(@as(u32, 5), cfg.scheduler.calm_ticks);
    try t.expect(cfg.hibernation.suspend_enabled);
    try t.expect(cfg.security.allow_host_exec);
    try t.expectEqualStrings("agents", cfg.security.sandbox_user);
    try t.expectEqualStrings("pelican", cfg.security.socket_group.?);
    try t.expect(cfg.actions[0].allow_unsafe_operands);

    // Dump: a null socket_group is left out; a set one round-trips.
    var aw: std.Io.Writer.Allocating = .init(f.a());
    try c.writeToml(&d, &aw.writer);
    try t.expect(std.mem.indexOf(u8, aw.written(), "socket_group") == null);
    try t.expect(std.mem.indexOf(u8, aw.written(), "head_timeout = \"3m\"\n") != null);
    const again = try f.ok(aw.written());
    try t.expect(!c.diff(&d, &again).any());
    var aw2: std.Io.Writer.Allocating = .init(f.a());
    try c.writeToml(&cfg, &aw2.writer);
    try t.expect(!c.diff(&cfg, &(try f.ok(aw2.written()))).any());

    // config set adds a socket group to a file without one.
    const set = try c.setText(f.a(), "[security]\nnetwork = \"deny\"\n", "security.socket_group", "pelican", &f.d);
    try t.expectEqualStrings("pelican", (try f.ok(set)).security.socket_group.?);

    try f.bad("[scheduler]\nlend_reserve = 1.0\n", 2, "scheduler.lend_reserve must be in [0, 1)");
    try f.bad("[scheduler]\nlend_reserve = -0.1\n", 2, "lend_reserve");
    try f.bad("[scheduler]\nhead_timeout = \"30s\"\n", 2, "must be 0 (never) or at least scheduler.backfill_window");
    try f.bad("[scheduler]\ncalm_ticks = 0\n", 2, "calm_ticks must be at least 1");
    try f.bad("[scheduler]\nhard_limit_mode = \"lenient\"\n", 2, "one of: \"overcommit\" \"strict\"");
    try f.bad("[security]\nsandbox_user = \"\"\n", 2, "security.sandbox_user must be a user name");
    try f.bad("[security]\nuid_range = \"100000\"\n", 2, "security.uid_range must be");
    try f.bad("[security]\nuid_range = \"10:65536\"\n", 2, "security.uid_range must be");
    try f.bad("[security]\nuid_range = \"100000:1\"\n", 2, "security.uid_range must be");
    try f.bad("[security]\nuid_range = \"4294967000:1000\"\n", 2, "security.uid_range must be");
    try f.bad("[agents.gateway]\nextra_paths = [\"POST /anthropic/v1/../x\"]\n", 2, "agents.gateway.extra_paths");
    try f.bad("[agents.gateway]\nextra_paths = [\"post /openai/v1/files\"]\n", 2, "upper-case method");
    _ = try f.ok("[agents.gateway]\nextra_paths = [\"POST /anthropic/v1/messages/batches\", \"GET /openai/v1/files\"]\n");
    try t.expectEqual(@as(u64, 8 << 20), (try f.ok("")).agents.@"gateway.max_request_body");
    try t.expectEqual(@as(u64, 32 << 20), (try f.ok("[agents.gateway]\nmax_request_body = \"32MiB\"\n")).agents.@"gateway.max_request_body");
    try f.bad("[agents.gateway]\nmax_request_body = \"1KiB\"\n", 2, "between 64KiB and 32MiB");
    try f.bad("[agents.gateway]\nmax_request_body = \"33MiB\"\n", 2, "between 64KiB and 32MiB");
    try t.expectEqualStrings("100000:65536", (try f.ok("[security]\nuid_range = \"100000:65536\"\n")).security.uid_range);
    try f.bad("[security]\nsandbox_user = \"Root!\"\n", 2, "sandbox_user");
    try f.bad("[security]\nsocket_group = \"\"\n", 2, "leave the key out");
    try f.bad("[security]\nsocket_group = \"-x\"\n", 2, "security.socket_group must be a group name");
}

test "template equals the built-in defaults" {
    var f = Fx.init();
    defer f.deinit();
    const cfg = try f.ok(c.default_template);
    try t.expectEqual(@as(usize, 0), f.d.warnings.len);
    try t.expect(!c.diff(&.{}, &cfg).any());
}

test "dump round-trips" {
    var f = Fx.init();
    defer f.deinit();
    const cfg = try f.ok(arch_example);
    var aw: std.Io.Writer.Allocating = .init(f.a());
    try c.writeToml(&cfg, &aw.writer);
    const again = try f.ok(aw.written());
    try t.expect(!c.diff(&cfg, &again).any());
}

test "unknown keys warn, do not fail" {
    var f = Fx.init();
    defer f.deinit();
    const cfg = try f.ok("[host]\nmemroy = \"1GiB\"\n[bogus]\nx = 1\n[actions.a]\non = \"e\"\ninstance = \"i\"\ncommand = [\"x\"]\nextra = true\n");
    try t.expectEqual(6 * GiB, cfg.host.memory);
    try t.expectEqual(@as(usize, 3), f.d.warnings.len);
    try t.expect(std.mem.indexOf(u8, f.d.warnings[0], "2:1: unknown key 'host.memroy'") != null);
    try t.expect(std.mem.indexOf(u8, f.d.warnings[2], "actions.a.extra") != null);
}

test "type errors carry the key position" {
    var f = Fx.init();
    defer f.deinit();
    try f.bad("[host]\ncpu = 2\nmemory = \"6XB\"\n", 3, "host.memory: expected a size");
    try f.bad("[host]\nmemory = true\n", 2, "expected a size");
    try f.bad("[hibernation]\nidle_timeout = 15\n", 2, "duration");
    try f.bad("[hibernation]\nidle_timeout = \"5us\"\n", 2, "whole-millisecond");
    try f.bad("[runtime]\nmax_instances = -1\n", 2, "non-negative integer");
    try f.bad("[runtime]\nmax_instances = 4294967296\n", 2, "fits in u32");
    try f.bad("[security]\nnetwork = \"open\"\n", 2, "one of: \"deny\" \"allow\" \"host\"");
    try f.bad("[host]\ncpu = \"3\"\n", 2, "a number");
    try f.bad("[actions.x]\non = \"e\"\ninstance = \"i\"\n", 1, "missing required key 'command'");
    try f.bad("[actions.x]\non = \"e\"\ninstance = \"i\"\ncommand = \"make\"\n", 4, "array of strings");
    try f.bad("[host]\nmemory = \"6GiB\" junk\n", 2, "expected end of line");
}

test "integers in size and rate fields are bytes and bps; int cpu ok" {
    var f = Fx.init();
    defer f.deinit();
    const cfg = try f.ok("[host]\nmemory = 8589934592\ncpu = 2\nnetwork_bandwidth = 0\n");
    try t.expectEqual(8 * GiB, cfg.host.memory);
    try t.expectEqual(@as(f64, 2), cfg.host.cpu);
    try t.expectEqual(@as(u64, 0), cfg.host.network_bandwidth);
}

test "validation rules" {
    var f = Fx.init();
    defer f.deinit();
    try f.bad("[instance]\nmemory_default = \"8GiB\"\n", 2, "memory_default (8GiB) exceeds instance.memory_max (4GiB)");
    try f.bad("[instance]\nmemory_min = \"2GiB\"\n", 2, "memory_min (2GiB) exceeds instance.memory_default");
    try f.bad("[host]\nmemory = \"2GiB\"\n", 0, "memory_max (4GiB) exceeds the host budget");
    try f.bad("[scheduler]\nmemory_low_watermark = 0.9\n", 2, "0 < scheduler.memory_low_watermark");
    try f.bad("[scheduler]\nmemory_high_watermark = 1.0\n", 0, "< 1");
    try f.bad("[scheduler]\nmemory_low_watermark = 0.0\n", 2, "watermarks");
    try f.bad("[runtime]\nmax_active_instances = 2000\n", 2, "exceeds runtime.max_instances");
    try f.bad("[runtime]\nmax_instances = 0\n", 2, "at least 1");
    try f.bad("[instance]\nmemory_min = \"256MiB\"\nmemory_default=\"1GiB\"\n[runtime]\nmax_active_instances = 64\n", 5, "budget");
    try f.bad("[instance]\ncpu_weight = 0\n", 2, "1..10000");
    try f.bad("[host]\ncpu = 0.0\n", 2, "host.cpu");
    try f.bad("[host]\ncpu = nan\n", 2, "host.cpu");
    try f.bad("[instance]\nstorage_max = \"100GiB\"\n", 2, "exceeds host.storage");
    try f.bad("[hibernation]\nidle_timeout = \"0s\"\n", 2, "idle_timeout must be greater");
    try f.bad("[actions.x]\non = \"\"\ninstance = \"i\"\ncommand = [\"a\"]\n", 2, "must not be empty");
    try f.bad("[actions.x]\non = \"e\"\ninstance = \"i\"\ncommand = []\n", 4, "must name a program");
    try f.bad("[actions.x]\non = \"e\"\ninstance = \"i\"\ncommand = [\"a\"]\nmemory_max = \"7GiB\"\n", 5, "between instance.memory_min");
    try f.bad("[actions.x]\non = \"e\"\ninstance = \"i\"\ncommand = [\"a\"]\ncpu_weight = 20000\n", 5, "1..10000");
    // c4-top r1: per-instance series over HTTP need a token.
    try f.bad("[metrics]\nlisten = \"127.0.0.1:9464\"\nper_instance = true\n", 3, "set metrics.token_file");
    try f.bad("[metrics]\ntoken_file = \"rel/tok\"\n", 2, "absolute path");
    try f.bad("[metrics]\nlisten = \"127.0.0.1:9_464\"\n", 2, "numeric host:port");
    _ = try f.ok("[metrics]\nlisten = \"127.0.0.1:9464\"\nper_instance = true\ntoken_file = \"/etc/pelican/metrics.token\"\n");
    _ = try f.ok("[metrics]\nper_instance = true\nhost_totals_for_owners = false\n");
    // p6-api: loopback or unix only; a TLS proxy for anything else.
    _ = try f.ok("[api]\nlisten = \"127.0.0.1:7070\"\n");
    _ = try f.ok("[api]\nlisten = \"[::1]:7070\"\ntokens_file = \"/etc/pelican/t\"\nmax_connections = 8\n");
    _ = try f.ok("[api]\nlisten = \"unix:/run/pelican/api.sock\"\n");
    try f.bad("[api]\nlisten = \"0.0.0.0:7070\"\n", 2, "TLS-terminating");
    try f.bad("[api]\nlisten = \"10.0.0.5:7070\"\n", 2, "not a loopback address");
    try f.bad("[api]\nlisten = \"localhost:7070\"\n", 2, "api.listen must be");
    try f.bad("[api]\nlisten = \"unix:rel\"\n", 2, "api.listen must be");
    try f.bad("[api]\ntokens_file = \"rel\"\n", 2, "absolute path");
    try f.bad("[api]\nmax_connections = 0\n", 2, "1..4096");
    // Disabled hibernation may have a zero timeout.
    _ = try f.ok("[hibernation]\nenabled = false\nidle_timeout = \"0ms\"\n");
}

test "getKey formats human values" {
    var f = Fx.init();
    defer f.deinit();
    const cfg = try f.ok(arch_example);
    const cases = [_][2][]const u8{
        .{ "host.memory", "6GiB" },                        .{ "host.cpu", "3.0" },
        .{ "host.network_bandwidth", "100Mbps" },          .{ "hibernation.idle_timeout", "15s" },
        .{ "security.network", "deny" },                   .{ "scheduler.policy", "fair-share" },
        .{ "runtime.data_dir", "/var/lib/sail" },          .{ "scheduler.memory_high_watermark", "0.85" },
        .{ "actions.fix.command", "[\"agent\", \"fix\"]" }, .{ "actions.fix.memory_max", "3GiB" },
        .{ "actions.review.memory_max", "" },              .{ "actions.review.hibernate_after", "true" },
    };
    for (cases) |cs| {
        var buf: [128]u8 = undefined;
        var w: std.Io.Writer = .fixed(&buf);
        try c.getKey(&cfg, cs[0], &w);
        try t.expectEqualStrings(cs[1], w.buffered());
    }
    var buf: [16]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    try t.expectError(error.UnknownKey, c.getKey(&cfg, "host.nope", &w));
    try t.expectError(error.UnknownKey, c.getKey(&cfg, "host", &w));
    try t.expectError(error.UnknownKey, c.getKey(&cfg, "hibernation.idle_timeout_ms", &w));
    try t.expectError(error.UnknownKey, c.getKey(&cfg, "actions.nope.on", &w));
}

test "setKey parses each type; does not alias the source actions" {
    var f = Fx.init();
    defer f.deinit();
    const orig = try f.ok(arch_example);
    var cfg = orig;
    try c.setKey(f.a(), &cfg, "host.memory", "512M");
    try t.expectEqual(512 * MiB, cfg.host.memory);
    try c.setKey(f.a(), &cfg, "host.cpu", "3");
    try c.setKey(f.a(), &cfg, "hibernation.idle_timeout", "100ms");
    try t.expectEqual(@as(u64, 100), cfg.hibernation.idle_timeout_ms);
    try c.setKey(f.a(), &cfg, "security.network", "allow");
    try c.setKey(f.a(), &cfg, "instance.memory_elastic", "false");
    try c.setKey(f.a(), &cfg, "actions.test.command", "[\"make\", \"check\"]");
    try c.setKey(f.a(), &cfg, "actions.test.cpu_weight", "50");
    try t.expectEqualStrings("check", cfg.actions[2].command[1]);
    try t.expectEqual(@as(?u32, 50), cfg.actions[2].cpu_weight);
    try t.expectEqualStrings("test", orig.actions[2].command[1]);
    try t.expectEqual(@as(?u32, null), orig.actions[2].cpu_weight);
    try t.expectError(error.InvalidConfig, c.setKey(f.a(), &cfg, "host.memory", "lots"));
    try t.expectError(error.InvalidConfig, c.setKey(f.a(), &cfg, "instance.memory_elastic", "yes"));
    try t.expectError(error.InvalidConfig, c.setKey(f.a(), &cfg, "actions.test.command", "make"));
    try t.expectError(error.UnknownKey, c.setKey(f.a(), &cfg, "host.colour", "red"));
    try t.expectError(error.UnknownKey, c.setKey(f.a(), &cfg, "actions.new.on", "x"));
}

test "setText edits one value and keeps comments" {
    var f = Fx.init();
    defer f.deinit();
    const text = "# my config\n[host]\nmemory = \"6GiB\"  # budget\ncpu = 3.0\n";
    const out = try c.setText(f.a(), text, "host.memory", "8GiB", &f.d);
    try t.expectEqualStrings("# my config\n[host]\nmemory = \"8GiB\"  # budget\ncpu = 3.0\n", out);
    const out2 = try c.setText(f.a(), out, "runtime.max_instances", "500", &f.d);
    try t.expectEqualStrings("# my config\n[host]\nmemory = \"8GiB\"  # budget\ncpu = 3.0\n\n[runtime]\nmax_instances = 500\n", out2);
    const out3 = try c.setText(f.a(), "", "security.network", "allow", &f.d);
    try t.expectEqualStrings("[security]\nnetwork = \"allow\"\n", out3);
}

test "jf2-author: config set of a quoted string reads it as TOML ('' and \"\" are empty)" {
    var f = Fx.init();
    defer f.deinit();
    const text = "[agents]\nclaude = \"/x\"\n";
    try t.expectEqualStrings("[agents]\nclaude = \"\"\n", try c.setText(f.a(), text, "agents.claude", "\"\"", &f.d));
    try t.expectEqualStrings("[agents]\nclaude = \"\"\n", try c.setText(f.a(), text, "agents.claude", "''", &f.d));
    try t.expectEqualStrings("[agents]\nclaude = \"/a b\"\n", try c.setText(f.a(), text, "agents.claude", "\"/a b\"", &f.d));
    try t.expectEqualStrings("[agents]\nclaude = \"/plain\"\n", try c.setText(f.a(), text, "agents.claude", "/plain", &f.d));
}

test "f-reload: setTexts lowers dependent keys together, in any order" {
    var f = Fx.init();
    defer f.deinit();
    // Defaults: host.memory 6GiB, memory_max 4GiB, memory_default 1GiB.
    // Lowering host.memory first alone is invalid (memory_max > host).
    try t.expectError(error.InvalidConfig, c.setText(f.a(), "", "host.memory", "512MiB", &f.d));
    try t.expect(std.mem.indexOf(u8, f.d.msg, "in one command: pelican config set host.memory=512MiB") != null);
    const want_cfg = blk: {
        var x: c.Config = .{};
        x.host.memory = 512 << 20;
        x.instance.memory_max = 256 << 20;
        x.instance.memory_default = 128 << 20;
        x.runtime.max_active_instances = 8;
        break :blk x;
    };
    // Every order gives the same valid file.
    const orders = [_][4]c.Pair{
        .{ .{ .key = "host.memory", .value = "512MiB" }, .{ .key = "instance.memory_max", .value = "256MiB" }, .{ .key = "instance.memory_default", .value = "128MiB" }, .{ .key = "runtime.max_active_instances", .value = "8" } },
        .{ .{ .key = "instance.memory_default", .value = "128MiB" }, .{ .key = "runtime.max_active_instances", .value = "8" }, .{ .key = "instance.memory_max", .value = "256MiB" }, .{ .key = "host.memory", .value = "512MiB" } },
    };
    const text = "# keep me\n[host]\nmemory = \"6GiB\" # budget\n";
    for (orders) |o| {
        const out = try c.setTexts(f.a(), text, &o, &f.d);
        try t.expect(std.mem.startsWith(u8, out, "# keep me\n[host]\nmemory = \"512MiB\" # budget\n"));
        var d2: c.Diag = .{};
        const back = try c.parseDiag(f.a(), out, &d2);
        try t.expectEqual(want_cfg.host.memory, back.host.memory);
        try t.expectEqual(want_cfg.instance.memory_max, back.instance.memory_max);
        try t.expectEqual(want_cfg.instance.memory_default, back.instance.memory_default);
    }
    // A key given twice, or an invalid end state, changes nothing.
    try t.expectError(error.InvalidConfig, c.setTexts(f.a(), text, &.{ .{ .key = "host.cpu", .value = "1" }, .{ .key = "host.cpu", .value = "2" } }, &f.d));
    try t.expect(std.mem.indexOf(u8, f.d.msg, "given twice") != null);
    try t.expectError(error.InvalidConfig, c.setTexts(f.a(), text, &.{ .{ .key = "host.memory", .value = "512MiB" }, .{ .key = "host.cpu", .value = "2" } }, &f.d));
}

test "f-reload: parsePairs takes key=value lists and the older key value form" {
    var f = Fx.init();
    defer f.deinit();
    const one = (try c.parsePairs(f.a(), &.{ "host.cpu", "2.5" })).?;
    try t.expectEqualStrings("host.cpu", one[0].key);
    try t.expectEqualStrings("2.5", one[0].value);
    const many = (try c.parsePairs(f.a(), &.{ "host.cpu=2.5", "host.pids_max=900", "security.socket_group=a=b" })).?;
    try t.expectEqual(@as(usize, 3), many.len);
    try t.expectEqualStrings("900", many[1].value);
    try t.expectEqualStrings("a=b", many[2].value);
    try t.expect((try c.parsePairs(f.a(), &.{})) == null);
    try t.expect((try c.parsePairs(f.a(), &.{"host.cpu"})) == null);
    try t.expect((try c.parsePairs(f.a(), &.{ "host.cpu=1", "host.memory" })) == null);
    try t.expect((try c.parsePairs(f.a(), &.{"=1"})) == null);
}

test "f-reload: host.pids_max defaults to 0 (no host-wide cap)" {
    const cfg: c.Config = .{};
    try t.expectEqual(@as(u32, 0), cfg.host.pids_max);
}

test "setText refuses invalid results and invalid files" {
    var f = Fx.init();
    defer f.deinit();
    try t.expectError(error.InvalidConfig, c.setText(f.a(), "", "instance.memory_max", "8GiB", &f.d));
    try t.expect(std.mem.indexOf(u8, f.d.msg, "exceeds the host budget") != null);
    try t.expectError(error.InvalidConfig, c.setText(f.a(), "", "scheduler.memory_low_watermark", "0.9", &f.d));
    try t.expectError(error.InvalidConfig, c.setText(f.a(), "[host\n", "host.cpu", "2", &f.d));
    try t.expect(std.mem.indexOf(u8, f.d.msg, "current file is invalid") != null);
    try t.expectEqual(@as(u32, 1), f.d.line);
    try t.expectError(error.UnknownKey, c.setText(f.a(), "", "nope.key", "1", &f.d));
}

test "setText on a quoted action name keeps the file valid" {
    var f = Fx.init();
    defer f.deinit();
    // Action defined by dotted keys under [actions]: the new key goes there too.
    const dotted = "[actions]\n\"fix]\".on = \"a\"\n\"fix]\".instance = \"i\"\n\"fix]\".command = [\"x\"]\n";
    const out = try c.setText(f.a(), dotted, "actions.fix].cpu_weight", "200", &f.d);
    try t.expectEqualStrings(dotted ++ "\"fix]\".cpu_weight = 200\n", out);
    // Same at the root.
    const root = "actions.\"fix]\".on = \"a\"\nactions.\"fix]\".instance = \"i\"\nactions.\"fix]\".command = [\"x\"]\n[host]\ncpu = 2.0\n";
    const out2 = try c.setText(f.a(), root, "actions.fix].cpu_weight", "200", &f.d);
    try t.expect(std.mem.indexOf(u8, out2, "\nactions.\"fix]\".cpu_weight = 200\n[host]") != null);
    // Quoted [header] table: plain insert.
    const hdr = "[actions.\"fix]\"]\non = \"a\"\ninstance = \"i\"\ncommand = [\"x\"]\n";
    const out3 = try c.setText(f.a(), hdr, "actions.fix].cpu_weight", "200", &f.d);
    try t.expectEqualStrings(hdr ++ "cpu_weight = 200\n", out3);
}

test "setText: [host.future] alone makes host implicit; set host.cpu adds a [host] header" {
    var f = Fx.init();
    defer f.deinit();
    const text = "[host.future]\nx = 1\n";
    const out = try c.setText(f.a(), text, "host.cpu", "2", &f.d);
    try t.expectEqualStrings("[host.future]\nx = 1\n\n[host]\ncpu = 2.0\n", out);
    // Round trip: the written file parses back to the requested value, and a
    // second set edits in place.
    const cfg = try f.ok(out);
    try t.expectEqual(@as(f64, 2.0), cfg.host.cpu);
    const out2 = try c.setText(f.a(), out, "host.cpu", "4", &f.d);
    try t.expectEqualStrings("[host.future]\nx = 1\n\n[host]\ncpu = 4.0\n", out2);
}

test "inline tables load through the schema; set edits in place, never adds inside" {
    var f = Fx.init();
    defer f.deinit();
    const text = "host = { cpu = 2, memory = \"8GiB\" }\nactions = { fix = { on = \"e\", instance = \"i\", command = [\"x\"] } }\n";
    const cfg = try f.ok(text);
    try t.expectEqual(@as(f64, 2.0), cfg.host.cpu);
    try t.expectEqual(8 * GiB, cfg.host.memory);
    try t.expectEqualStrings("e", cfg.actions[0].on);
    const out = try c.setText(f.a(), text, "host.cpu", "3", &f.d);
    try t.expect(std.mem.startsWith(u8, out, "host = { cpu = 3.0, memory"));
    try t.expectError(error.InvalidConfig, c.setText(f.a(), text, "host.swap", "1GiB", &f.d));
    try t.expect(std.mem.indexOf(u8, f.d.msg, "inline table") != null);
}

test "5000 actions parse in bounded CPU time (no quadratic lookups)" {
    var f = Fx.init();
    defer f.deinit();
    const n = 5000;
    var aw: std.Io.Writer.Allocating = .init(f.a());
    for (0..n) |k| try aw.writer.print("[actions.a{d}]\non = \"e\"\ninstance = \"i\"\ncommand = [\"x\"]\ncpu_weight = 7\n", .{k});
    const text = aw.written();
    try t.expect(text.len < c.max_file_bytes);
    const linux = std.os.linux;
    var t0: linux.timespec = undefined;
    var t1: linux.timespec = undefined;
    _ = linux.clock_gettime(.THREAD_CPUTIME_ID, &t0);
    const cfg = try f.ok(text);
    _ = linux.clock_gettime(.THREAD_CPUTIME_ID, &t1);
    try t.expectEqual(@as(usize, n), cfg.actions.len);
    try t.expectEqual(@as(?u32, 7), cfg.actions[n - 1].cpu_weight);
    const ms = (@as(i64, t1.sec) - t0.sec) * 1000 + @divTrunc(@as(i64, t1.nsec) - t0.nsec, std.time.ns_per_ms);
    // CPU time, not wall clock: the host is shared and loaded. The quadratic
    // version took ~5.9 s of CPU in a Debug build; the hashed one ~0.26 s.
    if (ms >= 1000) {
        std.debug.print("5000 actions took {d} ms of CPU\n", .{ms});
        return error.TestUnexpectedResult;
    }
}

test "keys under a dotted action name miss the index: unknown, no linear scan" {
    var f = Fx.init();
    defer f.deinit();
    const n = 5000;
    const misses = 40000;
    var aw: std.Io.Writer.Allocating = .init(f.a());
    // Top-level dotted keys whose action name ("q.000001") has a dot, so it
    // is never indexed. They come first: later keys belong to the headers.
    for (0..misses) |k| try aw.writer.print("actions.q.{d:0>6}.on = 1\n", .{k});
    // Action names the same length as the missed names, so a scan cannot
    // reject them by length alone.
    for (0..n) |k| try aw.writer.print("[actions.a{d:0>7}]\non = \"e\"\ninstance = \"i\"\ncommand = [\"x\"]\n", .{k});
    const linux = std.os.linux;
    var t0: linux.timespec = undefined;
    var t1: linux.timespec = undefined;
    _ = linux.clock_gettime(.THREAD_CPUTIME_ID, &t0);
    const cfg = try f.ok(aw.written());
    _ = linux.clock_gettime(.THREAD_CPUTIME_ID, &t1);
    try t.expectEqual(@as(usize, n), cfg.actions.len);
    try t.expectEqual(@as(usize, misses), f.d.warnings.len);
    try t.expect(std.mem.indexOf(u8, f.d.warnings[0], "unknown key 'actions.q.000000.on'") != null);
    const ms = (@as(i64, t1.sec) - t0.sec) * 1000 + @divTrunc(@as(i64, t1.nsec) - t0.nsec, std.time.ns_per_ms);
    // The scanning version did misses x actions string compares (2e8).
    if (ms >= 1500) {
        std.debug.print("{d} index misses took {d} ms of CPU\n", .{ misses, ms });
        return error.TestUnexpectedResult;
    }
}

test "set never writes a file the reader would reject (1 MiB cap)" {
    var f = Fx.init();
    defer f.deinit();
    const big = try f.a().alloc(u8, c.max_file_bytes);
    @memset(big, '#');
    big[big.len - 1] = '\n';
    // Exactly at the cap: the reader takes it.
    const io = t.io;
    const dir = try std.fmt.allocPrint(f.a(), "/tmp/pelican-c1-cap-{d}", .{std.os.linux.getpid()});
    defer std.Io.Dir.cwd().deleteTree(io, dir) catch {};
    const path = try std.fmt.allocPrint(f.a(), "{s}/pelican.toml", .{dir});
    try c.writeAtomic(io, f.a(), path, big);
    _ = try c.loadFile(f.a(), io, path, &f.d);
    // One byte more would be refused on read, so set refuses to write it.
    try t.expectError(error.InvalidConfig, c.setText(f.a(), big, "host.memory", "8GiB", &f.d));
    try t.expect(std.mem.indexOf(u8, f.d.msg, "1 MiB") != null);
}

fn statOf(path: [:0]const u8) !std.os.linux.Statx {
    const linux = std.os.linux;
    var sx: linux.Statx = undefined;
    if (linux.errno(linux.statx(linux.AT.FDCWD, path, linux.AT.SYMLINK_NOFOLLOW, .{ .TYPE = true, .MODE = true, .UID = true, .GID = true }, &sx)) != .SUCCESS) return error.StatFailed;
    return sx;
}

fn tmpDir(f: *Fx, tag: []const u8) ![:0]const u8 {
    const d = try std.fmt.allocPrintSentinel(f.a(), "/tmp/pelican-c1-{s}-{d}", .{ tag, std.os.linux.getpid() }, 0);
    std.Io.Dir.cwd().deleteTree(t.io, d) catch {};
    try std.Io.Dir.cwd().createDirPath(t.io, d);
    return d;
}

fn z(f: *Fx, comptime fmt: []const u8, args: anytype) ![:0]const u8 {
    return std.fmt.allocPrintSentinel(f.a(), fmt, args, 0);
}

test "writeAtomic keeps exact mode, (as root) owner, and xattrs; new file is 0666 minus umask; no temp left" {
    var f = Fx.init();
    defer f.deinit();
    const io = t.io;
    const linux = std.os.linux;
    const cwd = std.Io.Dir.cwd();
    const dir = try tmpDir(&f, "atomic");
    defer cwd.deleteTree(io, dir) catch {};
    const real = try z(&f, "{s}/real/pelican.toml", .{dir});
    try c.writeAtomic(io, f.a(), real, "a = 1\n");
    const mask: u32 = @truncate(linux.syscall1(.umask, 0o022));
    _ = linux.syscall1(.umask, mask);
    try t.expectEqual(@as(u32, 0o666 & ~mask), (try statOf(real)).mode & 0o7777);
    // A mode the umask would never produce, a foreign owner, a user xattr.
    try t.expectEqual(@as(usize, 0), linux.fchmodat(linux.AT.FDCWD, real, 0o604));
    const root = linux.geteuid() == 0;
    if (root) try t.expectEqual(@as(usize, 0), linux.fchownat(linux.AT.FDCWD, real, 65534, 65534, 0));
    const xr = linux.setxattr(real, "user.pelican", "kept", 4, 0);
    const have_xattr = linux.errno(xr) == .SUCCESS;

    try c.writeAtomic(io, f.a(), real, "a = 2\n");
    const rs = try statOf(real);
    try t.expectEqual(@as(u16, 0o604), rs.mode & 0o7777);
    if (root) try t.expectEqual(@as(u32, 65534), rs.uid);
    if (have_xattr) {
        var vb: [16]u8 = undefined;
        const n = linux.getxattr(real, "user.pelican", &vb, vb.len);
        try t.expectEqual(linux.E.SUCCESS, linux.errno(n));
        try t.expectEqualStrings("kept", vb[0..n]);
    }
    try t.expectEqualStrings("a = 2\n", try cwd.readFileAlloc(io, real, f.a(), .limited(64)));
    // Only the file is left in its directory: no temp, and no lock (writeAtomic does not lock).
    const sub = try cwd.openDir(io, try z(&f, "{s}/real", .{dir}), .{ .iterate = true });
    defer sub.close(io);
    var itr = sub.iterate();
    var count: usize = 0;
    while (try itr.next(io)) |e| {
        try t.expectEqualStrings("pelican.toml", e.name);
        count += 1;
    }
    try t.expectEqual(@as(usize, 1), count);
}

test "rewrite drops set-id bits and xattrs outside the allowlist (security.capability, trusted.*)" {
    var f = Fx.init();
    defer f.deinit();
    const io = t.io;
    const linux = std.os.linux;
    const cwd = std.Io.Dir.cwd();
    const dir = try tmpDir(&f, "attrs");
    defer cwd.deleteTree(io, dir) catch {};
    const real = try z(&f, "{s}/pelican.toml", .{dir});
    try c.writeAtomic(io, f.a(), real, "a = 1\n");
    try t.expectEqual(@as(usize, 0), linux.fchmodat(linux.AT.FDCWD, real, 0o6755));
    const root = linux.geteuid() == 0;
    // vfs_cap_data revision 2: CAP_NET_BIND_SERVICE permitted + effective.
    const cap = [_]u32{ 0x02000001, 1 << 10, 0, 0, 0 };
    const have_cap = root and linux.errno(linux.setxattr(real, "security.capability", @ptrCast(&cap), @sizeOf(@TypeOf(cap)), 0)) == .SUCCESS;
    const have_trusted = root and linux.errno(linux.setxattr(real, "trusted.pelican", "t", 1, 0)) == .SUCCESS;
    const have_user = linux.errno(linux.setxattr(real, "user.pelican", "kept", 4, 0)) == .SUCCESS;
    // Setting security.capability clears set-id bits; put them back.
    try t.expectEqual(@as(usize, 0), linux.fchmodat(linux.AT.FDCWD, real, 0o6755));

    try c.writeAtomic(io, f.a(), real, "a = 2\n");
    try t.expectEqual(@as(u16, 0o755), (try statOf(real)).mode & 0o7777);
    var vb: [64]u8 = undefined;
    if (have_cap) try t.expectEqual(linux.E.NODATA, linux.errno(linux.getxattr(real, "security.capability", &vb, vb.len)));
    if (have_trusted) try t.expectEqual(linux.E.NODATA, linux.errno(linux.getxattr(real, "trusted.pelican", &vb, vb.len)));
    if (have_user) {
        const n = linux.getxattr(real, "user.pelican", &vb, vb.len);
        try t.expectEqual(linux.E.SUCCESS, linux.errno(n));
        try t.expectEqualStrings("kept", vb[0..n]);
    }
    try t.expect(c.safefile.xattrPreserved("system.posix_acl_access"));
    try t.expect(!c.safefile.xattrPreserved("system.posix_acl_default"));
    try t.expect(!c.safefile.xattrPreserved("security.capability"));
}

/// Fault injection for copyXattrsWith: a getxattr that reports more bytes
/// than the buffer holds (what a size race looked like to the old code).
const FakeXattr = struct {
    var get_len: usize = 0;
    var sets: usize = 0;
    var max_set_len: usize = 0;
    var set_names: [8][]const u8 = undefined;
    const names = "security.capability\x00user.a\x00trusted.x\x00system.posix_acl_access\x00";
    pub fn list(_: i32, buf: []u8) usize {
        @memcpy(buf[0..names.len], names);
        return names.len;
    }
    pub fn get(_: i32, _: [*:0]const u8, buf: []u8) usize {
        if (get_len <= buf.len) @memset(buf[0..get_len], 'v');
        return get_len;
    }
    pub fn set(_: i32, name: [*:0]const u8, val: []const u8) usize {
        set_names[sets] = std.mem.span(name);
        sets += 1;
        max_set_len = @max(max_set_len, val.len);
        return 0;
    }
};

test "xattr copy: one bounded read per value; an oversized length is refused, never over-read" {
    var f = Fx.init();
    defer f.deinit();
    var fl: c.safefile.Fail = .{};
    // A value longer than the buffer: refused before any fsetxattr.
    FakeXattr.get_len = c.safefile.xattr_buf_len + 1;
    FakeXattr.sets = 0;
    try t.expectError(error.XattrCopyFailed, c.safefile.copyXattrsWith(FakeXattr, f.a(), 3, 4, "p", &fl));
    try t.expect(std.mem.indexOf(u8, fl.msg, "returned 65537 bytes for a 65536-byte buffer") != null);
    try t.expectEqual(@as(usize, 0), FakeXattr.sets);
    // In bounds: only the allowlisted names are set, with the length read.
    FakeXattr.get_len = 5;
    FakeXattr.max_set_len = 0;
    try c.safefile.copyXattrsWith(FakeXattr, f.a(), 3, 4, "p", &fl);
    try t.expectEqual(@as(usize, 2), FakeXattr.sets);
    try t.expectEqualStrings("user.a", FakeXattr.set_names[0]);
    try t.expectEqualStrings("system.posix_acl_access", FakeXattr.set_names[1]);
    try t.expectEqual(@as(usize, 5), FakeXattr.max_set_len);
}

test "as root, load uses the trusted chain: symlinked, foreign or writable config is refused" {
    if (std.os.linux.geteuid() != 0) return error.SkipZigTest;
    var f = Fx.init();
    defer f.deinit();
    const io = t.io;
    const linux = std.os.linux;
    const cwd = std.Io.Dir.cwd();
    const dir = try tmpDir(&f, "load");
    defer cwd.deleteTree(io, dir) catch {};
    // Missing file (and missing dir): defaults.
    _ = try c.load(f.a(), io, try z(&f, "{s}/none", .{dir}));
    const cdir = try z(&f, "{s}/etc", .{dir});
    const path = try z(&f, "{s}/pelican.toml", .{cdir});
    try c.writeAtomic(io, f.a(), path, "[host]\ncpu = 2\n");
    try t.expectEqual(@as(f64, 2), (try c.load(f.a(), io, cdir)).host.cpu);

    var d: c.Diag = .{};
    // A file owned by another user.
    try t.expectEqual(@as(usize, 0), linux.fchownat(linux.AT.FDCWD, path, 65534, 65534, 0));
    try t.expectError(error.UntrustedConfig, c.loadDiag(f.a(), io, cdir, &d));
    try t.expect(std.mem.indexOf(u8, d.msg, "owner uid 65534") != null);
    try t.expectEqual(@as(usize, 0), linux.fchownat(linux.AT.FDCWD, path, 0, 0, 0));
    // A group-writable file.
    try t.expectEqual(@as(usize, 0), linux.fchmodat(linux.AT.FDCWD, path, 0o664));
    try t.expectError(error.UntrustedConfig, c.loadDiag(f.a(), io, cdir, &d));
    try t.expect(std.mem.indexOf(u8, d.msg, "mode 0664") != null);
    try t.expectEqual(@as(usize, 0), linux.fchmodat(linux.AT.FDCWD, path, 0o644));
    // A symlinked pelican.toml (pointing at a valid, root-owned file).
    const ldir = try z(&f, "{s}/linked", .{dir});
    try cwd.createDirPath(io, ldir);
    try cwd.symLink(io, path, try z(&f, "{s}/pelican.toml", .{ldir}), .{});
    try t.expectError(error.UntrustedConfig, c.loadDiag(f.a(), io, ldir, &d));
    try t.expect(std.mem.indexOf(u8, d.msg, "is a symlink") != null);
    // An untrusted dir on the path, and a sticky world-writable config dir.
    const other = try z(&f, "{s}/nobody", .{dir});
    try cwd.createDirPath(io, other);
    try c.writeAtomic(io, f.a(), try z(&f, "{s}/pelican.toml", .{other}), "a = 1\n");
    try t.expectEqual(@as(usize, 0), linux.fchownat(linux.AT.FDCWD, other, 65534, 65534, 0));
    try t.expectError(error.UntrustedConfig, c.loadDiag(f.a(), io, other, &d));
    try t.expect(std.mem.indexOf(u8, d.msg, "is not trusted (owner uid 65534") != null);
    try t.expectEqual(@as(usize, 0), linux.fchownat(linux.AT.FDCWD, other, 0, 0, 0));
    try t.expectEqual(@as(usize, 0), linux.fchmodat(linux.AT.FDCWD, other, 0o1777));
    try t.expectError(error.UntrustedConfig, c.loadDiag(f.a(), io, other, &d));
    try t.expect(std.mem.indexOf(u8, d.msg, "writable by others") != null);
}

test "trusted path chain: symlinked file (as root), symlinked dir, untrusted dirs are refused" {
    var f = Fx.init();
    defer f.deinit();
    const io = t.io;
    const linux = std.os.linux;
    const cwd = std.Io.Dir.cwd();
    const dir = try tmpDir(&f, "chain");
    defer cwd.deleteTree(io, dir) catch {};
    const root = linux.geteuid() == 0;
    var fl: c.safefile.Fail = .{};

    // Stand-in for a sensitive file such as /etc/<file>.
    const victim = try z(&f, "{s}/victim", .{dir});
    try c.writeAtomic(io, f.a(), victim, "secret\n");
    const link = try z(&f, "{s}/pelican.toml", .{dir});
    try cwd.symLink(io, victim, link, .{});
    if (root) {
        try t.expectError(error.SymlinkRefused, c.safefile.open(f.a(), link, true, &fl));
        try t.expect(std.mem.indexOf(u8, fl.msg, "will not read or write a config through a symlink") != null);
        try t.expectError(error.SymlinkRefused, c.writeAtomic(io, f.a(), link, "pwned\n"));
        try t.expectEqualStrings("secret\n", try cwd.readFileAlloc(io, victim, f.a(), .limited(64)));
        try t.expectEqual(@as(u16, linux.S.IFLNK), (try statOf(link)).mode & linux.S.IFMT);
    } else {
        // Without root a symlink is followed; the link survives.
        try c.writeAtomic(io, f.a(), link, "a = 2\n");
        try t.expectEqual(@as(u16, linux.S.IFLNK), (try statOf(link)).mode & linux.S.IFMT);
        try t.expectEqualStrings("a = 2\n", try cwd.readFileAlloc(io, victim, f.a(), .limited(64)));
    }

    // A symlinked directory on the path.
    const ldir = try z(&f, "{s}/ldir", .{dir});
    try cwd.symLink(io, dir, ldir, .{});
    try t.expectError(error.SymlinkInPath, c.writeAtomic(io, f.a(), try z(&f, "{s}/x.toml", .{ldir}), "a = 1\n"));

    // A world-writable, non-sticky dir; then a sticky one: root-owned sticky
    // is fine on the way (like /tmp), never as the file's own directory.
    const ww = try z(&f, "{s}/ww", .{dir});
    try cwd.createDirPath(io, ww);
    try t.expectEqual(@as(usize, 0), linux.fchmodat(linux.AT.FDCWD, ww, 0o777));
    try t.expectError(error.UntrustedDirectory, c.writeAtomic(io, f.a(), try z(&f, "{s}/p.toml", .{ww}), "a = 1\n"));
    if (root) {
        try t.expectEqual(@as(usize, 0), linux.fchmodat(linux.AT.FDCWD, ww, 0o1777));
        try t.expectError(error.UntrustedDirectory, c.safefile.open(f.a(), try z(&f, "{s}/p.toml", .{ww}), true, &fl));
        try t.expect(std.mem.indexOf(u8, fl.msg, "writable by others (mode 1777)") != null);
        try t.expectError(error.FileNotFound, cwd.statFile(io, try z(&f, "{s}/p.toml", .{ww}), .{}));
        try c.writeAtomic(io, f.a(), try z(&f, "{s}/private/p.toml", .{ww}), "a = 1\n");
        // A dir owned by another user (uid 65534), even 0755, as root.
        const other = try z(&f, "{s}/nobody", .{dir});
        try cwd.createDirPath(io, other);
        try t.expectEqual(@as(usize, 0), linux.fchownat(linux.AT.FDCWD, other, 65534, 65534, 0));
        try t.expectError(error.UntrustedDirectory, c.safefile.open(f.a(), try z(&f, "{s}/sub/p.toml", .{other}), true, &fl));
        try t.expect(std.mem.indexOf(u8, fl.msg, "owner uid 65534") != null);
        // Nothing was created under it.
        try t.expectError(error.FileNotFound, cwd.statFile(io, try z(&f, "{s}/sub", .{other}), .{}));
    }
}

test "lock: private regular file only, bounded wait" {
    var f = Fx.init();
    defer f.deinit();
    const io = t.io;
    const linux = std.os.linux;
    const cwd = std.Io.Dir.cwd();
    const dir = try tmpDir(&f, "lock");
    defer cwd.deleteTree(io, dir) catch {};
    var fl: c.safefile.Fail = .{};
    const path = try z(&f, "{s}/pelican.toml", .{dir});
    const lpath = try z(&f, "{s}/pelican.toml.lock", .{dir});

    var a = try c.safefile.open(f.a(), path, true, &fl);
    defer a.close();
    try a.lock(f.a(), 1000, &fl);
    try t.expectEqual(@as(u32, 0o600), (try statOf(lpath)).mode & 0o7777);
    // A second writer times out instead of hanging.
    var b = try c.safefile.open(f.a(), path, true, &fl);
    defer b.close();
    try t.expectError(error.Timeout, b.lock(f.a(), 100, &fl));
    try t.expect(std.mem.indexOf(u8, fl.msg, "timed out") != null);
    a.close();
    a = try c.safefile.open(f.a(), path, true, &fl);

    // A hard-linked lock (nlink 2) is refused.
    const other = try z(&f, "{s}/other", .{dir});
    try t.expectEqual(@as(usize, 0), linux.linkat(linux.AT.FDCWD, lpath, linux.AT.FDCWD, other, 0));
    try t.expectError(error.LockUntrusted, a.lock(f.a(), 100, &fl));
    try t.expectEqual(@as(usize, 0), linux.unlinkat(linux.AT.FDCWD, other, 0));
    // A symlinked lock is never followed.
    try t.expectEqual(@as(usize, 0), linux.unlinkat(linux.AT.FDCWD, lpath, 0));
    try cwd.symLink(io, other, lpath, .{});
    try t.expectError(error.LockUntrusted, a.lock(f.a(), 100, &fl));
    try t.expectError(error.FileNotFound, cwd.statFile(io, other, .{}));
    try t.expectEqual(@as(usize, 0), linux.unlinkat(linux.AT.FDCWD, lpath, 0));
    // Our own lock but readable by others (0644): anyone could flock a
    // read-only fd and stall writers, so it is refused too.
    {
        const r = linux.openat(linux.AT.FDCWD, lpath, .{ .ACCMODE = .WRONLY, .CREAT = true }, 0o600);
        _ = linux.close(@intCast(r));
        try t.expectEqual(@as(usize, 0), linux.fchmodat(linux.AT.FDCWD, lpath, 0o644));
        try t.expectError(error.LockUntrusted, a.lock(f.a(), 100, &fl));
        try t.expect(std.mem.indexOf(u8, fl.msg, "mode 0644") != null);
        try t.expectEqual(@as(usize, 0), linux.unlinkat(linux.AT.FDCWD, lpath, 0));
    }
    // A lock owned by someone else is refused (root only can set that up).
    if (linux.geteuid() == 0) {
        const r = linux.openat(linux.AT.FDCWD, lpath, .{ .ACCMODE = .WRONLY, .CREAT = true }, 0o600);
        _ = linux.close(@intCast(r));
        try t.expectEqual(@as(usize, 0), linux.fchownat(linux.AT.FDCWD, lpath, 65534, 65534, 0));
        try t.expectError(error.LockUntrusted, a.lock(f.a(), 100, &fl));
        try t.expect(std.mem.indexOf(u8, fl.msg, "uid 65534") != null);
    }
}

test "diff names changed sections" {
    var f = Fx.init();
    defer f.deinit();
    const old = try f.ok(arch_example);
    var new = old;
    try t.expect(!c.diff(&old, &new).any());
    try c.setKey(f.a(), &new, "host.memory", "8GiB");
    try c.setKey(f.a(), &new, "actions.fix.on", "other");
    const ch = c.diff(&old, &new);
    try t.expect(ch.host and ch.actions and ch.any());
    try t.expect(!ch.runtime and !ch.instance and !ch.scheduler and !ch.hibernation and !ch.security);
    // Strings compare by content, not pointer.
    var x: c.Config = .{};
    x.runtime.data_dir = try f.a().dupe(u8, "/d");
    var y: c.Config = .{};
    y.runtime.data_dir = try f.a().dupe(u8, "/d");
    try t.expect(!c.diff(&x, &y).any());
}

test "resolvePath: override, rootless XDG" {
    var f = Fx.init();
    defer f.deinit();
    var env = std.process.Environ.Map.init(t.allocator);
    defer env.deinit();
    try t.expectEqualStrings("/x/p.toml", try c.resolvePath(f.a(), &env, "/x/p.toml"));
    const p = try c.resolvePath(f.a(), &env, null);
    if (std.os.linux.geteuid() == 0) try t.expectEqualStrings("/etc/pelican/pelican.toml", p);
}

test "elevated (sudo/doas/pkexec) root writes ignore PELICAN_CONFIG(_DIR); real root and users keep them" {
    var env = std.process.Environ.Map.init(t.allocator);
    defer env.deinit();
    try env.put("PELICAN_CONFIG_DIR", "/etc/other");
    try t.expect(!c.elevatedEnvIgnored(&env, 0)); // real root session
    for ([_][]const u8{ "SUDO_UID", "SUDO_USER", "DOAS_USER", "PKEXEC_UID" }) |v| {
        var e2 = std.process.Environ.Map.init(t.allocator);
        defer e2.deinit();
        try e2.put(v, "1000");
        try t.expect(!c.elevatedEnvIgnored(&e2, 0)); // no override set: nothing to ignore
        try e2.put("PELICAN_CONFIG", "/etc/other/x.toml");
        try t.expect(c.elevatedEnvIgnored(&e2, 0));
        try t.expect(!c.elevatedEnvIgnored(&e2, 1000)); // not root: env is the caller's own
    }
    try t.expectEqualStrings("/etc/pelican/pelican.toml", c.root_config_path);
}

test "init --force refuses a file not named pelican.toml" {
    var f = Fx.init();
    defer f.deinit();
    const io = t.io;
    const dir = try std.fmt.allocPrint(f.a(), "/tmp/pelican-c1-force-{d}", .{std.os.linux.getpid()});
    defer std.Io.Dir.cwd().deleteTree(io, dir) catch {};
    try std.Io.Dir.cwd().createDirPath(io, dir);
    const other = try std.fmt.allocPrint(f.a(), "{s}/other.toml", .{dir});
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = other, .data = "keep = 1\n" });
    var ob: [512]u8 = undefined;
    var eb: [1024]u8 = undefined;
    var out: std.Io.Writer = .fixed(&ob);
    var err: std.Io.Writer = .fixed(&eb);
    var env = std.process.Environ.Map.init(t.allocator);
    defer env.deinit();
    var ctx = @import("../ctx.zig").testing(&out, &err, &env);
    try t.expect((try c.cmdInit(&ctx, &.{ "--config", other, "--force" })) != 0);
    try t.expect(std.mem.indexOf(u8, err.buffered(), "only replaces a file named pelican.toml") != null);
    const kept = try std.Io.Dir.cwd().readFileAlloc(io, other, f.a(), .limited(64));
    try t.expectEqualStrings("keep = 1\n", kept);
}

test "resolvePath follows PELICAN_CONFIG_DIR like the daemon; --config still wins" {
    var f = Fx.init();
    defer f.deinit();
    var env = std.process.Environ.Map.init(t.allocator);
    defer env.deinit();
    try env.put("PELICAN_CONFIG_DIR", "/tmp/pelican-c1-envdir");
    try t.expectEqualStrings("/tmp/pelican-c1-envdir/pelican.toml", try c.resolvePath(f.a(), &env, null));
    try t.expectEqualStrings("/x/p.toml", try c.resolvePath(f.a(), &env, "/x/p.toml"));
    try env.put("PELICAN_CONFIG_DIR", "");
    try env.put("PELICAN_CONFIG", "/tmp/pelican-c1-envfile/custom.toml");
    try t.expectEqualStrings("/tmp/pelican-c1-envfile/custom.toml", try c.resolvePath(f.a(), &env, null));
}

test "writeAtomic, loadFile and the commands on a temp file" {
    var f = Fx.init();
    defer f.deinit();
    const io = t.io;
    const dir = try std.fmt.allocPrint(f.a(), "/tmp/pelican-c1-unit-{d}", .{std.os.linux.getpid()});
    defer std.Io.Dir.cwd().deleteTree(io, dir) catch {};
    const path = try std.fmt.allocPrint(f.a(), "{s}/sub/pelican.toml", .{dir});

    // Missing file = defaults.
    const d0 = try c.loadFile(f.a(), io, path, &f.d);
    try t.expect(!c.diff(&.{}, &d0).any());

    var ob: [4096]u8 = undefined;
    var eb: [1024]u8 = undefined;
    var out: std.Io.Writer = .fixed(&ob);
    var err: std.Io.Writer = .fixed(&eb);
    var env = std.process.Environ.Map.init(t.allocator);
    defer env.deinit();
    var ctx = @import("../ctx.zig").testing(&out, &err, &env);

    try t.expectEqual(@as(u8, 0), try c.cmdInit(&ctx, &.{ "--config", path }));
    try t.expectEqual(@as(u8, 1), try c.cmdInit(&ctx, &.{ "--config", path }));
    try t.expect(std.mem.indexOf(u8, err.buffered(), "already exists") != null);
    try t.expectEqual(@as(u8, 0), try c.cmdSet(&ctx, &.{ "--config", path, "host.memory", "8GiB" }));
    out = .fixed(&ob);
    try t.expectEqual(@as(u8, 0), try c.cmdGet(&ctx, &.{ "--config", path, "host.memory" }));
    try t.expect(std.mem.endsWith(u8, out.buffered(), "8GiB\n"));
    const text = try std.Io.Dir.cwd().readFileAlloc(io, path, f.a(), .limited(1 << 20));
    try t.expect(std.mem.indexOf(u8, text, "memory = \"8GiB\"            # aggregate memory limit") != null);
    err = .fixed(&eb);
    try t.expectEqual(@as(u8, 1), try c.cmdSet(&ctx, &.{ "--config", path, "instance.memory_max", "9GiB" }));
    try t.expect(std.mem.indexOf(u8, err.buffered(), "exceeds the host budget") != null);
    try t.expectEqual(@as(u8, 64), try c.cmdSet(&ctx, &.{ "--config", path, "host.memory" }));
    try t.expectEqual(@as(u8, 64), try c.cmdGet(&ctx, &.{"--config"}));
}

test "mutated input never panics" {
    var prng = std.Random.DefaultPrng.init(0xc1);
    const r = prng.random();
    const alphabet = "[]{}\"'=.,#\\\n\r\t _-+0123456789abeEfinrstuxGiBMbps\xff";
    var buf: [arch_example.len + 64]u8 = undefined;
    var n: usize = 0;
    while (n < 3000) : (n += 1) {
        var len: usize = arch_example.len;
        @memcpy(buf[0..len], arch_example);
        var k: usize = 0;
        const edits = 1 + r.uintLessThan(usize, 6);
        while (k < edits and len > 0) : (k += 1) {
            const pos = r.uintLessThan(usize, len);
            switch (r.uintLessThan(u8, 3)) {
                0 => buf[pos] = alphabet[r.uintLessThan(usize, alphabet.len)],
                1 => len = pos, // truncate
                else => if (len < buf.len) {
                    std.mem.copyBackwards(u8, buf[pos + 1 .. len + 1], buf[pos..len]);
                    buf[pos] = alphabet[r.uintLessThan(usize, alphabet.len)];
                    len += 1;
                },
            }
        }
        var f = Fx.init();
        defer f.deinit();
        if (c.parseDiag(f.a(), buf[0..len], &f.d)) |cfg| {
            // Whatever parses must survive a dump and re-parse unchanged.
            var aw: std.Io.Writer.Allocating = .init(f.a());
            try c.writeToml(&cfg, &aw.writer);
            const again = try c.parseDiag(f.a(), aw.written(), &f.d);
            try t.expect(!c.diff(&cfg, &again).any());
        } else |e| {
            try t.expectEqual(error.InvalidConfig, e);
            try t.expect(f.d.msg.len > 0);
        }
    }
}

test "jf-cli: new defaults: pids_max 4096, swap_max 0, no cross-owner preemption, idle_timeout 5m" {
    const cfg: c.Config = .{};
    try t.expectEqual(@as(u32, 4096), cfg.instance.pids_max);
    try t.expectEqual(@as(u64, 0), cfg.instance.swap_max);
    try t.expect(!cfg.scheduler.cross_owner_preemption);
    try t.expectEqual(@as(u64, 5 * 60 * 1000), cfg.hibernation.idle_timeout_ms);
    var f = Fx.init();
    defer f.deinit();
    const tpl = try f.ok(c.default_template);
    try t.expectEqual(@as(u32, 4096), tpl.instance.pids_max);
    try t.expectEqual(@as(u64, 0), tpl.instance.swap_max);
    try t.expectEqual(@as(u64, 5 * 60 * 1000), tpl.hibernation.idle_timeout_ms);
}

test "jf-cli: swap_max and memory keys take human units; pids_max must be >= 1" {
    var f = Fx.init();
    defer f.deinit();
    const cfg = try f.ok("[instance]\nswap_max = \"512M\"\npids_max = 100\nmemory_min = \"64M\"\nmemory_default = \"512M\"\nmemory_max = \"1G\"\n[scheduler]\ncross_owner_preemption = true\n");
    try t.expectEqual(512 * MiB, cfg.instance.swap_max);
    try t.expectEqual(@as(u32, 100), cfg.instance.pids_max);
    try t.expectEqual(64 * MiB, cfg.instance.memory_min);
    try t.expectEqual(512 * MiB, cfg.instance.memory_default);
    try t.expectEqual(1 * GiB, cfg.instance.memory_max);
    try t.expect(cfg.scheduler.cross_owner_preemption);
    try f.bad("[instance]\npids_max = 0\n", 2, "pids_max must be at least 1");
    try f.bad("[instance]\nswap_max = \"lots\"\n", 2, "a size like");
    var cfg2: c.Config = .{};
    try c.setKey(f.a(), &cfg2, "instance.swap_max", "1G");
    try t.expectEqual(1 * GiB, cfg2.instance.swap_max);
    try c.setKey(f.a(), &cfg2, "instance.memory_max", "512M");
    try t.expectEqual(512 * MiB, cfg2.instance.memory_max);
    try c.setKey(f.a(), &cfg2, "instance.pids_max", "8192");
    try t.expectEqual(@as(u32, 8192), cfg2.instance.pids_max);
}

test "f-net: network = host and egress_allow parse; bad entries are refused with the entry named" {
    var f = Fx.init();
    defer f.deinit();
    const cfg = try f.ok("[security]\nnetwork = \"host\"\negress_allow = [\"api.anthropic.com\", \"*.openai.com\", \"10.0.0.5\"]\n");
    try t.expectEqual(c.Network.host, cfg.security.network);
    try t.expectEqual(@as(usize, 3), cfg.security.egress_allow.len);
    try t.expectEqualStrings("*.openai.com", cfg.security.egress_allow[1]);
    const empty = try f.ok("[security]\nnetwork = \"allow\"\negress_allow = []\n");
    try t.expectEqual(@as(usize, 0), empty.security.egress_allow.len);
    try f.bad("[security]\negress_allow = [\"https://api.anthropic.com\"]\n", 2, "'https://api.anthropic.com' is not a host name");
    try f.bad("[security]\negress_allow = [\"a.com:443\"]\n", 2, "egress_allow");
    // The shipped template parses (empty egress_allow, the new comments).
    _ = try f.ok(c.default_template);
}

test "d5-migrate: config set agents.claude on the [agents.claude] command form edits that key" {
    var ar = std.heap.ArenaAllocator.init(t.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    var d: c.Diag = .{};
    const out = try c.setText(a, "[agents.claude]\ncommand = \"/old\"\n", "agents.claude", "/new", &d);
    try t.expectEqualStrings("[agents.claude]\ncommand = \"/new\"\n", out);
    const cfg = try c.parse(a, out);
    try t.expectEqualStrings("/new", cfg.agents.claude);
}

test "dx-sched: [scheduler] policies, [scheduler.external], [scheduler.reserved.<name>]" {
    var f = Fx.init();
    defer f.deinit();
    try t.expectEqual(c.Policy.@"fair-share", (try f.ok("")).scheduler.policy);
    inline for (.{ "priority", "deadline", "bin-packing", "reserved" }) |p| {
        const cfg = try f.ok("[scheduler]\npolicy = \"" ++ p ++ "\"\n");
        try t.expectEqualStrings(p, @tagName(cfg.scheduler.policy));
    }
    const ext = try f.ok("[scheduler]\npolicy = \"external\"\n[scheduler.external]\nsocket = \"/run/s.sock\"\ntimeout = \"500ms\"\n");
    try t.expectEqualStrings("/run/s.sock", ext.scheduler.@"external.socket");
    try t.expectEqual(@as(u64, 500), ext.scheduler.@"external.timeout_ms");
    try f.bad("[scheduler]\npolicy = \"external\"\n", 2, "needs [scheduler.external] socket");
    try f.bad("[scheduler.external]\nsocket = \"rel.sock\"\n", 2, "absolute unix socket path");
    try f.bad("[scheduler.external]\ntimeout = \"5s\"\n", 2, "10ms..2s");
    try f.bad("[scheduler]\npolicy = \"lottery\"\n", 2, "one of:");
    const r = try f.ok(
        \\[host]
        \\memory = "4GiB"
        \\[scheduler]
        \\policy = "reserved"
        \\[scheduler.reserved.team-a]
        \\owner = 1001
        \\memory = "1GiB"
        \\cpu_weight = 400
        \\[scheduler.reserved]
        \\small = { memory = "512MiB" }
        \\
    );
    try t.expectEqual(@as(usize, 2), r.scheduler_reserved.len);
    try t.expectEqualStrings("team-a", r.scheduler_reserved[0].name);
    try t.expectEqual(@as(?u32, 1001), r.scheduler_reserved[0].owner);
    try t.expectEqual(@as(u64, 1 << 30), r.scheduler_reserved[0].memory);
    try t.expectEqual(@as(u32, 400), r.scheduler_reserved[0].cpu_weight);
    try t.expectEqual(@as(u64, 512 << 20), r.scheduler_reserved[1].memory);
    // Round trip through writeToml.
    var aw: std.Io.Writer.Allocating = .init(f.a());
    try c.writeToml(&r, &aw.writer);
    try t.expectEqual(@as(usize, 2), (try f.ok(aw.written())).scheduler_reserved.len);
    try f.bad("[scheduler.reserved.x]\nmemroy = \"1GiB\"\n", 2, "unknown reservation key");
    try f.bad("[scheduler.reserved.big]\nmemory = \"1TiB\"\n", 0, "reservations must fit the pool");
    try f.bad("[scheduler.reserved.Bad]\nmemory = \"1MiB\"\n", 0, "a reservation name is");
}

test "c4-gc: [gc] defaults, parse, validation, round trip" {
    var f = Fx.init();
    defer f.deinit();
    const d: c.Config = .{};
    try t.expect(d.gc.enabled);
    try t.expectEqual(@as(u32, 30), d.gc.transcript_keep_days);
    try t.expectEqual(@as(u64, 256 * MiB), d.gc.transcript_max_bytes_per_instance);
    try t.expectEqual(@as(u32, 7), d.gc.closed_session_keep_days);
    try t.expectEqual(@as(u64, 3_600_000), d.gc.interval_ms);
    const cfg = try f.ok(
        \\[gc]
        \\enabled = false
        \\transcript_keep_days = 3
        \\transcript_max_bytes_per_instance = "64MiB"
        \\closed_session_keep_days = 1
        \\interval = "5m"
        \\
    );
    try t.expect(!cfg.gc.enabled);
    try t.expectEqual(@as(u32, 3), cfg.gc.transcript_keep_days);
    try t.expectEqual(@as(u64, 64 * MiB), cfg.gc.transcript_max_bytes_per_instance);
    try t.expectEqual(@as(u32, 1), cfg.gc.closed_session_keep_days);
    try t.expectEqual(@as(u64, 300_000), cfg.gc.interval_ms);
    try t.expect(c.diff(&d, &cfg).gc);
    var aw: std.Io.Writer.Allocating = .init(f.a());
    try c.writeToml(&cfg, &aw.writer);
    const again = try f.ok(aw.written());
    try t.expect(!c.diff(&cfg, &again).any());
    try f.bad("[gc]\ninterval = \"500ms\"\n", 2, "gc.interval must be at least 1s");
    try f.bad("[gc]\ntranscript_keep_days = -1\n", 2, "transcript_keep_days");
    _ = try f.ok("[gc]\ncompress = true\n");
    try t.expectEqual(@as(usize, 1), f.d.warnings.len);
}

test "p6-iso: [isolation] backend is namespaces or extension:<name>" {
    var f = Fx.init();
    defer f.deinit();
    const d = try f.ok("");
    try t.expectEqualStrings("namespaces", d.isolation.backend);
    const e = try f.ok("[isolation]\nbackend = \"extension:fc-vm\"\n");
    try t.expectEqualStrings("fc-vm", c.isolationExtension(e.isolation.backend).?);
    try f.bad("[isolation]\nbackend = \"gvisor\"\n", 2, "isolation.backend must be");
    try f.bad("[isolation]\nbackend = \"extension:\"\n", 2, "isolation.backend must be");
    try f.bad("[isolation]\nbackend = \"extension:a/b\"\n", 2, "isolation.backend must be");
}
