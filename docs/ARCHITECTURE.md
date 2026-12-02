# Pelican Core (codename Project Sail): architecture

> Status: the design behind v0.1.1. Most of it is built; sections that describe later work say so. Numbers are stretch targets, not measurements, unless a section says it measured them. The current positioning (a programmable execution runtime, an instance is an environment) is [ADR 0002](adr/0002-programmable-runtime.md).

Sail aims to be the **Pi of self-hosted agent execution infrastructure**: a minimal, extensible, event-driven execution runtime written entirely in Zig. It can run thousands of persistent coding-agent instances within a hardware budget the user sets.

Users don't provision a server for every agent. Sail turns the resources of an existing VPS into a shared pool of isolated execution environments.

## 1. Related projects

| Project | Relevant capability | What Sail should learn |
| --- | --- | --- |
| [Boat.dev](https://boat.dev/) | Persistent Linux environments, agent control APIs | Developer experience, instance management |
| [Pi](https://pi.dev/) | Minimal, extensible coding-agent harness | Extension architecture, user-controlled workflows |
| [Agent OS](https://github.com/adaptivecontext/agent-os) | Lightweight agent environment on Wasm and V8 isolates | Startup speed, memory efficiency |
| [AgentENV](https://github.com/kvcache-ai/AgentENV) | Self-hosted agent environments, snapshot restore | Fast hibernation, image management |
| [OpenSandbox](https://github.com/opensandbox-group/OpenSandbox) | Open-source execution infrastructure for agents | Runtime APIs, environment management |
| [Daytona](https://github.com/daytonaio/daytona) | Elastic coding-agent sandboxes | Resource management, parallel execution |
| [Anthropic Sandbox Runtime](https://github.com/anthropics/sandbox-runtime) | OS-level command isolation without containers | Running native tools without a hypervisor |
| [AgentFS](https://github.com/tursodatabase/agentfs) | Persistent, queryable agent filesystems on SQLite | Portable workspace state, snapshots |
| [nono](https://github.com/nolabs-ai/nono) | Capability-based sandboxing for coding agents, no container or VM | Isolation model |

Agent OS reports about 6 ms cold starts and about 131 MB for a full Pi coding-agent workload. Those numbers are reported by the project and come from a different execution model. They still show why Sail should not boot a full Linux distribution per instance.

**Naming:** the public name is **Pelican Core**. "Project Sail" is the internal codename only, because Sail Research runs a directly competing product called Sailboxes (persistent agent environments billed by CPU, memory and storage use). In this doc, "Sail" means Pelican Core, and the `sail` CLI and cgroup names are working names.

## 2. Host-controlled resource budget

Sail never assumes it owns the whole server. The operator decides exactly how much hardware Sail may use.

```toml
[host]
memory = "6GiB"
cpu = 3.0
storage = "60GiB"
swap = "2GiB"
network_bandwidth = "100Mbps"

[runtime]
max_instances = 1000
max_active_instances = 64
max_pending_events = 100000
data_dir = "/var/lib/sail"

[instance]
memory_default = "1GiB"
memory_min = "32MiB"
memory_max = "4GiB"
memory_elastic = true
cpu_weight = 100
storage_max = "5GiB"
pids_max = 4096             # cgroup pids.max per instance
swap_max = "0"              # cgroup memory.swap.max; "0" = no swap

[scheduler]
policy = "fair-share"
memory_high_watermark = 0.85
memory_low_watermark = 0.65
preemption = true
cross_owner_preemption = false   # true lets preemption stop another user's instance

[hibernation]
enabled = true
idle_timeout = "5m"          # no CPU or IO activity this long -> hibernate
hibernate_on_await = true
compression = "lz4"
lazy_restore = true

[security]
network = "deny"        # "deny", "allow" (egress proxy) or "host" (legacy, not isolated)
egress_allow = []       # network = "allow": hosts the proxy may reach; [] = any public host
egress_max_connections = 512   # proxied connections open at once, all instances
privileged = false
```

Storage (src/daemon/storage.zig, src/store/quota.zig): `instance.storage_max`
and `instance.inodes_max` cover an instance's `workspace/` and `upper/`
(+ `work/` under a project quota). The daemon probes the data filesystem at
startup and never assumes: **hard** = ext4/XFS `prjquota` (root only; one
project id per instance with PROJINHERIT, quotactl block + inode limits,
usage read back from the kernel); **soft** = an incremental scan (one
instance at a time, an entry budget per tick, openat per level, st_blocks,
hard links once, no symlink follow, plus unlinked-but-open files from
/proc/<pid>/fd), failing closed when it cannot finish; between scans a
write watch (the server's fast_tick: cgroup io.stat wbytes + memory.stat
file_dirty, 50 ms while writing) rescans an instance at once when it has
written a quarter of its headroom, and an instance in an agent turn counts
as running. Both mechanisms cover every instance-writable tree
(storage.trees: upper, work, workspace, the agent home, light tmp); hard
mode tags missing trees at admission and re-tags existing ones at each
daemon start (never a multi-link regular file: another link may be a host
file; it and pre-existing symlinks/fifos/devices are charged to the
instance by the daemon instead, quota.Untagged). The write watch pass is
bounded (counter reads only, a read budget with a rotating cursor, 256 scan
entries per pass) and stops are requested and confirmed on later ticks
(cgroup.freeze without waiting, turn SIGKILL checked on later ticks); only
the no-cgroup eviction (rootless without delegation) still reaps the killed
process in place (normally a few ms, at most 2 s). Over a limit the
instance is frozen (cgroup.freeze, ownership recorded so only storage thaws
it, across daemon restarts) or, with no cgroup, evicted, and exec / resume /
launches / action execs / growing writes are refused (a running exec is
killed and answered "instance frozen: storage limit exceeded" via the
backend's exec_stop: every exec starts in its own child cgroup
`<instance>/exec-<seq>` (CLONE_INTO_CGROUP; the instance's program stays in
the instance group, no controller is enabled below it, so its limits still
cover every exec), and the stop writes that child's cgroup.kill, which
reaches every process the exec started, setsid or double fork included,
with no pid involved. Without a cgroup (rootless, no delegation) the stop
falls back to the exec's session inside its pid namespace, each pid pinned
by a pidfd before it is checked and signalled; a process that called
setsid() itself escapes that fallback. Empty exec groups are removed when
the next exec starts) until a scan finds it
under (`instance.storage_exceeded` / `instance.storage_ok`); RLIMIT_FSIZE
= storage_max is a per-file backstop (root: soft = hard). `host.storage`
admits spawn/resume against the measured total (reserve = current usage,
not storage_max: storage is overcommitted like memory) and, at runtime,
stops the instances that grew most past their reservation while the total
is over (`host.storage_exceeded`). A reload applies new limits at once and
fails loudly if a project quota change is refused.

Byte sizes take units: `K`/`M`/`G`/`T` and `KiB`/`MiB`/`GiB`/`TiB` are binary
(`"512M"` and `"1G"` are 512×1024² and 1024³ bytes); `KB`/`MB`/`GB`/`TB` are
decimal (`"512MB"` is 512×1000² bytes), as in cgroup `memory.max`.

Settings can be edited while Sail runs. Existing workloads are reconciled safely, with no full restart:

```sh
pelican config set host.memory=6GiB host.cpu=3 instance.memory_max=4GiB   # checks, writes, reloads
pelican config reload                                                       # after a hand edit
```

A reload says `config reloaded` only when every changed setting is live;
otherwise it names each one that is not (a cgroup controller not delegated,
or a setting read only at startup) and exits non-zero. INSTALL.md lists what
each setting does on reload.

## 3. Global elastic memory governor

Worked example: an 8 GiB VPS with 75% given to Sail gives a 6 GiB budget and leaves 2 GiB for other services. Take out 128 MiB for the runtime and assume an average of 256 MiB per active instance: about 23 instances can be active at once. The other 977 of 1,000 persistent instances sleep or wait in a queue. Real capacity also depends on CPU, storage, concurrency limits and how workloads behave.

A parent cgroup enforces the budget, with one child cgroup per instance:

```
Host
└── sail                  6 GiB aggregate limit
    ├── runtime
    ├── instance-001      128 MiB used
    ├── instance-002      2.4 GiB used
    ├── instance-003      64 MiB used
    └── instance-004      Hibernated
```

The governor splits memory using pressure signals (PSI), actual use and instance priority. cgroups v2 already provide adjustable memory limits, pressure-based throttling and hierarchical accounting. Sail puts its own policy on top.

### Turn admission (card a2-admit, ADR 0001)

Agent instances hold no process between turns, so their count is bound by
turn rate, not memory. The governor admits turns: only K run at once.

```
K = min( (host.memory - daemon) / m_live , CPUs x T_turn / c_turn )   # or [governor] max_live_turns
```

- `src/governor/admit.zig` (pure): `limit` (K and which bound binds), the
  `Learner` (m_live, c_turn per agent kind, T_turn, from successful turns
  only; each sample clamped to a band around the spike prior, then to /4..x4
  of the estimate, folded in as an EWMA of log values (1/4), so one outlier
  moves an estimate by at most 1.41x; an instance that gave some of the last
  8 samples weighs less; T_turn is wall time minus the turn's CPU stall, so
  contention cannot inflate K), the `Gate` (cpu.pressure and memory.pressure
  **full** avg10 of the pelican cgroup, hysteresis down to 3/4 of each max;
  unknown or malformed PSI counts as pressure; the memory reservation
  `committed + what live turns may still grow into + reservation <= high
  watermark`, and `outstanding + reservation <= headroom` (min of
  `memory.max - committed` up the pelican cgroup's ancestors), which binds
  the first turn too; `active_cap`: a turn that would make its instance a
  resident (agent-only, no program, or evicted) waits while
  `max_active_instances` residents exist, since the governor would
  otherwise evict an idle resident for it; with no turn live one may start
  whatever the PSI, and past the active cap only if the resident the
  governor would evict for its slot has been idle 60 s or more
  (`active_cap_recent`, a churn damper); `cpu_oversubscribed`: while the
  pelican cgroup's cpu.pressure `some` avg10 is at or over 80% (resume
  under 60%) and live turns are at or over K's learned CPU term `k_cpu`, no
  new turn starts. Auto K never exceeds `k_cpu`, so the guard binds only an
  explicit `max_live_turns` set over it; it is off with
  `cpu_pressure_max = 0`), and the `Queue` (FIFO per instance,
  round-robin across instance names, bounded; `heads` lists the candidates
  in that order; a head refused for its kind or for `active_cap` is skipped
  so the next instance's head may go).
- PSI `full`, not `some` (card jf2-admit2; kernel
  `Documentation/accounting/psi.rst`): `some` is the share of time at least
  one task of the group waited, `full` the share during which all its
  non-idle tasks stalled at once. On a shared VPS the pelican cgroup's
  `some` is mostly the neighbours' load (the 200-agent density test held
  live turns at 1 with 95 queued and had to run with the gate off). Memory
  `full` is real thrashing. CPU `full` at the cgroup level (reported since
  5.13; only the system-level value is undefined) is a starvation signal:
  time when every runnable pelican task waited for a CPU, so more turns
  would only queue. It is not "the pool is oversubscribed": while any one
  pelican task runs, `full` stays 0, so a pool whose own turns occupy every
  CPU can read `full` near 0 (8 busy threads on 4 CPUs of the busy test
  host: some 56%, full 17%). Over-commit made by Pelican itself is bound by
  K's CPU term and, for an explicit `max_live_turns`, by the `some`-based
  oversubscription guard above. "pelican `some` minus host `some` (/proc/pressure/cpu)" was
  rejected: the host figure includes Pelican's own waiting tasks, so
  contention Pelican makes raises both and the difference stays near zero
  (4 busy threads: pelican some 31%, host 52%). A cgroup cpu.pressure
  without a `full` line (kernel < 5.13) falls back to `some`.
- Committed memory (`cgroup.parse.committed`): `memory.current` less the
  clean part of the file LRUs, `active_file + inactive_file - file_dirty -
  file_writeback` floored at 0. Clean page cache is dropped before the
  kernel OOM-kills anything under `memory.max`, so counting it refused
  claude turns under load that would have fit. Dirty and writeback cache
  cannot be dropped until written out (under a hard limit the writer
  stalls first), and `slab_reclaimable` shrinks only at the shrinkers'
  pace, so both stay counted, with shmem/tmpfs (swap-backed, on the anon
  LRU), kernel stacks, page tables and anything else `memory.current`
  charges; a key missing from memory.stat is not subtracted (fail safe).
  Turn admission (headroom, watermark, the runtime's share, each live
  turn's use of its reservation) and the governor's accounting (each
  instance's `memory_committed`, the base/parent readings that credit
  evictions) use the same definition. Two things use raw `memory.current`
  instead: the elastic split, which compares it with `memory.high` as the
  kernel does, and the staged parent `memory.max` shrink, which lands only
  once a fresh raw parent sample (`Snapshot.parent_memory_raw`) is under
  the target, so the kernel is never asked to reclaim to a limit it cannot
  reach. A victim's `freed` bytes are a projection (logged as "expected to
  free ~X MiB"); nothing is admitted on them until a fresh parent reading
  shows the memory gone.
- `src/daemon/admission.zig` measures: the pelican cgroup's PSI,
  committed memory and `cpu.max`; each turn's cgroup `cpu.stat usage_usec`,
  `cpu.pressure` full total and `memory.peak` (above its value at the start;
  else the sampled max of `memory.current`) at start and end.
  `turn.zig` reports each turn's start and end.
- The server owns the queue (connections, prompts): a `turn` is checked,
  queued with its instance's identity (`created_ms`, owner), and started
  when the backend reports a slot (`turn_slots`). Dispatch runs in the loop
  after reads and EOFs (on arrival, when a turn ends, every tick), never
  inline in a request. Each entry is re-checked first (`turn_check`):
  destroyed, replaced, re-owned, hibernated or storage-stopped instances and
  entries past `queue_timeout` (read live) are dropped with an error, never
  run. When the first head is refused only for its kind's memory, the next
  heads (up to 16) are tried. Disconnect cancels unless `--detach`; a
  connection with a queued turn is not idle.
- In the elastic memory governor an instance with a live turn is `running`:
  evicted after idle and awaiting ones, never preempted while preemption is
  off.
- The reservation is a floor, never a ceiling (card jf2-mem; the chaos
  judge saw 24 turns whose tool touched 120 MiB sit at memory.high = their
  reservation, 19 timing out at 300 s; fix round r181). Six parts:
  1. Live turns are demanding: before any fair share or `lend_reserve`, the
     elastic split (`root.zig` step 6a) shares the room over the live
     turns' floors (`Instance.live_since_ms`) in proportion to each one's
     unmet need, `current + max(current/4, 64 MiB)` up to its max, less its
     floor: every live turn gets its floor plus a fair slice (oldest-first
     starved the newest turns at their floors). With room the fair share
     then takes them to memory_max; idle residents keep only their minimum.
  2. Live-turn invariant (step 6b), every plan: Σ live turns' memory.high
     + Σ other residents' max(memory_min, usage) + overhead ≤ parent
     memory.max − lend_reserve. The overhead is measured: the raw parent
     charge minus the resident instances' raw charge (the daemon, helpers,
     cache reparented from evicted instances). Live highs that do not fit
     are cut, the ones hysteresis retained above their split value first
     (even inside their cooldown: hysteresis may not spend the cushion),
     then proportionally toward their floors; floors are never cut, what
     they alone exceed is `Plan.live_short`. A failed raw parent read keeps
     the last measured overhead and lands no parent shrink that tick; the
     daemon re-reads the raw charge after writing child limits and lowers
     the parent memory.max only if it already fits. In overcommit mode an
     instance's memory.max may sit above its memory.high (up to the room
     the other residents' minimums leave): the invariant binds the highs
     only, so the residual risk is an instance running past its high
     (memory.high throttles, it does not cap) while the others hold theirs;
     if the parent then reaches its memory.max the kernel OOM-kills one
     whole instance (oom.group), which the governor accounts. Strict mode
     has no such residual (Σ memory.max ≤ pool − parent_reserve).
  3. Growth (`admission.sample`, every tick): the turn's need is the
     sampled max of its committed memory; past its reservation the
     reservation grows in place to that peak plus 1/8
     (`admit.grownReserve`, at most memory_max), which raises the
     outstanding growth admission counts, so new turns hold. The governor
     floor stays the admitted reservation (6a/6b give the growth).
  4. Learning: a successful turn folds its peak, CPU and wall into the
     learner (`observe`); a turn that ends otherwise (failed, stalled,
     timed out) teaches memory once, with its final peak
     (`observeLive`, raise only): never one step per growth. Estimates
     decay toward the priors with a 6 h half-life of wall time, at load
     and before every update. The learner is saved to
     `<data_dir>/admission.json` (tmp + fsync + rename, at most every 5 s
     and at stop) and loaded at start: opened O_NONBLOCK | O_NOFOLLOW
     beneath the data dir, read only when it is a regular file owned by
     the daemon's user and not group/other-writable, its values clamped to
     the band `observe` allows and its counters to 2^40; a bad file is
     ignored.
  5. Priors are measured: memory.peak of a real CLI turn (mock LLM, one
     tool call) on the agent image, claude 120-121 MiB and codex 29-34 MiB,
     plus 40 MiB for tools: 160 / 72 MiB. Priors are still guesses about
     the workload: while a kind has fewer than `cold_turns` (4) finished
     turns its turns reserve the instance's memory_max
     (`Learner.reserveFor`; an explicit turn_memory_estimate is trusted).
     Any reservation, cold or learned, is then held to what zero live
     turns would leave (`admit.zeroLiveRoom`: the floor pool less the
     non-turn residents' floors, and the parent headroom plus what live
     turns commit, less lend_reserve), never below the prior
     (`admit.clampReserve`): with memory_max = host.memory a cold kind
     could otherwise never start its first turn, nor produce the samples
     that warm it.
  6. Stall detection (`admit.Stall`): a turn counts as stalling while the
     POOL blocks its growth (its memory.high under both its memory_max and
     its applied memory.max), its user CPU is under 10% of one CPU (reclaim burns system time; that is no progress), and it
     presses on memory.high (`memory.events high` rose since the last
     tick, or memory.pressure full avg10 ≥ 40%). A turn waiting on the
     model uses little CPU too but presses on nothing. 20 s publishes
     `<instance>.turn.stalled`; at 120 s the turn's tree is killed and it
     fails with `turn stalled: out of memory headroom (pool X MiB,
     instance ...)`, but only once no idle resident could be evicted and
     no older live turn holds room over its usage (the split hands that
     over first).
  Order under pool pressure: grow live turns → evict/park idle residents
  (the pressure step) → hold new turns (admission) → fail a stalled turn. `src/governor/sim.zig` `TurnWorld` replays 1,500 agents on the spike
  box (2 CPUs, 1.5 GiB): CPU binds near K = 10, no thrash, bounded waits.

### Governor limit model

Condensed from the doc comments in `src/governor/root.zig` (top of file,
`Settings`, `HardLimitMode`), which stay the source of truth. The governor is
pure: it turns a snapshot into a `Plan`, and the daemon applies it.

Two knobs, two jobs:

- **`memory.high` is the elastic soft control.** The split gives each
  resident its guaranteed `memory_min`, then a weighted fair share of demand,
  and lends leftovers to busy instances, always keeping
  `sum(memory.high) <= pool` and each value in `[min, max]`. Throttling and
  reclaim keep the tree inside the budget without killing anything.
  Hysteresis (a deadband plus a per-instance cooldown on decreases) stops
  flapping.
- **`memory.max` is the hard cap**, chosen by `Settings.hard_limit_mode`:
  - `overcommit` (default): per instance
    `max = min(instance max, pool - sum(other residents' memory_min))`, never
    below its own `memory.high` or its current usage. The sum of maxes may
    exceed the pool. Rare, accounted single-instance OOM kills are the price
    of letting idle headroom be used.
  - `strict`: `sum(memory.max) <= pool - parent_reserve` (default 256 MiB)
    at all times. Caps are `memory.high` plus a weighted share of the slack;
    caps of victims still being torn down count against the total. The
    parent cannot OOM; an instance that cannot reclaim under its own max is
    OOM-killed alone.

Parent cgroup: `memory.max = pool`, `memory.high = pool - parent_headroom`
(default 128 MiB), so the whole tree throttles before it reaches the hard
limit. Raising the parent max is immediate. A shrink is staged: children
follow the new pool at once and the parent `memory.high` drops at once, but
the parent `memory.max` drops only once a fresh charge reading is at or under
the new pool (`Plan.pending_parent_max` carries the target meanwhile). If it
does not converge within `shrink_converge_ticks`, the governor evicts by
policy (preemption on) or reports `shrink_blocked`.

OOM containment: every instance cgroup has `memory.oom.group = 1`, so a
parent or instance OOM kills exactly one whole instance, never the host or
the daemon. The governor sees it in `memory.events` (`oom_kill`), evicts the
instance (reason `oom_killed`) and counts it.

Admission: spawn and resume requests queue by policy order with aging.
Rejections carry a reason: `admission_disabled` (`max_active` is 0),
`never_fits`, `starved_timeout` (the head waited past `head_timeout_ms`
without room, and always at twice that), and `Plan.slot_shortfall` reports
when the resident count would exceed `max_active`.

Apply order (daemon): **evict → limits → admits → parent.** `Plan.limits`
lists `memory.max` decreases before increases, so applying it in order never
exceeds the total, and admits land only after room was made.

### Scheduler policies (card dx-sched, ADR 0002 §5, `[scheduler] policy`)

`governor.Policy` (src/governor/policy.zig) decides two things and nothing
else: **ordering** (which queued spawn/resume and which queued turn goes
next, which resident is evicted first) and **weights** (how the elastic split
shares discretionary memory, plus optional extra floors). The core clamps
every output to its invariants: memory.high in [min, max], Σ floors and Σ high
within the pool, pinned instances never victims, eviction only among what the
core already marks evictable, every turn still passes the admission memory
checks (`Gate.decide`). The turn queue takes the policy's `turnBefore` hook in
`admit.Queue.headsOrdered`/`ranksOrdered`; ties keep the v0.2 round-robin.

| policy | ordering | weights / floors |
|---|---|---|
| `fair-share` (default) | v0.2 byte for byte: spawns priority then FIFO, turns round-robin, idle LRU evicted first | cpu_weight × priority |
| `priority` | highest profile `priority` first (turns age one step per 30 s); lowest priority evicted first | 4× per 64 priority steps |
| `deadline` | turn/spawn `deadline_ms` earliest first; no deadline = due 5 min after queueing, and that also caps far deadlines (starvation guard) | fair-share |
| `bin-packing` | largest request first (turns by expected reservation; the pump tries the next head when one does not fit); eviction frees the most inside a tier | fair-share |
| `reserved` | reserved owners'/profiles' work first; their instances evicted last | `[scheduler.reserved.<name>]` memory split over the matching residents as extra floors (dropped whole if they would pass the floor pool), `cpu_weight` as least weight; turn admission counts the floors, so they are never lent to another owner's turn |
| `external` | the last accepted proposal (`turn_order`, `admit_order`, `evict_order`) | proposal `weights` clamped to 1..10000 |

`external` (src/governor/external.zig pure, src/daemon/sched.zig I/O): once
per governor tick the daemon connects (non-blocking) to `[scheduler.external]
socket` and sends one JSON line `sched.snapshot` (budget, instances with owner/
profile/state/tier/priority/memory, queued spawns, queued turns; no prompts,
env or paths), then goes on: the exchange is asynchronous. A later tick reads
the one line `sched.propose` if it has arrived and applies it (to the ids of
the snapshot it answers); a request still unanswered after `timeout` (≤ 2 s,
256 KiB cap,
≤ 4096 ids per list). Unknown ids are dropped, duplicates keep their first
place, unranked ids follow in fair-share order, stale epochs, wrong types,
oversized or late replies are refused whole and fair-share decides until the
next accepted proposal. A proposal never sets limits, the budget, K or
max_active. `status.scheduler` and the `pelican_scheduler_*` metrics show the
policy and the last exchange. One request is in flight at a time; a
reply for another epoch is stale and dropped, and a request that timed out is
closed (its late reply is never read). Known limit: a reservation holds memory only while a
matching instance is resident (an owner with nothing resident lends it).

### Park ladder (v0.4, `[governor]`)

For instances with a live program (a dev server, an interactive session)
that go idle. Per-turn agents have no process between turns and are never
parked mid-turn (a turn starting on a parked instance wakes it first).
Policy: `src/governor/park.zig` (pure, unit-tested). Kernel helpers:
`src/cgroup/park.zig`. Wiring: `src/daemon/park.zig`. Numbers: ADR 0001.

| rung | when | what | cost to undo |
| --- | --- | --- | --- |
| parked | idle ≥ `park_after` | `cgroup.freeze` | thaw, ms |
| reclaimed | idle ≥ `reclaim_after`, swap usable | `memory.reclaim` while frozen: the heap goes to swap, resident drops to a few MB | prefetch, then thaw |
| live | wake: `exec`, `turn`, `resume`; or parking no longer allowed (turned off, `no_park`) | reclaimed + `prefetch = true`: `process_madvise(MADV_WILLNEED)` over every private writable mapping while still frozen, wait until most of it is resident (bounded 5 s), then thaw | — |

Spike: wake of a reclaimed agent 36 s → 2.6 s with prefetch. Reclaim is
skipped when the host has no free swap or `instance.swap_max` is 0 (the
freeze stays). Reclaim never stalls the loop: `memory.reclaim` is written in
16 MiB chunks from the fast tick (every 50 ms while a reclaim runs), at most
a 20 ms budget of writes per pass across all instances, each write sized to
what is left of it at the measured rate. The budget is soft: one
`memory.reclaim` write blocks in the kernel until done and can take 40-120 ms
under swap contention, so a pass is bounded by the budget plus one write
(the e2e asserts ≤ 250 ms per pass; the daemon logs the longest pass). A hard
20 ms bound needs the writes on a worker thread the loop polls (follow-up).
While park reclaims or wakes an instance, and for 20 s after (PSI avg10
decay; the window restarts while the woken program still stalls reading its
memory back, by its own memory PSI, for up to 60 s after the wake), the parent's memory PSI is largely park's own swap traffic
(`memory.reclaim` stalls its writer, the read-back stalls on swap-in): the
governor does not evict that instance for PSI alone (park grace); used memory
over the high watermark or guarantees over the pool still evict it, and the
daemon logs each eviction with its inputs (used, watermark, PSI). Only a reclaim that freed memory
is reported `reclaimed`; a failed write or zero bytes freed leaves the
instance `parked` (frozen) and is not retried until its next wake.

- **Launch rule.** Nothing is started in a frozen group. `exec`, `turn`,
  `resume` and actions into a running program wake a parked instance first;
  a failed thaw refuses them ("instance could not be woken: ..."), and so
  does a group still frozen afterwards (`cgroup.freeze` 1 or `cgroup.events`
  frozen 1: storage, or another owner). A wake puts memory.high back at the
  governor's live share before the prefetch: for 10 s after a wake the plan
  sees it at its size when parked (never its shrunken resident set), without
  its swap-in pressure.

- **Before eviction.** The daemon runs the ladder each tick *before* the
  governor plans. Under memory pressure (usage at the high watermark, or PSI
  full at `evict_psi_full`) an instance idle for `park_after` is parked and
  reclaimed at once, and a parked one reclaimed at once, so the plan sees
  the freed memory and evicts only what reclaim could not cover. Parked
  instances reach the governor as state `frozen`: exempt from
  `idle_timeout` hibernation, and in fair-share's eviction order after idle
  and awaiting ones (their heap is mostly on swap; evicting them frees the
  least).
- **Freeze ownership.** `cgroup.freeze` is one bit with two owners: storage
  (over quota) and park. Each records its own claim; the bit goes to 0 only
  when neither holds it. A wake never thaws a storage freeze, and a storage
  release never thaws a parked instance; `resume` with a storage co-owner
  reports "still frozen by storage limit". Park fsyncs its marker
  (`park-frozen` in the instance dir) before it freezes, and parks nothing
  when the marker cannot be written. At startup both owners' markers are
  read back before any storage settle or wake: a frozen group with the park
  marker is parked again (with parking off, the first tick wakes it); a
  marker whose group is not frozen (the daemon died between marker and
  freeze, or between thaw and unlink) is dropped. A parked program that
  exits or is OOM-killed is parked no more (its emptied group is thawed
  unless storage holds it). Park never claims a group frozen by anyone else.
- **Status and events.** `list`/`status` show state `parked` or `reclaimed`
  and the resident memory; the list row also carries `park` and
  `swap_bytes`. Events: `instance.parked` (`stage` parked|reclaimed,
  `resident`, `swap`) and `instance.woken` (`reason`, `wake_ms` from the
  wake request to thawed, `reclaimed`, `prefetch`, `prefetched`,
  `resident`).
- **Prefetch rights.** `process_madvise` on another process needs
  CAP_SYS_NICE: root has it; a rootless daemon gets EPERM and logs once that
  wake pays swap-in faults.

## 4. Pi-inspired minimalism

The core provides only these primitives:

| Primitive | Purpose |
| --- | --- |
| `spawn` | Create an isolated instance |
| `exec` | Run a command |
| `read` | Read files |
| `write` | Write files |
| `emit` | Deliver an event |
| `await` | Wait for an event |
| `checkpoint` | Persist execution state |
| `hibernate` | Release compute resources |
| `resume` | Restore an instance |
| `fork` | Clone an environment |
| `destroy` | Remove an instance |

Everything else is an extension or a user-defined workflow. Sail requires no AI framework, model provider, dashboard, database service, agent hierarchy or orchestration method.

## 5. User-action-driven execution

Sail doesn't decide how agents behave. Users define the actions and conditions that drive instances:

```toml
[actions.review]
on = "github.pull_request.opened"
instance = "review-agent"
command = ["agent", "review"]
hibernate_after = true

[actions.fix]
on = "review.failed"
instance = "coding-agent"
command = ["agent", "fix"]
memory_max = "3GiB"

[actions.test]
on = "coding.completed"
instance = "test-agent"
command = ["make", "test"]
```

Actions can come from HTTP requests, Unix sockets, the terminal, schedules, extensions or other instances.

## 6. Extension system

| Type | Implementation |
| --- | --- |
| Native | Zig modules compiled into Sail |
| Portable | External executable speaking a versioned IPC protocol |
| Declarative | Actions, policies and workflows defined in config |

Extensions can register event handlers, custom schedulers, storage backends, model providers, agent adapters, network policies and resource allocation rules.

```zig
pub const Extension = struct {
    name: []const u8,
    version: u32,

    on_load: ?*const fn (*Context) anyerror!void,
    on_event: ?*const fn (*Event) anyerror!void,
    on_spawn: ?*const fn (*Instance) anyerror!void,
    on_sleep: ?*const fn (*Instance) anyerror!void,
    on_resume: ?*const fn (*Instance) anyerror!void,
    on_unload: ?*const fn () void,
};
```

This is a conceptual internal API. External extensions use IPC or a stable ABI, never Zig's internal struct layout.

## 7. Minimal coding environment

Sail doesn't boot an OS per agent. The plan is one minimal Linux host, with an isolated root filesystem per instance and native process execution:

```
sail-root/
├── bin/  lib/  usr/
├── dev/  proc/  tmp/
├── workspace/
└── runtime/
```

The base has a minimal shell, filesystem utilities, a Zig init program and an event interface. Language runtimes are optional layers:

```sh
sail image create minimal
sail image extend minimal --with node
sail image extend minimal --with python
sail image extend minimal --with rust
sail image extend minimal --with zig
```

Instances share read-only toolchain layers. Each one keeps its own writable workspace.

### The `agent` base image (v0.2)

`pelican image create agent` (alias `pelican image build --base agent`) builds the
rootfs that Claude Code and Codex turns run on. It is a single copied layer,
built from the host's own binaries: no downloads, no package manager.

| Part | Source | How |
|---|---|---|
| shell + coreutils | static busybox (`busybox-static`) | copy + applet links, as `minimal` |
| git, `git-remote-http(s)` | host git (`/usr/lib/git-core`) | copy + ELF closure (PT_INTERP + DT_NEEDED, from `elf.zig`) |
| ssh, rg | host, when present | copy + ELF closure; skipped with a warning if absent |
| CA certificates | `/etc/ssl/certs/ca-certificates.crt` | copy (one bundle file; its realpath must be under `/etc/ssl`, `/usr/share/ca-certificates` or `/etc/pki`, and it must be PEM certificates with no `PRIVATE KEY`) |
| C.UTF-8 locale, git templates | `/usr/lib/locale/C.utf8`, `/usr/share/git-core/templates` | copy |
| glibc compat libs (libm, libdl, librt, libpthread, libgcc_s, libstdc++) and claude's own closure | host lib dirs | copy, so a bound claude (a glibc Bun build) runs |
| `/etc/passwd`, `/etc/group` | generated | root (the instance user, uid 0 in its user namespace) with HOME `/workspace` |
| `/etc/gitconfig` | generated | identity `Pelican Agent <agent@pelican.invalid>`, `safe.directory` = `/workspace`, `/workspace/*` and `/home/agent` (never `*`), `init.defaultBranch=main`, CA bundle |
| `/etc/profile`, `/etc/environment` | generated | `LANG=LC_ALL=C.UTF-8`, `SSL_CERT_FILE`, `GIT_SSL_CAINFO`, `NODE_EXTRA_CA_CERTS` |
| `/opt/pelican/agents/{claude,codex}` | empty dirs | mountpoints for the agent CLIs |

On Ubuntu 24.04 the layer is about 36 MiB on disk. A hard cap of 128 MiB is
charged while files are copied, so a build that would pass it aborts mid-copy
and publishes nothing. Copies rather than binds keep
the image independent of host upgrades. They also mean the full rung needs no
image binds just to run git.

The claude and codex binaries are not in the image. Turns bind them read-only:
the claude release dir (`~/.local/share/claude/versions`, exec
`/opt/pelican/agents/claude/<version>`) and the codex vendor dir (the static musl
build behind the npm wrapper, exec `/opt/pelican/agents/codex/bin/codex`). The
same binds can be baked into a derived image with
`pelican image extend agent --with bind:/host/dir:/opt/pelican/agents/claude`.
`bind:` sources are resolved to their realpath at build time and, as root, must
sit on a root-owned, not group/other-writable chain (checked again at every
launch). A source is refused when it is `/`, `/root`, `/home` or a whole
`/home/<user>`; when it is, lies under, or contains `/proc`, `/sys`, `/dev`,
`/run`, `/var/run`, `/etc/ssh`, `/etc/sudoers.d`, pelican's config, data or
run dir, or the password files (`/etc/shadow`, `/etc/gshadow`, `/etc/sudoers`);
when a component of its path is a credential dir (`.ssh`, `.gnupg`, `.aws`,
`.kube`, `.docker`, `.config`, `.claude`, `.codex`); or when anything under
it is a unix socket, fifo or device node. The socket walk never follows
links and is bounded (200,000 entries, 32 levels; a bigger tree is refused).
It runs at build time only. The path rules are checked again at every launch.
Destinations under `/proc`, `/sys`, `/dev`, `/workspace` and `/runtime` are
refused. The full rung mounts every read-only bind (image dirs, the agent CLI dir)
recursively (`MS_BIND|MS_REC`, so a host submount such as the one systemd's
`ProtectKernelModules=yes` puts on `/usr/lib/modules` comes along instead of
making the bind EINVAL) and then sets read-only, nosuid and nodev on the
whole bound tree with `mount_setattr(AT_RECURSIVE)`, which only adds flags,
so flags the kernel locks on a copied mount stay (isolation
`Rootfs.binds`). The kernel locks those submounts in the instance's user
namespace (they cannot be unmounted there), so before the launch forks the
daemon reads its `/proc/self/mountinfo` and vets every mount below each
bind source (`isolation/submounts.zig`): proc, sysfs, devtmpfs, devpts,
mqueue, cgroup/cgroup2, securityfs, debugfs, tracefs, bpf, configfs,
fusectl, efivarfs, pstore, binfmt_misc, hugetlbfs, autofs and nsfs refuse
the launch, naming the mount, and a tmpfs or ramfs is walked (bounded) for
a socket, fifo or device node. Writable binds (the agent home, the
workspace) are never recursive, and any mount below their source refuses
the launch. A custom `bind:` source is also rescanned for sockets, fifos
and devices at every launch, mounts below it included. A bind whose source cannot be opened or mounted
fails the launch; the instance never starts without it.

Discovery of git, certs, claude and codex (with versions read from the
install layout, never by running them) lives in `platform/agents.zig`.
`pelican doctor` and the image builder both use it. Configured `[agents]
claude`/`codex` paths win. Otherwise PATH is searched, plus `~/.local/bin`
when not root. As root, only files owned by root (or by `SUDO_UID`) count.
Codex's `package.json` is opened `O_NOFOLLOW|O_NONBLOCK`, must be a regular
file and is read up to 256 KiB.

## 8. Performance-first design

One second is the most a normal startup may take. It is a ceiling, not the average to aim for.

| Operation | Target |
| --- | --- |
| Register dormant instance | < 1 ms |
| Dispatch in-memory event | < 100 µs |
| Start minimal sandbox, warm image | < 25 ms |
| Start minimal sandbox, cold image | < 100 ms |
| Resume serialized agent session | < 50 ms |
| Coding environment ready | < 500 ms |
| Initial sandbox overhead | < 10 MiB |
| Dormant instance metadata | < 16 KiB (excluding persisted state) |
| Persistent instances per node | 10,000+ |
| Sustained event throughput | 100,000 events/s |

How Sail gets there: direct Linux syscalls from Zig, an `io_uring`/`epoll` event loop, shared read-only filesystem layers, arena allocators for short-lived work, bounded queues with batched journal writes, lazily loaded metadata and memory, incremental checkpoints, and no extra background processes per instance.

Benchmarks must report these separately: raw sandbox start vs full agent start, durable vs in-memory event throughput, and serialized session restore vs full process restore.

## 9. Three levels of hibernation

| Mode | State kept | Memory released |
| --- | --- | --- |
| Suspend | Live process state stays in RAM | Partial or none |
| Hibernate | Process checkpoint + workspace | Most instance RAM |
| Evict | Durable agent session, events, workspace | All instance process RAM |

When an agent is waiting on an external event and doesn't need its native processes kept, eviction is the default, because it packs the most agents onto a host. Full process hibernation comes later, since it is much harder than resuming a session.

For Claude Code and Codex agents, eviction takes the form of per-turn exec: no process between turns, the CLI's own session resume on the next turn, and admission limited by CPU as well as RAM. Suspend is `cgroup.freeze` for short holds. The measurements and the reasoning are in [ADR 0001: agent density](adr/0001-agent-density.md).

**Lifecycle policies (dx-lifecycle, ADR 0002 §3).** Hibernation stays the mechanism; a per-instance policy picks which rungs and timers apply. `src/daemon/lifecycle.zig` resolves `[lifecycle.<name>]` (or a built-in mode name) at spawn, records it in the instance directory (`lifecycle`), and is the only writer of `governor.Instance.tier/park/idle_evict/idle_timeout_ms` (one `annotate` call in the snapshot builder). The governor's idle step honours `idle_evict` and the per-instance timeout; the park ladder parks only persistent instances (and those without a policy). Everything a policy does on its own runs in `lifecycle.tick` after the plan each daemon tick: ephemeral destroy (run ended, idle, `max_lifetime`), reactive and graceful-persistent idle hibernation, scheduled wake (`@every` on a grid anchored at spawn, or 5-field UTC cron) and sleep when the run ends, and graceful stops (SIGTERM to the instance's processes, then hibernate or destroy after `grace`). Timers are absolute wall times derived from the record, so a restart re-arms them. Resident instances are `pinned` (never a victim, counted in the non-evictable floor check at spawn); manual instances are never hibernated by idle and never auto-resumed. Pressure evictions stay the governor's for every mode except resident.

| mode | park | idle → | wakes on | run ends |
| --- | --- | --- | --- | --- |
| ephemeral | no | destroy | – | destroy (or hibernate with `keep_workspace`) |
| persistent | yes | hibernate | `limits.auto_wake` / request `wake` (v0.2) | keep |
| reactive | no | hibernate | turn, exec (`auto_resume`, default on) | keep |
| resident | no | never | – | keep |
| scheduled | no | – | each `schedule` tick | hibernate |
| manual | no | never | explicit `resume` only | keep |

## 10. Repository layout

The first design sketched a deeper tree (`core/`, `memory/`, `resources/`,
`networking/`, ...). The code that shipped is flatter: one directory per
module under `src/`, each with a `root.zig` as its only public entry point.

```
src/
  main.zig ctx.zig
  platform/ config/ cgroup/ isolation/ instance/ store/ events/ actions/
  governor/ protocol/ daemon/ client/ extensions/ images/ agents/ egress/ cli/
packaging/ scripts/ examples/ tests/{e2e,mock,soak}/ contrib/swarm/ docs/
```

[DEV.md](DEV.md) has the module map: what each directory owns and the seam
rules between them.

One project, one Zig codebase, one distributed binary that can launch its own worker processes.

## 11. Principles

- **Minimal:** primitives, not imposed workflows.
- **Extensible:** users control policies, actions and integrations.
- **Elastic:** instances borrow unused resources.
- **Persistent:** instances survive inactivity and runtime restarts.
- **Event-driven:** idle agents use no compute they don't need.
- **Self-hosted:** runs on ordinary Linux VPS infrastructure.
- **Fast:** starts execution in milliseconds.
- **Isolated:** each instance has its own filesystem, memory, processes and permissions.
- **Standalone:** no Docker, KVM, Firecracker, Redis or Kubernetes required.

**Network on the full rung:** every instance has its own net namespace (loopback up), except with the legacy `security.network = "host"`. With `"allow"` the daemon (src/egress) runs a per-instance proxy. Its listener is made in the launch's pre-start step, after the child's namespaces exist and before the program is released: a forked helper setns()es into the child's net namespace (and, when not root, its user namespace first), brings loopback up, binds `127.0.0.1:3128` and passes the listening socket back over SCM_RIGHTS, so the daemon's own threads never change namespace and the program can never run without (or ahead of) its proxy. One acceptor thread per instance and one thread per connection (at most 64 per instance and `security.egress_max_connections` per daemon, default 512; past either: 503; EMFILE/ENFILE on accept backs off 100 ms) parse an HTTP `CONNECT` head (8 KiB, 100 lines, 10 s deadline; absolute-URI `http://` is refused with 405, as forwarding it would need Host rewriting and per-request framing), check the host against `security.egress_allow`, resolve it with a small built-in resolver (/etc/hosts, then A + AAAA over UDP to the resolv.conf servers with random query ids, 5 s total, at most 16 addresses kept, no search domains, no TCP fallback; an answer counts only if it echoes exactly our question (name, type, class IN), and only records of the asked type whose owner is the name or a CNAME target reached from it count; names are decoded with 63-byte labels, 255 bytes total, compared as wire labels (a label containing '.' never matches two labels), and compression pointers that go backward and land on the start of a label already read; the resolver files are read with blocking reads outside the cancellable wait, and a partial last line of a hosts file over 64 KiB is dropped), drop special addresses (loopback, link-local/metadata, RFC 1918, CGNAT, ULA, multicast, and the host's own interface addresses from a netlink RTM_GETADDR dump cached 5 s for hits, while a "not a host address" answer always comes from a dump made for that check (a miss on the cache re-dumps); an interrupted dump (NLM_F_DUMP_INTR) or any lookup failure counts as a host address) unless an exact entry names the host, connect, and relay with a per-direction token bucket (`host.network_bandwidth`, also charged for tunnel bytes sent with the head; counted in bits, so a rate is never rounded above its cap, with the elapsed time clamped and multiplied in 128 bits (no overflow after a long idle); a rate under 8 bit/s moves one byte every 8/rate seconds). Every wait (head read, DNS, connect, write, relay, rate limit) polls one eventfd and has a deadline, so hibernate, destroy and exit stop the proxy, join its threads and close its fds in bounded time before the instance is untracked. The instance env gets `HTTPS_PROXY`/`HTTP_PROXY` (and lowercase) and `NO_PROXY`. Re-adopt after a daemon crash checks each instance's net namespace (full and light) against the config, by namespace identity (nsfs device + inode) over its complete cgroup.procs list: one process in the host namespace while `network` is not `"host"`, or processes split across namespaces, and the instance is refused (killed; resume starts it isolated). With `"allow"` the proxy is started again in exactly the verified namespace: the daemon pins a process with a pidfd, opens its `ns/net` once, checks the process is still alive and the fd's identity is the validated one (a reused pid cannot redirect the listener), takes the owning user namespace from that fd (NS_GET_USERNS), and the helper re-checks the identity on the fd it joins and after setns. If that or the proxy start fails, the instance is refused too, never adopted without its proxy. A rootless daemon restarted after a crash cannot rejoin its delegated cgroup (controllers enabled, children: EBUSY); started in the tree's own leaf `<delegated>/pelican/runtime`, it treats `<delegated>` as its delegated cgroup and re-adopts the tree, but only if the tree's deployment marker (`user.pelican.deployment` on `<delegated>/pelican`, the data dir, recorded when the tree is made) names this daemon's data dir; otherwise it refuses before moving or adopting anything, so a second deployment under the same uid cannot take over the first one's tree. The adopt scan pins each cgroup member (pidfd, membership checked on the pidfd, `ns/net` opened, still alive), skips members that exit, and binds the proxy through that pinned namespace fd. A light `deny` launch that got no net namespace (the host refused it; seccomp's no-sockets fallback) is recorded in its launch record before it runs, and re-adopt accepts its host namespace; `allow` never accepts it. An exec into a light `allow` instance without a pid namespace is refused (it could not join the instance's net namespace).

**dx-net (networks, forwards, projects, port forwarding):** the policy is per instance (`src/daemon/net.zig`: spawn `network` record, profile, `[instance.network]`, legacy `[security]`), and every path is a userspace relay (`src/egress/relay.zig`) between a listener and a target, never the host network namespace for an instance, never a global seccomp change. Listeners inside an instance are made by the same forked setns helper as the proxy (`proxy.socketInNetns`, bound to 127.78.0.i for forwards, 127.77.x.y for project peers); connections into another instance are made with a socket the helper creates in that instance's namespace and hands back over SCM_RIGHTS, then connected to its 127.0.0.1:<port> by the daemon (no daemon thread changes namespace). Relays start after the program is launched (`onStart`) and stop on every stop path (`onStop`: hibernate, destroy, exit, kill), joining their threads; they share one token bucket per instance (`host.network_bandwidth`) and a daemon-wide connection cap. Daemon-side port forwards authenticate per connection: a 256-bit token as the first line (constant-time compare; a non-loopback bind needs `insecure_bind`), or the loopback peer's uid from /proc/net/tcp and tcp6 of the daemon's namespace (our row found by socket inode, exactly one ESTABLISHED row mirroring it, v4-mapped included; ambiguous = refused). Capacity: an unauthenticated client holds a slot of a separate pre-auth pool (`max_relay_handshakes`, `relay_handshake_timeout_ms`), and only authenticated or in-instance connections count against `max_relay_connections` and the per-owner share; idle relays close after `relay_idle_timeout_s`; each netns dial forks a short-lived helper, bounded by a per-target token bucket (`relay_dials_per_second`) and a daemon-wide one. Relay.start owns the listener from the call on (closes it on its own errors; callers never close it again). An agent instance's anchor runs onStart/onStop like a program (stopAnchor calls onStop; onStart replaces a run whose netns differs from the new holder's, so a fresh anchor never inherits relays of a dead netns), so turns (which join the anchor's netns) see forwards and project links; re-adopt after a restart restores them through the verified netns fd (`onStartFd`). On the full rung the instance's `/etc/hosts` is a daemon-owned file bound read-only and rewritten in place (same inode) as project members come and go. `unix_sockets = true` sets `Spec.allow_unix` (seccomp `with_unix`) only for a full-rung launch, which always has its own mount and net namespace; elsewhere the launch and the spawn are refused; with it, the launch binds only the instance's own dirs and sealed image layers: no live tree is scanned per launch (TOCTOU), instead `image create` scans the layer once and records `socket_free` in the manifest (`store.sealScan`: no socket/fifo/device, no group/other-writable dir but the covered top-level tmp and workspace), and the launch requires it on every layer plus root/daemon ownership and no group/other write on the pinned layer fd, its image dir and the store dir (`store.unsealedLayer`, `OpenedLayers.unsealed`); any other bind source (operator host binds, a `host` image) refuses naming the path (`net.unixBindRefusal`). CONNECT ports: a named network allows `ports` (default [443], `[]` = none); the legacy policy (`ports` null) any port. `network = "default"` is the default policy (recorded as `default`, never as none, so a launch never falls back to the profile's network); `owners` restricts who may select a named network at spawn (checked on the network resolved, explicit or the profile's; a policy whose owners no longer list the instance's owner resolves to deny at launch). Pre-auth: 8 handshake slots per forward within the global pool; the private lookup has the handshake deadline and the relay's stop fd; per-owner slots are reclaimed at 0.

**Network on the light rung:** the instance always gets its own net namespace (inside its unmapped user namespace), except with the legacy `"host"`, which carries the same warning as on full. With `security.network = "deny"` its loopback stays down and, on Landlock ABI 4+, TCP bind and connect are denied as well. With `"allow"` (isolation `Spec.net_proxy`) Landlock leaves TCP alone, seccomp keeps inet/inet6 (unix and vsock denied), and the daemon runs the same egress proxy as on full: the rootless daemon owns the instance's user namespace, so the pre-start helper can setns() into it and then into the net namespace, bring loopback up (the instance itself holds no capabilities there on AppArmor-restricted hosts) and bind `127.0.0.1:3128`. A refused net namespace fails the launch with a message naming `network = "host"` and root mode; there is no fallback to the host network. Re-adopt restores the proxy as on full. An exec into a light instance without a pid namespace (fallback hosts only) gets a fresh net namespace without the proxy, so it has no network rather than the host's.

**Unix sockets:** every rung that installs seccomp (full and light, whatever the network policy) fails `socket(AF_UNIX)` with EPERM; `socketpair(AF_UNIX)` stream/seqpacket still works because it is connected at birth and names no address. Why: Landlock ABI 4 limits file opens but does not mediate `connect()` on a pathname unix socket, and the light rung has no mount namespace, so an instance could otherwise reach the operator's systemd user bus (`/run/user/<uid>/bus`) and run commands outside the sandbox via `StartTransientUnit`; any instance in the host network namespace would also reach host abstract sockets. An AF_UNIX socket passed as stdio is refused (SCM_RIGHTS could hand in a host socket) and every other inherited fd is closed at exec. The only opt-in is the isolation `Spec.allow_unix` flag, off by default and not exposed in config. `limits_only` installs no seccomp and is not a boundary.

**Cross-process access:** the same seccomp rungs deny `ptrace`, `pidfd_getfd`, `process_vm_readv` and `process_vm_writev` with EPERM, even between processes of one instance (the light rung has no pid namespace guarantee against the operator's other same-uid processes), so debuggers and tracers such as gdb and strace do not work inside instances in alpha.

**Instance identity (full rung, root daemon):** each instance gets its own host uid/gid from a reserved range (`security.uid_range = "<start>:<count>"`, else the `pelican` entry of `/etc/subuid` and `/etc/subgid`; gid = the same slot of the gid range). That uid is the target of its `uid_map`/`gid_map` (`0 <uid> 1`) and the owner of its user namespace; no account, group or other user's subordinate range may overlap the range (the daemon refuses full launches otherwise), and light and limits_only never run as a pool id (light runs as `security.sandbox_user`, which must lie outside it). Why the owner matters: the owner holds every capability in the namespace (`setns`, `ptrace`, signals), and the kernel charges the namespace's ucounts (inotify instances and watches, nested user namespaces, mqueue bytes) up the chain to it. Created by the root daemon as before, every instance was charged to host root; owned by one shared sandbox uid, any process running as that uid could enter every instance. The slot is chosen at spawn (first slot no launch record holds; the last slot is reserved for the startup probe), written into the launch record before the program runs, reused by re-adopt, `write` (fchown), hibernate/resume, and freed on destroy; the free set is rebuilt from the records at startup, so a crash never hands out a held id. Mechanism: only the launching thread's effective ids switch for the `clone3` (per-thread credentials; `SECBIT_NO_SETUID_FIXUP` keeps its caps for `CLONE_INTO_CGROUP`; real, saved and filesystem ids stay the daemon's own (uid 0; gid 0 or the unit's `Group=`), so the child re-checks its host paths as before), then the thread is root again with its own egid, its dumpability (a value of 2, which the earlier unit's `User=root` gave under `fs.suid_dumpable=2`, is left as the id change set it: `PR_SET_DUMPABLE` cannot write 2; the shipped unit no longer sets `User=`) and its parent-death signal restored, and writes the maps. The switch needs `CAP_SETPCAP`, `CAP_SETUID`, `CAP_SETGID` and unfiltered set*id syscalls; the daemon tries it once at start and refuses to start, naming what is missing, when it fails (a unit with `CapabilityBoundingSet=` or `SystemCallFilter=~@setuid`). Each instance's own namespace also caps nested user namespaces at 64 (`/proc/sys/user/max_user_namespaces`, written as root in the namespace before the caps are dropped): its agents' bubblewrap sandboxes fit, and since the instance's uid is its own, the per-user limits above it (`user.max_user_namespaces`, `fs.inotify.*` on the host) are a budget no other instance shares. Without a range the daemon falls back to the shared `security.sandbox_user` with a startup warning; instances whose launch record names that shared uid (spawned before the range was set) keep it until destroyed and spawned again.

**Isolation limit:** without hardware virtualization or a separate userspace kernel, the first version shares the host Linux kernel. It must never be advertised as microVM-grade or hardware isolation.

## 12. Agents: Claude Code and Codex, one process per turn

`src/agents` (pure: spawns nothing, stores nothing) turns one agent turn into
what the daemon must run, and parses what the CLI prints. Each turn is one
headless process that exits when the turn ends; the CLI's own session file
(under the agent's home) carries the conversation, so an idle agent costs no
process and no RAM (spike-wave: 518/518 turns green, CPU per turn is the
binding cost). The daemon wiring (card a2-turn) is `src/daemon/turn.zig`,
described at the end of this section.

| Call | Returns |
| --- | --- |
| `plan(a, spec, paths, creds)` | `{ argv, env, files }` below, in one call |
| `argv(a, spec, paths)` | argv for one turn; `argv[0] = paths.bin` |
| `env(a, spec, paths, creds)` | env without PATH (HOME, CLI config dir, quiet flags, credential); credential vars have `secret = true`: redact them |
| `homeFiles(a, spec, creds)` | files to write under the agent's home before the turn (`secret` ones 0600) |
| `Parser.init(gpa, kind, max_line)` / `feed(bytes, sink)` / `finish(sink)` | incremental stdout parser; `sink.event(Event)` per event |

`TurnSpec { kind: claude|codex, prompt, sandboxed, session: ?id (resume), model,
allowed_tools, max_turns, partial, base_url, extra_args }`. **a2-turn passes
`sandboxed = true` only for the `full` and `light` rungs**; on `limits_only`
(not a boundary) it stays false and codex keeps its own sandbox. `base_url`
and `extra_args` are trusted operator config only: the CLI sends the API key
to `base_url`, and `extra_args` can change permissions; `--ephemeral` and
`--no-session-persistence` are refused (they break resume). `Creds = none | api_key |
oauth_token (claude) | codex_auth_json (codex)`; a credential that does not
fit the CLI is `error.CredsMismatch`. Everything returned is borrowed from
the inputs or allocated in `a` (use an arena per turn). Spawn with cwd = the
workspace and stdin = /dev/null (codex otherwise waits on stdin).

| | Claude Code 2.1.x | Codex 0.171 |
| --- | --- | --- |
| first turn | `claude -p --output-format stream-json --verbose [--include-partial-messages] --permission-mode dontAsk --allowedTools <list> [--model m] [--max-turns n] -- <prompt>` | `codex exec --json <sandbox> --skip-git-repo-check [-m m] -- <prompt>`; `<sandbox>` = `--dangerously-bypass-approvals-and-sandbox` when `sandboxed`, else `-c sandbox_mode="workspace-write" -c approval_policy="never"` |
| resume | same plus `--resume <session_id>` | `codex exec resume --json ... <thread_id> -- <prompt>` |
| session id from | `system/init` event `session_id` | `thread.started` event `thread_id` |
| permissions | `dontAsk` + explicit allowlist (default `Bash,Edit,Write,Read,NotebookEdit,WebFetch,WebSearch`). Claude refuses `--dangerously-skip-permissions`/`bypassPermissions` as root, and instances run as root or the sandbox uid, so neither is used. | `sandboxed` (full/light rung): codex's own sandbox would only nest inside the instance's, so it is bypassed. Otherwise codex's `workspace-write` sandbox with approvals `never`, set with `-c` because `exec resume` has no `-s`. Nothing waits for an approval either way. |
| home files | `.claude/settings.json`: `cleanupPeriodDays: 3650` (default 30-day cleanup would break resume for idle agents) + quiet env | `.codex/config.toml`: `[features] plugins = false, apps = false` (else a ~105 MB plugin clone per home), `check_for_update_on_startup = false`, and with an API key or base URL a `pelican` provider (`env_key = OPENAI_API_KEY`, `wire_api = "responses"`); `.codex/auth.json` for a ChatGPT login |
| env | `CLAUDE_CONFIG_DIR=$HOME/.claude`, `DISABLE_AUTOUPDATER`, `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC`, `DISABLE_TELEMETRY`, `DISABLE_ERROR_REPORTING`, `ANTHROPIC_BASE_URL`, `ANTHROPIC_API_KEY` or `CLAUDE_CODE_OAUTH_TOKEN` | `CODEX_HOME=$HOME/.codex`, `OPENAI_API_KEY` |
| ignored fields | — | `allowed_tools`, `max_turns`, `partial` (no such flags) |

The prompt always follows `--`, so a prompt starting with `-` is not a flag; a
prompt of exactly `-` is sent as ` -` (codex reads stdin for `-` even after
`--`). A session id may not start with `-` or hold NUL (`error.InvalidSpec`).

**Events** (slices valid only inside the callback): `session`, `text_delta`
(claude partial), `text` (whole assistant block / codex agent message),
`tool_use {id, name, input}`, `tool_result {id, output, is_error}`, `usage
{input, output, cache_read, cache_write tokens, cost_usd (claude only)}`,
`result {ok, message}` (end of turn; a process that exits without one failed),
`notice` (retries, codex `error` lines), `unknown` (raw line: malformed JSON or
an unmapped type), `overlong` (bytes dropped). Tool inputs/outputs that are
JSON values are re-serialised only up to 64 levels deep; deeper ones become
`{"pelican_truncated":...}` (std.json.Stringify panics past 256). Memory is bounded: one line
buffer (`default_max_line` 256 KiB) plus a per-line arena retained up to
1 MiB; longer lines are skipped to the newline. Retries are the CLI's own
(claude retries an auth failure 10 times with backoff), so the daemon needs a
turn timeout.

### Daemon wiring: `turn` (src/daemon/turn.zig)

- **Instance:** `spawn <n> --agent claude|codex [--model m] [--tools a,b]`
  makes a workspace-only instance (no program) and writes
  `<data>/instances/<n>/agent.json` (`kind`, `model`, `tools`, later
  `session`), daemon-owned, written tmp + fsync + rename.
- **Turn** (`turn {instance, prompt, timeout_s?, detach?}`): refused when
  hibernated or not an agent instance; otherwise admitted through the turn
  queue (see "Turn admission" in §3: one turn per instance, K on the host).
  `start` still refuses `busy` if a turn runs there. The instance cgroup must be empty (leftovers are killed
  first) and gets the instance's limits. Then: resolve the binary, read the
  key file, `agents.plan`, write the home files, launch through
  `Modules.launchWith` (the same `launch` path a program uses: rung, cgroup,
  Landlock, seccomp, uid pool, egress proxy for full + `allow`) with stdout
  and stderr pipes. The server owns the process like an `exec` (pidfd,
  pipes) plus a deadline; `TurnSink` (backend.zig) gets stdout bytes and
  returns `<inst>.agent.*` events, keeps a 4 KiB stderr tail, and on exit
  answers, saves the session id, kills anything left in the cgroup and stops
  the turn's egress proxy. Timeout or disconnect: `cgroup.kill` + SIGKILL.
- **Agent home:** `<data>/instances/<n>/agent/`, owned by the instance's
  host uid (its launch record), written with openat2 beneath the home, no
  symlinks, temp file renamed over the old (the instance can write there).
  Full rung: bound read-write at `/home/agent`; light: a Landlock rw path,
  `HOME` is the host path, `TMPDIR` the instance tmp dir.
- **Binaries** (zero copy, one page cache for every instance): `[agents]
  claude/codex` or the daemon's PATH, symlinks resolved; codex's npm wrapper
  resolves to the vendored musl binary. Full rung: a read-only bind at
  `/opt/pelican/agents/<kind>` of the binary's dir (claude: `versions/`,
  exec `.../claude/<version>`; codex: its vendored `<triple>/` package, exec
  `bin/codex`, `codex-path` first on PATH, since codex finds its helpers next
  to itself). Light: a Landlock read+exec rule on the same dir. Binds come
  from `isolation.Rootfs.binds`, which also mounts the image's own host
  binds (`host` image): re-opened in the child with no symlinks, checked
  against the parent's pin, nosuid,nodev, ro unless writable.
- **Env:** the adapter's env, `PATH`, `PELICAN_INSTANCE`, `LANG`/`LC_ALL`
  `C.UTF-8`, `SSL_CERT_FILE`/`SSL_CERT_DIR`/`NODE_EXTRA_CA_CERTS`, the egress
  proxy variables on full + `allow` (`NO_PROXY` covers the gateway).
- **Credentials** (`readCreds`): `[agents.creds] claude_api_key_file` (or
  `claude_oauth_token_file`) / `openai_api_key_file`, read at every turn;
  regular file owned by the daemon user, mode 0600 or stricter, at most
  16 KiB, one line. The real credential never enters the instance (card
  a2-creds, the **credential gateway**, `src/egress/gateway.zig`): the CLI
  gets the instance's placeholder token (`sk-pelican-gw-` + 256 bits from
  getrandom; `turn.Registry.tokens`, minted by the first turn after spawn or
  resume, revoked by `stopProc` on hibernate, destroy and storage stops, gone
  with the daemon) in the credential's env form, and a base URL on the
  gateway (`/anthropic`, `/openai/v1`). The gateway is per turn: its
  listener is bound on `127.0.0.1:3129` in the turn's net namespace by the
  same pre-start helper as the egress proxy (`PreGoCtx.gateway`; light with
  `network = "deny"` launches with `LaunchExtra.private_net`, i.e. loopback
  up and TCP not denied by Landlock inside its own namespace, which holds
  nothing but the gateway), or on an ephemeral host-loopback port when the
  instance shares the host network. Per connection (one thread, at most 64
  per instance and `security.egress_max_connections` per daemon, every
  wait on the stop eventfd with a deadline, one ~130 KiB heap buffer set):
  read the head (16 KiB, 5 s; until the token is checked a connection
  also counts against a pre-auth cap, 16 in a netns, 8 on host loopback),
  route by path prefix (dx-secrets: `targetOf` maps `/anthropic`,
  `/openai/v1`, `/p/<provider>/`, `/git/<secret>/<host>/` and
  `/h/<secret>/<host>/` onto the gateway's route table, `ProviderRoute`:
  upstream, auth scheme — x-api-key, bearer, `header:<Name>`,
  `query:<param>`, Basic for git, none —, call preset, error shape,
  output-cap field, model allowlist, budget scopes; built from
  `[providers.*]` / `[secrets.*]` per turn by `egress/secrets.zig`
  `forTurn`, keys read then and wiped when the gateway stops; the daemon's
  `Ledger` holds requests and tokens per day for the provider, project and
  instance scopes and is shared by every gateway; reservations and the
  jf2-chaos2 cap use the strictest scope; its day counters are saved to
  `<data_dir>/gateway-ledger.json` and reloaded at start; grants match the
  spawner uid and the project and unique id in the launch record
  (`modules.Ident`, never the instance name); each route's own wire forms
  of its key (`wireForms`: raw, percent-encoded, base64 Basic, full header
  value) are scrubbed from its responses, echoing headers dropped, git
  responses failed instead of altered; https upstreams resolving to
  non-public addresses are refused without `allow_private`), require exactly the instance's token (`x-api-key`
  or `Authorization: Bearer`; constant-time compare; two different
  credentials refused), then require a canonical path (`canonicalPath`:
  matched literally, never normalized) and a method + path on the
  allowlist (`allowedCall`: the Claude Code / codex calls, from their
  request logs and binaries, plus `[agents.gateway] extra_paths`), else
  403; rewrite the head (drop hop-by-hop headers, those a `Connection`
  header nominates, the presented credential, `Accept-Encoding` and the
  framing headers; set `Host`, the real credential, `Accept-Encoding:
  identity`, the gateway's own framing, `Connection: close`; a
  non-canonical or repeated Content-Length, or both Content-Length and
  Transfer-Encoding, is refused), reserve the budget estimate (below),
  connect (the egress resolver; a plain-http upstream must resolve to a
  loopback address), TLS via std `tls.Client` over fd-backed `std.Io`
  reader/writer (system CA bundle loaded once, host name verified),
  forward the body (Content-Length as is, chunked re-chunked without
  trailers; CRLF only; under a budget an OpenAI Content-Length body is
  read whole first, up to `max_request_body` (413 past it; all gateways
  together hold at most `max_buffered_total`, 64 MiB, via the shared
  `global_buffered` counter, else 503 + Retry-After, nothing reserved), so an
  inserted `max_output_tokens` goes with the new Content-Length:
  `readBody` + `capInPlace`; with a model allowlist or a token budget the
  whole body is buffered, a chunked one too (`readChunked`, sent with a
  Content-Length), and parsed fully by `inspectBody`: duplicate top-level
  keys, a missing model, an escaped or non-integer cap refused), then parse the response head (ambiguous framing
  refused), pass only allowlisted headers (`forwardedResponseHeader`,
  values scrubbed) and re-frame the body as chunks as it arrives, through
  `Scrub` (the real key replaced across read boundaries) while
  `UsageScan` counts the last `"input_tokens"`/`"output_tokens"` (or
  prompt/completion) JSON keys in the payload (escaped quotes never start
  a key). Budget: per request, under one lock, the UTC day is checked (a
  new day restarts the count), an estimate is reserved before the request
  completes upstream (body / 4 plus `max_tokens` / `max_output_tokens`
  read from the body, else 4096, capped at what is left of the day; 429
  when less than `budget_floor` (1024, or a tenth of the budget) is left), and
  settled when the request ends: the measured usage, or the reservation
  if a complete 2xx reported none; cut off: the reported usage (output at
  least relayed bytes / 4), else the input estimate + relayed bytes / 4,
  at most the reservation; nothing if it never went upstream. Usage is
  added to the counters as the stream reports it (`BodyOut.publish`), so
  the 5 s save during a turn sees it before the request ends. `revoke` marks the
  gateway revoked, shuts its listener down, signals the stop eventfd that
  every wait of every connection polls, and shuts down every live
  upstream socket; `stopFor` revokes the running turn's gateway, so it
  takes effect at once; the turn's end stops it
  (threads joined, key and token wiped) and adds its counts to `agent.json`
  (`usage_*`, `usage_day`/`usage_day_tokens` from the gateway's day
  account). A codex ChatGPT login (`creds.codex_auth_json_file`) cannot be
  proxied: it is written into the agent home and the instance can read it
  (status and doctor warn); in API-key mode a stale `auth.json` is removed
  from the agent home. The daemon's copies of a credential (the file read
  buffer, the turn-start copy, the gateway's copy, the rewritten head) are
  wiped when no longer needed, on failures too. With a shared host network
  the placeholder in the CLI's env is readable by same-uid host processes
  (documented in INSTALL).
- **Ownership:** a turn belongs to its instance: hibernate, destroy and a
  storage stop kill its tree (`cgroup.kill` on the turn's own cgroup fd,
  SIGKILL on its pidfd) and wait until it is gone (else the stop is refused
  and retried). The turn's end checks the instance's `created_ms` before it
  touches `agent.json`, and never resolves the cgroup by name, so a
  same-name respawn is never touched. Without a cgroup the leader is its pid
  namespace's init: killing it ends the namespace. Turns run with
  RLIMIT_CORE 0 (the placeholder token is in their env); the agent home is outside the
  checkpoint trees (session/, workspace/, upper/).
- `sandboxed` is true on full and light, false on limits_only (codex keeps
  its own sandbox there).
- **Native features** (card d5-mcp, `src/agents/native.zig`): `TurnSpec`
  carries `mcp: []McpServer` (`name`, `command`/`args`/`env` for stdio or
  `url`/`headers` for remote), `hooks` (the hooks object as JSON) and
  `settings` (an operator fragment). Claude: `.claude/pelican-mcp.json`
  (`{"mcpServers":{n:{"type":"stdio"|"http",...}}}`) passed as
  `--mcp-config=<file>`, `mcp__<name>` and `ToolSearch` added to
  `--allowedTools`; settings.json is built as a JSON tree (pelican's keys,
  the fragment deep-merged, then `"hooks"`). Codex: config.toml is built as
  a tree (pelican's keys, the fragment merged, `mcp_servers`) and rendered
  once by `native.renderToml` (plain keys before tables, so nothing
  collides or lands in the wrong table); hooks go to `.codex/hooks.json`
  with `--dangerously-bypass-hook-trust` on exec and resume. Not
  `sandboxed` (limits_only, no containment): stdio servers and hooks are
  refused for both CLIs (`agents.noContainment`, `limits_only_refusal`; at
  spawn in `modules` and at every turn in `turn.nativeFor`); url servers
  stay. Workspace configuration never applies (r1): claude always gets
  `--setting-sources user --strict-mcp-config --add-dir .` plus
  `CLAUDE_CODE_ADDITIONAL_DIRECTORIES_CLAUDE_MD=1` (`claude.isolation_flags`,
  `claude_md_env`: the last two keep the workspace CLAUDE.md, which
  `--setting-sources user` drops), so a turn-written `.claude/settings*.json`
  or `.mcp.json` is ignored;
  codex loads `<cwd>/.codex/` only for a project trusted in config.toml,
  which pelican rewrites every turn without `projects`. `native.checkSettings`
  accepts only an allowlist (`claude_allowed`, `codex_allowed`, with
  `envDenied` for `env` / `shell_environment_policy.set`, codex `features`
  false-only); `claude_denied` / `codex_denied` give the "set by pelican"
  message. Checked at spawn and again at every turn. Hook handlers are
  shape-checked (`native.normalizeHooks`); `turn.checkHooksFile` runs at
  config load and reload (`modules.loadConfig`), so a bad
  `agents.hooks_file` refuses the reload. The daemon (`turn.nativeFor`) merges
  `[agents.mcp.*]` with the instance's `--mcp` (the instance wins a name)
  and takes the instance's hooks or else `agents.hooks_file` (operator file:
  owned by root or the daemon user, not group/other-writable, 16 KiB);
  `agents.optionalFiles(kind)` not in the plan are removed from the home,
  so a dropped server or hook stops applying. stdio servers and hooks are
  child processes of the CLI: same cgroup, namespaces, Landlock, seccomp
  and uid. Remote servers are fetched from inside the instance through its
  network policy; `turn.remoteMcpWarning` (status) and doctor's `mcpCheck`
  flag a server that `deny` or `egress_allow` blocks. `agent.json` keeps
  the instance's own `mcp`, `hooks`, `settings` (capped at 60 KiB in all);
  the turn's end rewrites it from a deep copy, so they survive.
- Restarts and recovery (card jf2-turn): an agent instance runs no
  program, so its empty cgroup is its idle state. At startup its cgroup is
  never "re-adopted" (that path is for programs): anything in it is the tree
  of a turn that was running when the daemon died; it is killed
  (`cgroup.kill`), the emptied group stays tracked, the instance keeps its
  state (turn-ready, no resume) and the turn is published as failed
  (`<i>.agent.result {"ok":false,"error":"daemon restarted"}`, journaled).
  Every journaled `agent.result` is also saved as `instances/<n>/last_result`
  (tmp + rename), loaded into the server's last results at start
  (`Backend.last_results`). A spawn creates the instance dir with
  `agent.json` (for `--agent`) and a `spawn.incomplete` marker inside it
  before the store's atomic rename; the marker goes (unlink + instance dir
  fsync) before the spawn answers success. A restart removes any instance
  still marked (the daemon died mid-spawn; its client never got an
  answer), unless its program was re-adopted (then only the marker goes,
  durably; if that fails it is logged and the instance stays adopted). A
  rollback that fails (cgroup or dir not removable) marks the instance
  broken: every request on it but `destroy` is refused with a message
  saying so. `last_result` is written (fsynced) before `turn.running`
  records the seq. Test hook (compiled in only with `-Dtest-hooks`, the
  Debug default): `PELICAN_TEST_CRASH_AT=spawn` SIGKILLs the daemon right
  after the create. Empty instance cgroups found at start are
  removed and logged as one count, not as killed leftovers.
  `instances/<n>/turn.running` is written before the CLI can run; the
  turn's one `<i>.agent.result` is journaled when sent
  (`Backend.journal_event`), the marker then says `result <seq>` and goes
  once that seq is durable, so a restart never contradicts a recorded
  result (an empty marker = died mid-turn). A cgroup-less turn always
  commits a crash-recovery pid record before the CLI runs (pre-start hook),
  which the next start kills from, as for program launches.
  `instances/<n>/agent.hibernated` marks a user `hibernate`: written and
  fsynced before anything is stopped (else the hibernate fails), removed
  only after a successful `resume`; an agent instance evicted without it
  (governor) is resumed by its next turn. Storage freezes
  (`storage-frozen`) are restored at startup before any request and refuse
  turn/exec/resume until a scan releases them. The session id is stored
  only when resumable (a result, or the CLI's session file exists); a
  stored one whose file is definitely gone is dropped at the next start
  (an inconclusive scan keeps it), and a "No conversation found" answer
  clears it (a failed clear is reported, not retried) and queues the turn
  once more, fresh, through the admission queue: the client sees a notice,
  then the retry's events and result. Gateway usage is saved every 5 s
  during a turn, in-flight reservations counted as spent. Every event's
  seq comes from the journal's allocator (`Backend.take_seq`), numbered in
  send order; if it cannot reserve seqs the event is dropped with a logged
  error, never numbered from a private counter. A slow turn client gets
  droppable events dropped (text deltas coalesced, inside the shared
  64 MiB budget) and a notice; its connection is never closed for being
  slow while it runs a turn, so a turn ends only on its own or an explicit
  disconnect.
- Not re-adopted: a turn across a daemon restart (it is killed and recorded
  failed instead; its client is gone with the old daemon).

Tests (d5-mcp): `src/agents/native_test.zig` renders MCP, hooks and settings per CLI with hostile bytes (quotes, backslashes, newlines) and parses every file back (JSON, and TOML with the config parser), plus the refused keys; `tests/e2e/t_d5mcp_native.sh` (root: full, `--rootless`: light) has the mock call a stdio MCP server (`tests/e2e/d5_mcp_echo.py`, in the workspace) from both CLIs, per-instance and `[agents.mcp.*]`, checks the hooks, CLAUDE.md / AGENTS.md and settings reaching the CLI, and the refusals; r1 adds a turn that plants `.claude/settings.local.json` + `.mcp.json` (claude) and `.codex/config.toml` + `.codex/hooks.json` (codex) and checks the next turn honours none of them (hook, allow rule on a Read-only instance, MCP start, shell env), the allowlist refusals, and `config reload` refusing a FIFO or malformed `hooks_file`.

Tests: `src/agents/tests.zig` parses real stdout recorded from both CLIs
against a mock LLM (`src/agents/testdata/`), every chunk size, malformed and
random input, deep nesting. `tests/e2e/t_a2_agent_live.sh` runs both CLIs with
the module's exact argv/env/files (first turn + resume) against
`tests/e2e/a2_agent_mock.js`, as root and as a temp non-root user.
`tests/e2e/t_a2turn_agents.sh` drives `pelican spawn --agent` / `pelican turn`
against a real daemon (root: full rung, `--rootless`: light): resume across
turns and across hibernate/resume, a tool's shell command running in the
instance, a second concurrent turn queueing behind the first, timeout
killing the tree, key redaction. `tests/e2e/t_a2admit_queue.sh` covers
admission (K = 2, fairness, cancel, detach, queue bound and timeout).
`src/egress/gateway_test.zig` covers token mint/verify, upstream parsing,
the head rewrite (strict framing, Connection-nominated headers), the
path canonicalizer and allowlist, response header filtering, chunked
framing, key scrubbing and usage scanning at every split, and an in-process
gateway against a mock upstream (real key swapped in and scrubbed from the
response, Set-Cookie dropped, SSE streamed before the upstream finishes,
off-list and non-canonical paths 403 with nothing forwarded, wrong tokens
401, budget reservation / settlement / cut-off charge and 429, revoke
cutting a live stream within a second, plain http refused when the name
resolves off loopback, the pre-auth cap, bounded stop). `tests/e2e/t_a2creds_gateway.sh` (root: full,
`--rootless`: light; `network = "deny"`, or `A2C_NETWORK=allow`) runs claude
and codex turns through the gateway: the mock sees the real key, the
instance env only the placeholder; A's token is refused at B's gateway; a
resume rotates it; after destroy it is refused; no real key in the data dir
or log; status/events show the usage; the daily budget refuses. `tests/e2e/t_a2wave_density.sh` is the
density proof (root: full rung, N=200; `--rootless`: light, N=50): N agents,
half claude and half codex, take 2-3 turns each at random times through the
gateway under auto K, then a burst under `max_live_turns = 8`. It asserts 0
failed turns, every resume on the saved session (session event and the mock's
request history), no process in an idle instance, memory.peak under
host.memory, live turns never above K, a fair queue (bounded max wait and
overtaking), and no real key in any instance; it writes a results table to
`tests/e2e/results/a2wave-<date>.txt`. Under `tests/e2e/run.sh` it runs a
reduced rung (N=20) unless `PELICAN_DENSITY=1`.

## 12a. Instances as environments (card dx-env, ADR 0002 §1)

An instance is an environment (rootfs, workspace, cgroup, namespaces,
limits); processes inside it are first-class and named
(`src/daemon/proc.zig`). Every process joins the instance's **namespace
holder** (`Modules.ensureHolder`): its running program, or, for an instance
without one, the **namespace anchor** `pelican __anchor` (multi-call: the
daemon's own binary, bound read-only at `/opt/pelican/init` on the full rung,
a Landlock read path on light). The anchor is pid 1 of the instance's pid
namespace and only reaps (signalfd + waitpid loop, no allocation); it is
launched like a program (egress proxy, private loopback for the credential
gateway, the agent binaries and home of every session bound in so a turn can
join it) and stopped by the fast tick once nothing but itself has run for
300 ms (`anchorSweep`). A per-turn agent instance with nothing else running
holds 0 processes between turns (ADR 0001 holds). [observed] the anchor's
RSS on this host: see the t_dx_env.sh diag line.

cgroup layout: the instance group `i-<id>` gets one leaf per process,
started there with CLONE_INTO_CGROUP: `p-<name>` (services), `x-<seq>`
(execs and action execs; v0.2 `exec-<seq>` leaves are still swept), `t-<session>-<seq>`
(turns), `init` (the anchor). A v0.2 program stays in `i-<id>` itself. No
controller is enabled in the instance's `subtree_control` (the flat layout:
the instance's limits are hierarchical and cover every leaf; the governor,
admission, freeze and `cgroup.kill` of the instance are unchanged), so
per-process limits are not offered yet. A turn's kills and its end-of-tree
check use its own leaf, so a running dev server is never touched by a turn
timeout. Without cgroups (rootless, no delegation) processes are tracked by
pidfd and the anchor's idleness by a pid-namespace scan.

Agent sessions (`src/daemon/session.zig`): `instances/<n>/sessions/<s>.json`
(v2 schema, daemon-owned tmp + fsync + rename). A v0.2 `agent.json` is read
as session `default` and moved on its next save; spawn still writes
`agent.json`. Turns of one instance run one at a time (the registry and the
turn queue stay keyed by instance; `limits.max_turns_per_instance` > 1 is
dx-limits' and not wired yet); each turn records its session and saves only
that session's harness session id and usage.
### Harness adapters (card dx-harness, ADR 0002 §2)

Any executable can be an agent. `[agents.<name>]` tables define adapters
(`src/config`: `Config.agent_adapters`, names `[a-z][a-z0-9-]{0,31}`,
`creds`/`gateway`/`mcp` reserved); claude and codex are **built-in adapters**
that exist without a table and keep the v0.2 builders above unchanged
(`[agents.claude] command` is read as the v0.2 `agents.claude` path; a file
with both is refused; any other key on a built-in table is refused).

- `src/agents/adapter.zig`: `Adapter { name, builtin: ?Kind, command, args,
  resume_args, env, protocol, session, prompt, session_id, result, provider,
  key_env, base_url_env, max_line }`, placeholder expansion (`{prompt}`
  argv mode only, `{prompt_file}` file mode only, `{session}`, `{model}`,
  `{workspace}`, `{home}`; whole token or inside one; a token whose
  `{session}`/`{model}` is unset is dropped; `{{` is a literal brace; no
  shell), and `planFor(a, ad, spec, paths, creds)`: built-ins call `plan`
  (byte-identical argv/env/files, unit-tested); a generic adapter gets
  `[bin] ++ expand(resume_args if resuming and set, else args)`, `HOME`, its
  `env`, and no home files.
- Parsers: `Parser.init(gpa, Protocol, max_line)` (was `Kind`):
  `claude_stream_json`, `codex_jsonl` (built-ins only), `pelican_jsonl`
  (`src/agents/pelican_jsonl.zig`, the schema in ADR 0002: `hello`,
  `session`, `text`, `tool_use`, `tool_result`, `usage`, `notice`,
  `progress` (new `Event.progress`, topic `<i>.agent.progress`, data ≤ 64
  KiB), `result`), and `text` (each stdout line is a `text_delta`; with
  `result = "exit-code"` exit 0 is `ok` and the message is the last 64 KiB of
  stdout).
- `src/daemon/harness.zig`: adapter lookup (`adapterFor`, `checkAgent` at
  spawn: unknown → `bad_params` naming the configured adapters), binary
  resolution (`resolveBin`/`packageRoot` for built-ins; `resolveCommand` for
  a generic `command`: absolute or on the daemon's PATH, a regular
  executable, as root owned by root), creds (`readCreds`,
  `credsConfigured`, `upstreamUrl`) and the plan. On the full rung a generic
  adapter's binary dir is bound read-only at `/opt/pelican/agents/<name>`;
  on light it is a Landlock read-only path.
- Prompt delivery: `argv`; `file` (written 0600 as the instance uid to
  `<home>/.pelican/prompt`, rewritten each turn); `stdin` (that file opened
  by the daemon as the harness's stdin, then unlinked: only the open fd
  stays). The built-in CLIs take a prompt on argv up to 124 KiB and on stdin
  past it (`TurnSpec.prompt_stdin`: `claude -p` with no prompt argument,
  `codex exec ... -- -`; t_dx_limits checks both against the mock, root and
  rootless). A prompt over 124 KiB for an argv adapter is refused
  (`too_large`, naming `prompt = "stdin"`/`"file"`).
- Sessions: `session_id = "event"` stores the harness's `session` id in
  `agent.json` like the built-ins' and passes it as `{session}`; `none`
  ignores session lines. A generic adapter's stored session is not checked
  against files in the home (the built-ins' `sessionPresence`).
- Not yet: `session = "persistent"` (parsed and validated; a turn is refused
  with `unsupported`: persistent harness sessions are not wired yet), `provider`
  other than `none` (dx-secrets), `session_id = "file:..."` and
  `home_template` (refused by config check). A generic adapter's turn is
  admitted under the claude memory prior.

## 13. Store: journal durability

The journal (`<data dir>/journal/`, `src/store/journal.zig`) is append-only:
checksummed frames in segments named by `MANIFEST`, group-committed (one
write + one fsync per batch). A batch is acknowledged only after its data
fsync **and** the fsync of a `COMMIT` slot naming the new durable length.

**COMMIT rule.** `COMMIT` holds two checksummed slots (counter, segment,
offset) in separate 4 KiB blocks; counter n goes to slot n % 2, so a crash
can tear at most the slot being written. Recovery takes the valid slot with
the highest counter:

- Both slots valid with adjacent counters (or a legacy single PJC1
  record): the boundary is *certain*. Everything past it in the newest segment was
  never acknowledged and is cut off, whatever it holds (complete frames, a
  torn tail, garbage). Never fatal, never accepted.
- Newest slot damaged, an older one valid: the frames past the older
  boundary were fsynced before the damaged slot was written, so they are
  kept and resealed with a fresh slot. A bad frame there fails closed
  (`journal corrupt`): no crash produces it, only damage.
- Counter 1 alone with an all-zero peer: only a v0.1.0-alpha.1 `COMMIT`
  looks like that (it allocated slot 1 alone; every newer `COMMIT` is
  created with both slots written, so an all-zero slot never means "never
  written"). It cannot tell a never-written slot 0 from a lost one, so
  complete frames past the boundary are kept, a torn tail after the last
  complete frame is cut, and the slots are resealed. Nothing past the
  boundary: open writes nothing.
- Always `journal corrupt`: a bad frame inside the boundary or in an older
  segment, a segment shorter than its boundary, a boundary inside a frame.

`src/store/journal_b3_test.zig` crashes at every write/fsync step of
append + commit + rotation + an ENOSPC retry, with unsynced data lost,
torn or kept and the pending slot kept, zeroed or torn, and checks that
open always succeeds with exactly the acknowledged records (plus the one
fully fsynced batch whose slot was in flight).

**Full disk.** A new `COMMIT` is written whole (both slots and the zeros
between) before `MANIFEST` exists, so later commits only overwrite
allocated blocks; open writes nothing unless it must reseal a damaged slot
(older journals get their missing block allocated with `fallocate` where
space allows). Out of space at a segment write or fsync, the segment is cut
back (durably) to its last acknowledged length and the batch stays in
memory (if the cut itself runs out of space it is retried before the next
write); at a COMMIT write the slot stays owed. Either way the journal is
`blocked`, never half-applied, and the next change or daemon tick retries,
so freeing space resumes writes without a restart. Other fsync errors make
it read-only until reopened.

**Open makes what it read durable.** A dead process may leave a COMMIT
slot written but never fsynced, and frames past it, in the page cache. Open
fsyncs every referenced segment and COMMIT before it reads the boundary, so
a power loss after the new process appends can never tear a slot it already
trusted; a damaged slot is resealed (written and fsynced) before any append.
`journal_b3_test.zig` covers it with a process crash, a reopen + append,
then a power loss that keeps only what either process fsynced.

**Seq floor.** `<data dir>/journal.seq` (outside `journal/`) holds a floor
above every seq handed out, moved ahead 1,024 at a time, and set exactly to
the next seq on a clean stop. It has two CRC-checked slots (offsets 0 and
512); a move overwrites the older slot in place and fsyncs it, so it needs
no free space once the file exists (a full disk still hands out seqs) and a
torn write leaves the newer slot standing; both slots damaged refuses to
start. Open continues at the floor, so a seq is never handed out twice:
not after a crash (seqs buffered or taken while the journal was blocked are
below it), not after the journal is moved aside. After a crash, seqs jump
by up to 1,024; after a clean stop they continue without a gap. A seq is
only handed out below the persisted floor: if the floor cannot be moved,
the append or emit fails.

**Data dir format and migrations (d5-migrate).** `<data dir>/FORMAT` holds
`format = N` (and `written_by`); no FORMAT is format 0, a v0.1/v0.2 dir.
`src/store/migrate.zig` keeps an ordered list of steps, each taking the dir
from N-1 to N. `Modules.init` runs them once the data dir is verified and
before `Store.open` (journal replay) or checkpoint recovery touches
anything. Ownership: FORMAT is read first and a newer or unreadable one is
refused before anything is created; then `migrate.run` takes the data dir's
`store.lock` (the Store's own flock), re-reads FORMAT under it, runs the
steps and hands the held lock to `Store.open` (`journal.Options.held_lock`):
one owner from the first step on, so a second daemon on the same data dir
refuses (StoreUnavailable, "locked by another process") before it touches
anything, and `pelican migrate --prune` refuses while a daemon runs. An
existing lock file is opened without O_CREAT (a full disk does not keep the
daemon down). A step stages the new bytes in a fresh file
(O_CREAT|O_EXCL|O_NOFOLLOW) + fsync, installs them without replacing
anything + fsyncs the dir, and only then FORMAT is replaced (tmp + fsync +
rename + fsync dir). The daemon never rewrites the operator's config file
(step 3 is a no-op, kept so a dir at format 3 or 4 reads right). The sessions step walks the instance
tree strictly by fds (openat O_NOFOLLOW|O_DIRECTORY per component from the
instances dir fd); `instances/`, `instances/<n>/`, `sessions/` and the
`agent.json` it reads must be daemon-owned (the file regular with one
link), otherwise the instance is skipped and logged; `default.json` is
installed with renameat2(RENAME_NOREPLACE) (EINVAL/EOPNOTSUPP/ENOSYS:
linkat + unlinkat of the stage file, still no-replace), and only when its size is
within the session reader's cap and `session.decode` accepts it (else
`agent.json` stays authoritative). Any staging, install or dir-fsync error for one instance is logged, its
stage file removed, the instance skipped (agent.json stays authoritative)
and FORMAT held below the sessions step; the daemon still starts and the
next start retries. Closing session `default` unlinks the legacy
`agent.json` (any error but ENOENT aborts the close, `default.json` kept),
fsyncs the dir, then unlinks `sessions/default.json` and fsyncs, so a crash
or failure between the two cannot bring the session back. Steps decide from what is on disk, so they are
idempotent and a crash at any point resumes: FORMAT still names the old
version, the step runs again, finds swapped files done, keeps the first
backup. A FORMAT above `migrate.current_version` (or unparseable) refuses
the start with the reason (no downgrade). Backups an earlier alpha's start kept
(`migrate-backup/`) are removed by the next start that migrates nothing,
once it listens.
Steps: 1 layout (checks only), 2 journal alpha.1 (no-op: the journal reseals
an alpha.1 COMMIT itself, under its own lock and crash rules), 3 config keys (no-op; the
deprecated keys are rewritten only by the explicit `pelican migrate --config
[--dry-run]`: `migrate.migrateConfig` through the trusted `safefile` writer
under the config flock, only if the result parses to the same `config.diff`,
a copy of the original beside the file as `<file>.pelican-bak[.N]`, the
diff and backup path printed, `safefile.writeExpect` re-reading the live
file right before the rename so an operator's edit meanwhile aborts it, a
failed dir fsync after the rename reported as an error and a non-zero exit;
residual race: an editor that ignores the lock and saves between that
re-read and the rename is overwritten; trailing comments move with a
rewritten key or are appended to the kept destination line; owner, group and
mode kept; the config parser warns that the old keys are deprecated and
names the new one), 4 sessions (`sessions/default.json` from `agent.json`, gated by
`migrate.sessions_layout_landed`, on since dx-env: the current format is
4). Unit tests inject a crash after every step's stage and swap and check
the rerun ends identical to a clean run. A deferral is not fatal (b3: the
daemon starts on a full disk): ENOSPC at the FORMAT write, or any skipped
instance in the sessions step, stop the run there, FORMAT names the last
finished step, the next start goes on. `--prune` (and the daemon's own
prune) refuse while FORMAT is behind the build's format, delete a
`migrate-backup.pruning` tombstone a crash left only after fsyncing the data
dir, and put the backups back if the fsync after the rename fails (a failed
rename back or fsync after it is an error that does not claim the backups are
kept; an unreadable entry is an error, not "absent"); so a
step must leave the dir usable by this build when it has not run (all four
do: each only adds or renames to a form the old one is still read beside).
`tests/e2e/t_d5_migrate.sh`
upgrades a data dir made by the real v0.1.0-alpha.1 binary.


## 14. Checkpoints, restore and fork (card d5-fork)

A user checkpoint is a full copy of an instance's writable state, not the
store's hibernate checkpoint (session blob + manifest generations, section
13): `src/store/snapshot.zig` holds the copy and the manifest,
`src/daemon/checkpoint.zig` the rules and the wiring (one backend entry,
`snapshot`, serves `checkpoint` create/list/rm, `restore` and `fork`).

```
instances/<n>/checkpoints/<ck>/manifest.json   commit point (bytes, parts, session id)
instances/<n>/checkpoints/<ck>/{upper,workspace,agent}/
instances/<n>/checkpoints/<ck>/agent.json
```

- **Copy.** Dir fds only. Each entry is opened `O_PATH|O_NOFOLLOW`
  beneath its parent first and every decision (type, size, owner, mode)
  is taken on that fd's own `statx`; a regular file is then reopened
  through `/proc/self/fd/<n>` (the same inode, checked by dev/ino/type), a
  dir through `openat(fd, ".")`. A name swapped between the stat and the
  open cannot redirect the copy, and device nodes, fifos and sockets are
  never opened beyond `O_PATH` (no driver open as root). Symlinks are
  recreated, never followed. FICLONE first, then `copy_file_range`, then
  read/write. Owners kept as root (a fork remaps the source's uid/gid to the
  new instance's pool ids), modes and times kept, whiteouts (char 0:0)
  recreated. Entries, depth and bytes are capped; a copy past a cap fails
  and is removed. The copied data is `syncfs`ed before the manifest (or a
  fork's `agent.json`) is written.
- **Metadata policy.** xattrs are copied from an allowlist only: `user.*`
  and `trusted.overlay.*` (what the overlay upper needs). `security.*`
  (file capabilities, LSM labels) and `system.*` (POSIX ACLs, which name
  the source's uids) are dropped on every copy. A fork (the files change
  uid) also clears setuid/setgid bits; checkpoint and restore (same uid)
  keep them.
- **Credentials.** `agent/.codex/auth.json`, `agent/.claude/.credentials.json`,
  `agent/.git-credentials`, `agent/.netrc` and `agent/.config/gh/hosts.yml`
  are never copied into a checkpoint or a fork (`snapshot.credential_files`).
  Pelican rewrites codex's `auth.json` before every turn and passes Claude
  its key/token by environment; a restore carries the live instance's
  copies of these files over. A fork starts with none.
- **Atomicity.** Built in `checkpoints/.tmp-<ck>`, `manifest.json` written
  and fsynced, then renamed into place. `rm` renames away before deleting.
- **Restore is crash-safe.** The checkpoint is copied into a stage,
  `checkpoints/.restore/new-<part>` (same filesystem and, in hard mode,
  the same project id as the live trees), with the final `agent.json`;
  `syncfs`, then `marker.json`. Only then: per part, rename live `<part>`
  to `.restore/old-<part>` and `new-<part>` to `<part>`, move `agent.json`
  in, unlink the marker, remove the stage. A copy failure leaves the live
  instance untouched (the stage is removed). At daemon start every
  instance's stage is settled before anything opens its trees: with the
  marker it is rolled forward (each step is decided by which names exist,
  so a crash at any point resumes), without it removed.
- **Consistency.** No live turn (`busy`); a running program is frozen with
  `cgroup.freeze` for the copy. Agent instances have no process between
  turns, so their copy is consistent without a freeze.
- **Accounting.** `bytes` is the allocated blocks of the copied trees
  (counted in full even when reflinked: shared extents unshare on write).
  Admission at checkpoint/fork time: live + checkpoints + new <=
  `instance.storage_max`, instances + all checkpoints + new <=
  `host.storage`, checked again after the copy with the bytes it really
  took. A copy holds at most min(1,000,000, `instance.inodes_max`)
  entries. `checkpoints/` is one of `storage.trees`: the storage scan
  charges it to the instance (instance limits and host total), and in hard
  mode it carries the instance's project id (+ PROJINHERIT).
- **Fork.** `spawn` with the source's image, limits and agent config (the
  caller owns it), launch record first so the new pool uid is held, copy
  with the uid remap, then `agent.json` with the source's session id and
  `fork_session: true`. The first turn passes `--resume <id>
  --fork-session` (claude) or `exec fork <id>` (codex); the new session id
  it reports clears the flag. On light/limits_only the claude project dir
  (keyed by the host workspace path) is renamed to the new instance's key.
  The gateway token is minted per instance on its first turn, so the fork
  never shares the source's.

`tests/e2e/t_d5fork_checkpoint.sh` (root: full rung, `--rootless`: light)
runs real claude and codex CLIs against the mock LLM: restore drops a file
written after the checkpoint and the next turn resumes the checkpointed
session (the mock sees the pre-checkpoint history only); a fork takes turns
on its own session id and, as root, its own uid; a checkpoint past
`storage_max` is refused; destroy removes the checkpoints.
