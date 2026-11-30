# ADR 0001: Agent density (thousands of Claude Code / Codex agents on one VPS)

- Status: accepted (v0.2)
- Date: 2026-11-30
- Evidence: spike `agent/spike-wave` @ 01ea308, `.bench/spikes/wave/RESULTS.md` and `results.jsonl`.
  Every number below comes from that spike and is [observed] unless labelled [assumed] or [untested].

## Context

Pelican should hold thousands of logical coding agents (Claude Code and Codex CLIs) on one ordinary
VPS for days. A logical agent spends almost all of its life idle: waiting for the next user prompt,
often for tens of minutes. A turn (start, stream from the LLM, run a tool, reply, exit) lasts about
14 s. So the question is what an idle agent costs, and how fast it can do work again.

The model is how V8 isolates get density: each tenant's idle cost is small, the engine is shared,
and parking or waking a tenant is cheap. We copy the shape of that, not the code. We do not embed or
fork V8: the agents are third-party CLIs (claude is a single 400 MB Bun ELF, codex a native musl
binary) and Pelican has no hook inside them. In our case:

| V8 isolate idea | Pelican equivalent |
|---|---|
| small per-tenant heap | idle agent = session files + workspace on disk, no process |
| shared engine code | CLI binary pages shared through the page cache (codex: 115 MB file-backed, shared across copies) |
| fast create from snapshot | exec + the CLI's own session resume (0.5–0.9 s to first LLM request) |
| scheduler limits live isolates | admission: only K agents run a turn at once |

Spike box: kernel 6.8, 4 CPU, 7.9 GB RAM, 8 GB swapfile. Load ran in a cgroup capped at 1536 MiB
memory, 4 GiB swap, 2 CPUs, sharing the host with other tests. CLIs: claude 2.1.332, codex-cli
0.171.0, against a local mock LLM (streamed text at 5 chunks/s plus one Bash tool call per turn).

What one live agent costs while it waits on the stream (N=1, 3 reps):

| | PSS MB | private anon MB | cold start to first request | CPU-s per turn |
|---|---|---|---|---|
| claude | 127–136 (103 at ×10) | 96–106 | 0.82–0.92 s | 2.84 |
| codex | 135–137 (25 at ×30) | 21–22 | 0.46–0.62 s | 1.54 |

Two facts follow. RAM: a live claude costs about 100 MB of unshared heap, so live processes give
about 10 claude or 40 codex agents per GB. CPU: each turn burns 1.5–2.8 CPU-s of start-up, tool run
and exit, so once idle agents cost no RAM, **CPU is the binding limit, not RAM**.

## Options considered

| option | idle RAM per agent | wake | verdict |
|---|---|---|---|
| 1. live process waiting | claude 103 MB PSS, codex 25 MB | 0 | rejected as default: ~10 claude per GB |
| 2. live + KSM (`PR_SET_MEMORY_MERGE`) | claude −5.5 MB (~5%), codex −2.7 MB (~12%) | 0 | rejected: small gain, extra ksmd CPU |
| 3. `cgroup.freeze`, no reclaim | same as live | thaw 1–23 ms; next request 1.06 s p50 | taken, for short parks only |
| 4. freeze + `memory.reclaim` to disk swap | 3.5–4.2 MB resident (+~100 MB claude / ~21 MB codex on swap) | 5.5–36 s p50 (swap-in faults) | rejected alone |
| 5. freeze + reclaim, zswap (lzo/zbud default) | n/a | 12–42 s, or reclaim stalls | rejected |
| 6. option 4 + `MADV_WILLNEED` prefetch before thaw | as option 4 | 2.55 s p50 / 3.1 s max (vs 36 s) | taken, v0.4, only with prefetch |
| 7. per-turn exec, session on disk | 0 RAM; ~0.9 MB disk | 0.5–0.9 s cold start (2–14 s under load) | **taken as default** |
| 8. zygote / fork server | — | — | rejected for now |

Notes per option:

1. **Live process.** Claude's cost is its own heap and does not share; codex's RSS is mostly the
   shared binary. ×30 claude was not run (would exceed the 1.5 GB cap); linear from ×10 [assumed].
2. **KSM.** Merged 54.9 MB over 10 claude, 81.3 MB over 30 codex. JS and Rust heaps are
   pointer-dense and per-process, so little merges.
3. **Freeze only.** Freeze 9–16 ms, thaw 1–5 ms. Streams survived freezes of 10 s, ~33 s and 150 s
   against the mock (the mock finished writing into the socket buffer; the CLI read it on thaw).
   Saves CPU while parked, not RAM.
4. **Freeze + reclaim to swap.** 20 agents: 1.07 GB pushed out in 4.9 s, 69 MB left resident. Wake
   pays page-at-a-time swap-in: 5.5 s p50 / 28 s max (20 agents), 36 s p50 (6 agents). Also costs
   swap space at the full heap size.
5. **zswap.** The pool is charged to the cgroup, so `memory.reclaim` drains it to disk anyway
   (33 s, wake 42 s p50); with `memory.zswap.writeback=0` lzo/zbud rejects most pages and reclaim
   stalls (374 MB stayed resident). zstd + zsmalloc [untested].
6. **Prefetch before thaw.** `process_madvise(MADV_WILLNEED)` over every private writable mapping
   while still frozen brought 347 of 358 MB back, then thaw: 2.55 s p50 wake [observed, n=1]. The
   prefetch duration itself was not cleanly timed (bounded by 60 s; one re-run timed out).
7. **Per-turn exec.** Wave sim: 1500 logical agents (half claude, half codex), K=14 live max, mean
   think time 40 min, 12 min run. 518 turns (458 first, 60 resumed via `claude -p --resume` /
   `codex exec resume --last`), **0 failures**. 43.2 turns/min, using 1.74 of 2 CPUs. Queue wait
   p50 0.05 s, p95 14.6 s. Turn wall p50 13.8 s, p95 24.9 s (6 s is the stream). Peak cgroup RAM
   1265 MB at 14 live, about 90 MB per live slot. CPU per turn: claude 3.35 s first / 2.79 s
   resume, codex 1.58 s / 0.94 s. Disk per touched agent 0.92 MB.
8. **Zygote.** claude is one Bun binary and codex a native binary; neither offers a fork-server
   hook, and cold start is already under 1 s. The cost a zygote would need to cut is per-turn CPU
   (start-up + JIT), and only upstream CLI support could do that [assumed].

## Decision

1. **Per-turn exec is the default agent mode.** Between turns an agent has 0 processes: its
   session and workspace live on disk, and each turn execs the CLI headless with the CLI's own
   session resume (`claude -p --resume <id>`, `codex exec resume`). Idle RAM is ~0, so N is set by
   turn rate, not by RAM.
2. **Admission limits live turns to K**, gated on CPU as well as memory:

   ```
   K = min( (memory_cap − daemon) / m_live ,  CPUs × T_turn / c_turn )
   ```

   with m_live ≈ 120 MB claude / 35 MB codex (incl. start-up peak and git helpers), c_turn ≈ 2.4
   CPU-s mixed, T_turn ≈ 14 s. On the spike cgroup: RAM 1536/90 ≈ 17, CPU 2×14/2.4 ≈ 12, so CPU
   binds. The governor also watches `cpu.pressure` alongside `memory.pressure` and holds the queue
   when either is high, since the formula's constants vary by host and workload. Excess turns wait
   in a queue.
3. **Park tier = `cgroup.freeze` for short holds** (ms to freeze and thaw, survived 150 s against
   the mock). Use it to pause a live turn, not as idle storage.
4. **Reclaim to swap only with prefetch.** A longer park may push a frozen cgroup to swap with
   `memory.reclaim`, but wake must first run `MADV_WILLNEED` over the agent's private mappings
   while still frozen, then thaw (36 s → 2.6 s). Planned for v0.4's park ladder.
5. **No KSM and no zswap by default.** Both measured low or negative value here.
6. **Per-agent CLI config is part of the adapter.** Codex runs with `[features] plugins = false`
   (otherwise each agent `git clone`s the plugin marketplace from GitHub: 105 MB disk plus `git`
   children mid-turn; home shrinks 107 MB → 1.4 MB). Claude refuses
   `--dangerously-skip-permissions` as root, so the root path uses `--allowedTools` instead.

## Capacity (per-turn exec, mixed claude/codex)

The 2-CPU row is the measured shape; other rows scale linearly [assumed]. Throughput uses the
observed 21.6 turns/min per CPU (43.2 on 2 CPUs, 87% busy). N assumes each agent takes one turn per
mean think time; `N ≈ turns/min × think minutes`.

| CPUs | K (CPU bound) | RAM for K live (~90 MB/slot) | turns/min | turns/day | N at 40 min think | N at 70 min think |
|---|---|---|---|---|---|---|
| 2 | 12 (14 run) | ~1.1–1.3 GB | 43 | ~62k | ~1,700 | ~3,000 |
| 4 | ~23 [assumed] | ~2.1 GB [assumed] | ~86 [assumed] | ~124k [assumed] | ~3,500 [assumed] | ~6,000 [assumed] |
| 8 | ~47 [assumed] | ~4.2 GB [assumed] | ~173 [assumed] | ~249k [assumed] | ~6,900 [assumed] | ~12,000 [assumed] |

Add the daemon and page cache for the CLI binaries on top of the RAM column. Claude-heavy mixes
need more CPU per turn (2.8–3.4 CPU-s) and RAM per slot (~120 MB); codex-heavy mixes less.

## Consequences

- **Disk grows per turn.** About 1 MB per touched agent (workspace `.git` 184 KB; claude home
  ~190 KB with ~150 KB session jsonl; codex home ~1.1 MB, mostly sqlite), plus +4–15 KB per resumed
  turn with mock-sized replies. Real transcripts are larger [assumed 50–500 KB per turn], which is
  3–30 GB/day at 62k turns/day [assumed]. Storage quotas and session GC/compaction (v0.4) are
  required, not optional.
- **Cold start is paid every turn.** 0.5–0.9 s idle, 2–14 s under load. Acceptable against a turn of
  ~14 s and a think time of minutes.
- **Frozen clients vs real upstream timeouts [untested].** Freezes only survived against the mock.
  Real API idle or keepalive timeouts on a frozen client are unknown, so only short freezes are
  considered safe upstream until measured.
- **Credentials.** Each turn needs the agent's API key or login state inside the instance. They
  must be injected at turn time (host secret → per-instance env or file), never baked into the
  image or written to the journal, and redacted in logs. Per-agent HOME / `CLAUDE_CONFIG_DIR` /
  `CODEX_HOME` keep sessions apart.
- **CPU, not RAM, is the scarce resource**, so admission and metrics must report CPU pressure and
  queue wait, not only memory.
- **Host shared during the spike.** Numbers carry noise from concurrent tests; the outliers (2.4 s,
  3.3 s cold starts) are from a loaded host.

### What the v0.4 soak must prove

- 1500 agents for 24 h at ≤ 4.5 GB RAM, 0 failed turns, with real-sized transcripts.
- Queue wait stays bounded (spike: p95 14.6 s) when `cpu.pressure` gates admission.
- Disk growth per day matches the estimate above, and GC/compaction keeps it flat.
- Park ladder: freeze, then reclaim + prefetch wake, with prefetch duration measured and wake
  p50 near the spike's 2.6 s at scale (n=1 so far).
- Linear CPU scaling to 4 and 8 CPUs (the table's [assumed] rows).
- Behaviour of frozen clients against real LLM endpoints, or a cap on freeze length if they drop.
