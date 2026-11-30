# spike-wave RESULTS (THROWAWAY SPIKE — measurements, not product code)

Question: can thousands of logical Claude Code / Codex agents live on one VPS for days if only
K processes are live at once ("the wave")? What do park/KSM/per-turn-exec buy?

Box: kernel 6.8, 4 CPU, 7.9 GB RAM, 8 GB /swapfile. All load ran in `/sys/fs/cgroup/spike-wave`
(memory.max=1536M, swap.max=4G, cpu.max=2 CPUs) while the lead's e2e tests shared the host.
CLIs: claude 2.1.332 (single Bun ELF, 400 MB file), codex-cli 0.171.0 (native musl binary,
exec'd directly — not via the npm node wrapper). Both pointed at `mock.js` (local SSE server,
Anthropic Messages + OpenAI Responses), fake keys, per-agent temp HOME/CLAUDE_CONFIG_DIR/CODEX_HOME.
Every turn = slow streamed text (5 chunks/s) + one Bash tool call (`ls -la && git status`) + a
short follow-up reply, so tool execution is exercised. All numbers [observed] unless labelled.

## Headline

| technique | MB RAM per idle agent | agents per GB RAM | wake latency |
|---|---|---|---|
| live process waiting on LLM (claude) | 103 PSS (97 anon) | ~10 | 0 (already live) |
| live process waiting on LLM (codex, 30 copies) | 25 PSS (21 anon) | ~40 | 0 |
| + KSM (PR_SET_MEMORY_MERGE) | claude -5.5, codex -2.7 | ~10 / ~43 | 0 |
| frozen (cgroup.freeze), no reclaim | same as live | same | thaw 1–23 ms; next request 1.06 s p50 (incl. tool run) |
| frozen + memory.reclaim to disk swap | 3.5–4.2 resident (+97/21 MB on swap) | ~250 | thaw <25 ms, but 5.5–36 s p50 to resume work (swap-in) |
| frozen + reclaim, zswap (lzo/zbud default) | not usable: see park §3 | — | 12–42 s |
| per-turn exec, session on disk, no process | 0 (disk only, see §4) | RAM-unbounded; CPU-bound | cold start 0.5–0.9 s to first request (2–14 s under load) |

**Binding constraint is CPU, not RAM, for per-turn exec:** ~2.8 CPU-s per claude turn and ~1.5
CPU-s per codex turn (startup + tool + exit). See §4/§5.

## 1. Per-process cost, mid-turn waiting on the stream (N=1, 3 reps)

| | RSS MB | PSS MB | anon MB | cold start → first LLM request | exit after last byte | CPU-s/turn |
|---|---|---|---|---|---|---|
| claude | 169–178 | 127–136 | 96–106 | 0.82–0.92 s (2.4 s once, loaded host) | 87–265 ms | 2.84 |
| codex  | 135–137 | 135–137 (115 file) | 21–22 | 0.46–0.62 s (3.3 s once) | 230–1020 ms | 1.54 |

- claude's resident cost is its own heap (~100 MB anon, unshared). codex's RSS is mostly the
  mapped binary (115 MB file pages, shared across copies); its private cost is ~21 MB.
- codex by default `git clone`s the plugin marketplace from GitHub into `$CODEX_HOME/.tmp/plugins`
  on first run: **105 MB disk per agent** plus `git`+`git-remote-http` children (~10 MB anon each)
  mid-turn. `[features] plugins = false` in config.toml removes it (home 107 MB → 1.4 MB).
- claude refuses `--dangerously-skip-permissions` as root; used `--allowedTools Bash` instead.

## 2. Sharing and KSM

| run | PSS MB / agent | anon MB / agent | KSM merged (total) |
|---|---|---|---|
| claude ×1 / ×10 | 136 / 103 | 106 / 97 | — |
| claude ×10 + KSM | 105 | 105 | 54.9 MB (5.5 MB/agent, ~5%) |
| codex ×1 / ×10 / ×30 | 136 / 33 / 25 | 21 / 21.5 / 21 | — |
| codex ×30 + KSM | 24 | 23 | 81.3 MB (2.7 MB/agent, ~12%) |

- claude ×30 not run: 30 × ~100 MB anon exceeds the 1.5 GB cap. Its anon does not share, so
  ×30 ≈ 30 × 100 MB [assumed, linear from ×10].
- KSM via `ksm_exec.py` (prctl PR_SET_MEMORY_MERGE, inherited across exec) with run=1,
  pages_to_scan=1000: merges little — JS/Rust heaps are pointer-dense and per-process. Low value.

## 3. Park ladder (cgroup of live agents waiting mid-stream)

| run | agents | freeze | reclaim | resident after | thaw | wake → next request p50 / max | turns ok |
|---|---|---|---|---|---|---|---|
| freeze only, 10 s | 3c+3x | 9 ms | — | — | 1 ms | 1.06 / 1.44 s | 6/6 |
| freeze only, 150 s | 2c+2x | 16 ms | — | — | 5 ms | 1.08 / 1.08 s | 4/4 |
| disk swap, zswap off | 10c+10x | 513 ms* | 1.07 GB in 4.9 s | 69 MB (3.5/agent) | 8 ms | 5.5 / 28 s | 20/20 |
| disk swap, zswap off | 3c+3x | 8 ms | 396 MB in 1.5 s | 25.5 MB (4.2/agent) | 23 ms | 36 / 37 s | 6/6 |
| zswap on, writeback on | 10c+10x | 9 ms | 33 s (pool drained to disk) | 68 MB | 2.5 ms | 42 / 51 s | 20/20 |
| zswap on, writeback=0 | 3c+3x | 25 ms | stalled: 43 MB → 11 MB pool | 374 MB | 11 ms | 3.3 s | 6/6 |

\* the cgroup was at memory.max (startup peak) when frozen.
- Freeze/thaw are cheap (ms). The cost is swap-in on wake: page-at-a-time faults from the
  swapfile, 5–36 s for ~100 MB/agent under a 2-CPU cap and a busy host.
- zswap pool is charged to the cgroup, so `memory.reclaim` also shrinks the pool → writeback to
  disk; with `memory.zswap.writeback=0` lzo/zbud rejects most pages and reclaim stalls. Default
  zswap is not a usable park tier here. zstd+zsmalloc [untested].
- Stream survival: freezes of 10 s, ~33 s and 150 s all completed (exit 0) — the mock finished
  writing into the socket buffer and the CLIs read it on thaw. Real API idle/keepalive timeouts
  on a frozen client [untested]; expect only short freezes to be safe upstream.
- Prefetch before thaw (`prefetch.py`: process_madvise(MADV_WILLNEED) over every private writable
  mapping, while still frozen): 3c+3x, 358 MB on swap → 347 MB resident again, then thaw: wake
  **2.55 s p50 / 3.1 s max vs 36 s without** (same shape run). The prefetch itself is async; its
  duration was not cleanly timed (bounded by 60 s; a re-run timed out) [observed, n=1].

## 4. Wave sim

`wave.py 1500 14 720 2400`: N=1500 logical agents (50% claude / 50% codex), K=14 live max,
memory guard 80% of memory.max, think time exp(mean 40 min), 12 min run, 6 s streamed reply/turn.

| metric | value |
|---|---|
| turns | 518 (458 first turns, 60 resumes via `claude -p --resume` / `codex exec resume --last`) |
| failures | 0 |
| throughput | 43.2 turns/min (CPU-bound: 1256 CPU-s in 720 s = 1.74 of 2 CPUs) |
| queue wait (due → start) | p50 0.05 s, p95 14.6 s, max 18.4 s |
| turn wall | p50 13.8 s, p95 24.9 s (6 s of it is the stream) |
| peak RAM (cgroup memory.peak) | 1265 MB at 14 live (~90 MB per live slot, mix) |
| CPU per turn | claude first 3.35 s, resume 2.79 s; codex first 1.58 s, resume 0.94 s |
| disk per touched agent | 0.92 MB (workspace .git 184 KB; claude home ~190 KB, session jsonl ~150 KB; codex home ~1.1 MB, mostly sqlite) |
| disk per resumed turn | +4–15 KB with mock-sized replies; real transcripts are larger [assumed 50–500 KB] |

Extrapolation for days [assumed linear]: 2 CPUs → ~62k turns/day; 4 CPUs → ~120k/day. Disk ≈ 1 MB
per agent + turn growth (mock: ~0.6 GB/day at 62k turns; real 3–30 GB/day at 50–500 KB/turn).
RAM for idle agents ≈ 0, so N is set by turn rate: N = turns_per_day / turns_per_agent_per_day.
3000 agents fit on 2 CPUs only if each takes ≤ 1 turn per ~70 min (≤ ~35 min on 4 CPUs).

## 5. Recommendation

- **agents per GB**: live waiting claude ~10, codex ~40; frozen+swapped ~250 (but disk swap ~100 MB
  per claude); per-turn exec: idle agents cost no RAM — RAM only sizes K.
- **K formula**: K = min( (memory_cap − daemon/mock) / m_live , CPUs × T_turn / c_turn ), with
  m_live ≈ 120 MB claude / 35 MB codex (incl. startup peak, git helpers) and c_turn ≈ 2.4 CPU-s
  mixed, T_turn ≈ 14 s. Here: RAM 1536/90 ≈ 17, CPU 2×14/2.4 ≈ 12 → **CPU binds**.
  **N formula**: N = (60 × CPUs / c_turn) × mean_think_minutes.
- **What the governor/daemon needs**:
  1. Per-turn exec as the default mode (session + workspace on disk, CLI's own resume). This is
     the only technique that gets to thousands of agents; it was 518/518 green.
  2. An admission queue with K from the formula above, gated on CPU (cpu.pressure) as well as RAM.
  3. Park tier = cgroup.freeze (ms, survives ≥150 s against the mock) for short holds; reclaim to
     swap only if wake does a MADV_WILLNEED prefetch before thaw (36 s → 2.6 s). Skip zswap
     defaults; skip KSM (≤12% saving, extra ksmd CPU).
  4. Per-agent CLI config: codex `[features] plugins = false` (else 105 MB disk + GitHub clone per
     agent); claude cannot use `--dangerously-skip-permissions` as root.
  5. No zygote yet: claude is a single Bun binary and codex a native binary — no fork-server hook;
     cold start is already 0.5–0.9 s. The CPU per turn (startup + JIT) is the cost a zygote would
     need to cut, and only CLI support could provide it [assumed].

## Host knobs and cleanup

- Changed and restored: KSM `run` 0→1→2 (unmerge)→0, `pages_to_scan` 100→1000→100; zswap
  `enabled` N→Y→N. Originals recorded in `host_orig.txt`. [observed] after cleanup: run=0,
  pages_to_scan=100, pages_sharing=0, zswap N.
- `cleanup.sh`: cgroup.kill on spike-wave, removed all leaves and the cgroup, removed scratch dir,
  no listener on :8787, 0 spike processes, swap back to 739 MB used. No temp users were created.
- Swap peak during the run stayed inside memory.swap.max=4G; RAM inside memory.max=1536M.

Files: `mock.js` mock LLM · `lib.sh` env/config · `turn.sh` one turn · `procs.py` §1–2 ·
`ksm_exec.py` KSM wrapper · `park.py` + `prefetch.py` §3 · `wave.py` §4 · `results.jsonl` raw data.
