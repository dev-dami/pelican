#!/usr/bin/env python3
# THROWAWAY SPIKE (spike-wave): the wave. N logical agents, at most K live processes.
# Each agent: turn (headless CLI run that exits) -> think (exp, mean THINK s) -> resume turn ...
# Admission: run a due agent only if live < K and the wave cgroup is below MEM_GUARD of memory.max.
# usage: wave.py <N> <K> <duration_s> <think_mean_s> [claude_fraction=0.5]
import json, os, random, subprocess, sys, time, heapq, shutil
W = os.path.dirname(os.path.abspath(__file__)); CG = '/sys/fs/cgroup/spike-wave'
S = os.environ.get('S', '/tmp/claude-0/-root-sail-work/6c43960a-f9ed-4b82-a0c4-e7b7f45264e7/scratchpad/wave')
N, K, DUR, THINK = int(sys.argv[1]), int(sys.argv[2]), float(sys.argv[3]), float(sys.argv[4])
CF = float(sys.argv[5]) if len(sys.argv) > 5 else 0.5
GUARD = float(os.environ.get('MEM_GUARD', 0.80))
random.seed(7)
leaf = f'{CG}/agents/wave'; os.makedirs(leaf, exist_ok=True)
memmax = int(open(f'{CG}/memory.max').read())
turnlog = f'{S}/logs/wave_turns.log'; open(turnlog, 'w').close()
kinds = ['claude' if random.random() < CF else 'codex' for _ in range(N)]
nturns = [0] * N
due = [(random.uniform(0, THINK), i) for i in range(N)]  # first turn spread over one think period
heapq.heapify(due)
live = {}  # pid -> (agent, popen, due_t, start_t)
waits, durs, fails, peak_live, peak_mem, samples = [], [], 0, 0, 0, []
cpu0 = int(dict(l.split() for l in open(f'{CG}/agents/cpu.stat'))['usage_usec'])
t0 = time.time(); last_sample = 0
env = dict(os.environ, TURNLOG=turnlog)
def du(p):
    return int(subprocess.run(['du', '-sk', p], capture_output=True, text=True).stdout.split()[0]) if os.path.exists(p) else 0
disk0 = du(f'{S}/h')
while True:
    now = time.time() - t0
    for pid, (a, p, d, s) in list(live.items()):
        if p.poll() is not None:
            del live[pid]; durs.append(now - s); nturns[a] += 1
            if p.returncode != 0: fails += 1
            if now < DUR: heapq.heappush(due, (now + random.expovariate(1 / THINK), a))
    if now >= DUR and not live: break
    mem = int(open(f'{leaf}/memory.current').read())
    peak_mem = max(peak_mem, mem)
    while now < DUR and due and due[0][0] <= now and len(live) < K and mem < GUARD * memmax:
        d, a = heapq.heappop(due)
        p = subprocess.Popen([f'{W}/turn.sh', kinds[a], f'w{a}', '1' if nturns[a] else '0', 'agents/wave'], env=env,
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        live[p.pid] = (a, p, d, now); waits.append(now - d)
        mem += 60 << 20  # assume a new turn will grow; re-read next loop
    peak_live = max(peak_live, len(live))
    if now - last_sample > 30:
        last_sample = now
        backlog = sum(1 for x in due if x[0] <= now)
        samples.append({'t': round(now), 'live': len(live), 'backlog': backlog, 'mem_MB': mem >> 20, 'turns': len(durs)})
        print(json.dumps(samples[-1]), flush=True)
    time.sleep(0.05)
el = time.time() - t0
cpu = (int(dict(l.split() for l in open(f'{CG}/agents/cpu.stat'))['usage_usec']) - cpu0) / 1e6
qs = sorted(waits); ds = sorted(durs)
pct = lambda a, q: round(a[min(len(a) - 1, int(q * len(a)))], 2) if a else None
disk1 = du(f'{S}/h'); touched = sum(1 for x in nturns if x)
cpu_by = {}
for l in open(turnlog):
    k, _, r, rc, u, s_ = l.split()[:6]
    tosec = lambda x: float(x[:-1].split('m')[0]) * 60 + float(x[:-1].split('m')[1])
    c = cpu_by.setdefault(f'{k}_{"resume" if r == "1" else "first"}', [0, 0.0]); c[0] += 1; c[1] += tosec(u) + tosec(s_)
peak_cg = int(open(f'{leaf}/memory.peak').read()) >> 20
out = {'N': N, 'K': K, 'dur_s': DUR, 'think_mean_s': THINK, 'claude_frac': CF, 'elapsed_s': round(el), 'turns': len(durs),
       'turns_per_min': round(len(durs) / (DUR / 60), 1), 'fails': fails, 'agents_touched': touched,
       'resumed_turns': sum(max(0, x - 1) for x in nturns),
       'queue_wait_s': {'p50': pct(qs, .5), 'p95': pct(qs, .95), 'max': pct(qs, 1)},
       'turn_s': {'p50': pct(ds, .5), 'p95': pct(ds, .95)}, 'peak_live': peak_live, 'peak_mem_MB_sampled': peak_mem >> 20,
       'cg_memory_peak_MB': peak_cg, 'cpu_s': round(cpu), 'cpu_s_per_turn': round(cpu / max(1, len(durs)), 2),
       'cpu_per_turn_by_kind': {k: round(v[1] / v[0], 2) for k, v in cpu_by.items()}, 'turn_counts_by_kind': {k: v[0] for k, v in cpu_by.items()},
       'disk_KB_growth': disk1 - disk0, 'disk_KB_per_turn': round((disk1 - disk0) / max(1, len(durs)), 1),
       'disk_KB_per_touched_agent': round((disk1 - disk0) / max(1, touched), 1), 'samples': samples}
print(json.dumps(out))
open(os.path.join(W, 'results.jsonl'), 'a').write(json.dumps({'wave': out}) + '\n')
