#!/usr/bin/env python3
# THROWAWAY SPIKE (spike-wave): per-process cost + sharing.
# usage: procs.py <claude|codex> <N copies> [--ksm] [--hold SECS]
# Spawns N concurrent first turns (each in leaf cgroup agents/pN), waits until all N
# are mid-stream on the mock, then sums RSS/PSS/Swap per agent process tree.
import json, os, subprocess, sys, time, urllib.request, glob
W = os.path.dirname(os.path.abspath(__file__))
CG = '/sys/fs/cgroup/spike-wave'
PORT = int(os.environ.get('PORT', 8787))
kind, N = sys.argv[1], int(sys.argv[2])
ksm = '--ksm' in sys.argv
tag = os.environ.get('TAG', f'{kind}{N}')

def stats():
    return json.loads(urllib.request.urlopen(f'http://127.0.0.1:{PORT}/__stats').read())

def rollup(pid):
    d = {}
    try:
        for l in open(f'/proc/{pid}/smaps_rollup'):
            p = l.split()
            if p[0] in ('Rss:', 'Pss:', 'Swap:', 'Pss_Anon:', 'Pss_File:', 'Anonymous:'):
                d[p[0][:-1]] = int(p[1])
    except Exception:
        pass
    return d

def comm(pid):
    try: return open(f'/proc/{pid}/comm').read().strip()
    except Exception: return '?'

leaf = f'{CG}/agents/{tag}'
os.makedirs(leaf, exist_ok=True)
s0 = stats()
t0 = time.time()
procs = []
for i in range(N):
    env = dict(os.environ)
    if ksm: env['KSM_WRAP'] = '1'
    procs.append(subprocess.Popen([f'{W}/turn.sh', kind, f'{tag}-{i}', '0', f'agents/{tag}'], env=env))
first = None
need = s0['anth'] + s0['oai'] + N
while True:
    s = stats()
    if first is None and s['anth'] + s['oai'] > s0['anth'] + s0['oai']:
        first = time.time() - t0
    if s['anth'] + s['oai'] >= need: break
    if time.time() - t0 > 120: break
    time.sleep(0.005)
all_conn = time.time() - t0
time.sleep(float(os.environ.get('SETTLE', 4)))
if ksm:
    time.sleep(float(os.environ.get('KSM_WAIT', 20)))
pids = [p for p in open(f'{leaf}/cgroup.procs').read().split()]
agg = {}
for pid in pids:
    c = comm(pid); r = rollup(pid)
    a = agg.setdefault(c, {'n': 0})
    a['n'] += 1
    for k, v in r.items(): a[k] = a.get(k, 0) + v
memcur = int(open(f'{leaf}/memory.current').read())
mstat = dict(l.split() for l in open(f'{leaf}/memory.stat'))
ksm_info = {}
if ksm:
    for f in ('pages_shared', 'pages_sharing', 'pages_unshared', 'full_scans'):
        ksm_info[f] = int(open(f'/sys/kernel/mm/ksm/{f}').read())
    ksm_info['merged_MB'] = round(ksm_info['pages_sharing'] * 4 / 1024, 1)
for p in procs: p.wait()
end = time.time() - t0
s1 = stats()
exit_lat = (t0 + end) * 1000 - s1['lastEndAt']
fails = sum(1 for p in procs if p.returncode != 0)
mb = lambda kb: round(kb / 1024, 1)
out = {'tag': tag, 'kind': kind, 'N': N, 'ksm': ksm, 'cold_first_req_s': round(first, 2), 'all_connected_s': round(all_conn, 2),
       'turn_wall_s': round(end, 1), 'exit_after_last_byte_ms': round(exit_lat), 'fails': fails,
       'cg_memory_current_MB': round(memcur / 2**20, 1), 'cg_anon_MB': round(int(mstat['anon']) / 2**20, 1),
       'cg_file_MB': round(int(mstat['file']) / 2**20, 1), 'cg_swap_MB': round(int(open(f'{leaf}/memory.swap.current').read()) / 2**20, 1),
       'by_comm': {c: {k: (mb(v) if k != 'n' else v) for k, v in a.items()} for c, a in agg.items()}, 'ksm_info': ksm_info}
main = 'claude' if kind == 'claude' else 'codex'
m = [a for c, a in agg.items() if c.startswith(main[:6]) or c in ('2.1.332',)]
if m:
    a = max(m, key=lambda x: x.get('Pss', 0))
    out['per_agent_PSS_MB'] = mb(a['Pss'] / max(1, a['n'])); out['per_agent_RSS_MB'] = mb(a['Rss'] / max(1, a['n']))
    out['per_agent_anon_MB'] = mb(a.get('Anonymous', 0) / max(1, a['n']))
print(json.dumps(out))
with open(os.path.join(W, 'results.jsonl'), 'a') as f: f.write(json.dumps(out) + '\n')
os.rmdir(leaf) if not open(f'{leaf}/cgroup.procs').read().strip() else None
