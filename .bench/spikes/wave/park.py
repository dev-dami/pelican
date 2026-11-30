#!/usr/bin/env python3
# THROWAWAY SPIKE (spike-wave): park ladder on a cgroup of live agents waiting on a stream.
# usage: park.py <n_claude> <n_codex> <hold_secs> [--reclaim]
# Flow: spawn agents in park/<tag>; when all are mid-stream, freeze; optionally
# memory.reclaim to swap; hold (the mock finishes the stream into the socket buffer meanwhile);
# thaw; measure time until every agent sent its follow-up request (= wake-to-next-request,
# includes swap-in), and whether every turn still exits 0 (stream survived the freeze).
import json, os, subprocess, sys, time, urllib.request
W = os.path.dirname(os.path.abspath(__file__)); CG = '/sys/fs/cgroup/spike-wave'
PORT = int(os.environ.get('PORT', 8787))
nc, nx, hold = int(sys.argv[1]), int(sys.argv[2]), float(sys.argv[3]); reclaim = '--reclaim' in sys.argv
tag = os.environ.get('TAG', f'park{int(time.time())}'); leaf = f'{CG}/park/{tag}'
os.makedirs(leaf, exist_ok=True)
if os.environ.get('ZWB') == '0': open(f'{leaf}/memory.zswap.writeback', 'w').write('0')  # keep parked pages compressed in RAM
rd = lambda f: open(f'{leaf}/{f}').read()
st = lambda: json.loads(urllib.request.urlopen(f'http://127.0.0.1:{PORT}/__stats').read())
llm = lambda s: s['anth'] + s['oai']
def mem():
    m = dict(l.split() for l in rd('memory.stat').splitlines())
    return {'cur_MB': round(int(rd('memory.current')) / 2**20, 1), 'anon_MB': round(int(m['anon']) / 2**20, 1),
            'swap_MB': round(int(rd('memory.swap.current')) / 2**20, 1), 'zswap_MB': round(int(rd('memory.zswap.current')) / 2**20, 1)}
def frozen(): return dict(l.split() for l in rd('cgroup.events').splitlines())['frozen'] == '1'
N = nc + nx
s0 = st(); procs = []
for i in range(N):
    k = 'claude' if i < nc else 'codex'
    procs.append(subprocess.Popen([f'{W}/turn.sh', k, f'{tag}-{i}', '0', f'park/{tag}']))
t0 = time.time()
while llm(st()) < llm(s0) + N and time.time() - t0 < 120: time.sleep(0.02)
time.sleep(2)  # mid-stream
r = {'tag': tag, 'n_claude': nc, 'n_codex': nx, 'hold_s': hold, 'reclaim': reclaim,
     'zswap_writeback': os.environ.get('ZWB', '1'), 'zswap': open('/sys/module/zswap/parameters/enabled').read().strip(), 'before': mem()}
t = time.time(); open(f'{leaf}/cgroup.freeze', 'w').write('1')
while not frozen(): time.sleep(0.0005)
r['freeze_ms'] = round((time.time() - t) * 1000, 1)
if reclaim:
    t = time.time()
    amt = os.environ.get('RECLAIM') or str(int(r['before']['anon_MB'] * 2**20) if os.environ.get('ZWB') == '0' else '4G'); r['reclaim_req'] = amt
    try: open(f'{leaf}/memory.reclaim', 'w').write(amt)
    except OSError as e: r['reclaim_err'] = e.strerror
    r['reclaim_ms'] = round((time.time() - t) * 1000); r['after_reclaim'] = mem()
rest = hold - (time.time() - t)
if rest > 0: time.sleep(rest)
r['parked'] = mem()
if os.environ.get('PREFETCH') == '1':
    r['prefetch'] = subprocess.run(['python3', f'{W}/prefetch.py', leaf], capture_output=True, text=True).stdout.strip(); r['prefetched'] = mem()
s1 = st()
t = time.time(); open(f'{leaf}/cgroup.freeze', 'w').write('0')
while frozen(): time.sleep(0.0005)
r['thaw_ms'] = round((time.time() - t) * 1000, 1)
lat = []; base = llm(s1); last = base
while time.time() - t < 120 and last < base + N:
    c = llm(st())
    for _ in range(c - last): lat.append(round(time.time() - t, 2))
    last = c; time.sleep(0.01)
r['wake_to_next_req_s'] = {'n': len(lat), 'p50': lat[len(lat) // 2] if lat else None, 'max': lat[-1] if lat else None}
r['after_wake_1s'] = mem()
for p in procs: p.wait()
r['exit_ok'] = sum(p.returncode == 0 for p in procs); r['exit_fail'] = N - r['exit_ok']
r['fail_rcs'] = [p.returncode for p in procs if p.returncode != 0]
print(json.dumps(r))
open(os.path.join(W, 'results.jsonl'), 'a').write(json.dumps(r) + '\n')
try: os.rmdir(leaf)
except OSError: pass
