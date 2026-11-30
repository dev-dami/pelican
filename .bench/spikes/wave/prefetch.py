#!/usr/bin/env python3
# THROWAWAY SPIKE: swap a parked (frozen) cgroup's anon memory back in BEFORE thaw, using
# process_madvise(MADV_WILLNEED) on every private writable mapping. usage: prefetch.py <cgroup dir>
import ctypes, os, sys, time
libc = ctypes.CDLL(None, use_errno=True)
SYS_pidfd_open, SYS_process_madvise, MADV_WILLNEED = 434, 440, 3
class iovec(ctypes.Structure): _fields_ = [('base', ctypes.c_void_p), ('len', ctypes.c_size_t)]
cg = sys.argv[1]; t = time.time(); calls = 0; errs = 0
for pid in open(f'{cg}/cgroup.procs').read().split():
    fd = libc.syscall(SYS_pidfd_open, int(pid), 0)
    if fd < 0: continue
    segs = []
    try:
        for l in open(f'/proc/{pid}/maps'):
            a, perms = l.split()[:2]
            if perms[1] == 'w' and perms[3] == 'p':
                lo, hi = (int(x, 16) for x in a.split('-')); segs.append((lo, hi - lo))
    except OSError: pass
    for i in range(0, len(segs), 512):  # IOV_MAX 1024
        chunk = segs[i:i + 512]; arr = (iovec * len(chunk))(*[iovec(b, n) for b, n in chunk])
        r = libc.syscall(SYS_process_madvise, fd, arr, len(chunk), MADV_WILLNEED, 0); calls += 1
        if r < 0: errs += 1
    os.close(fd)
sw = lambda: int(open(f'{cg}/memory.swap.current').read())
s0 = sw()
cur = lambda: int(open(f'{cg}/memory.current').read())
# pages land in swap cache (swap.current stays); wait until they are resident again
while cur() < s0 * 0.9 and time.time() - t < 60: time.sleep(0.02)
print(f'{time.time() - t:.2f} calls={calls} errs={errs} swap_before_MB={s0 >> 20} resident_MB={cur() >> 20}')
