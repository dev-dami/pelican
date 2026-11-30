#!/usr/bin/env python3
# THROWAWAY SPIKE: prctl(PR_SET_MEMORY_MERGE=67, 1) then exec argv. Flag survives fork+exec (kernel >= 6.4).
import ctypes, os, sys
libc = ctypes.CDLL(None, use_errno=True)
if libc.prctl(67, 1, 0, 0, 0) != 0:
    sys.stderr.write(f'prctl PR_SET_MEMORY_MERGE failed errno={ctypes.get_errno()}\n'); sys.exit(97)
os.execvp(sys.argv[1], sys.argv[1:])
