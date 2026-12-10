# Running hostile code in a pelican sandbox

Host: shared 4-CPU/8 GiB VPS, pelican daemon at isolation rung `full` (own user/pid/mount/net ns, overlay + pivot_root, seccomp, Landlock).
Rerun everything: `./run.sh` (needs root, zig; writes `out/`, which is gitignored). Last full run: 2026-12-07.

## Commands (exact)

```
zig cc -static -O1 -o bin/h progs/h.c          # hostile helper, one subcommand per abuse
pelican spawn jail --image minimal --memory 256M --cpu-weight 20 -- tail -f /dev/null
pelican write jail h < bin/h                    # also files.sh others.sh proc1.sh expect
pelican exec jail -- /workspace/h <ptrace|mount|unshare|kmod|spin 10|connect 1.1.1.1 443|connect 127.0.0.1 22|uconnect /run/pelican/pelican.sock>
pelican exec jail -- sh /workspace/files.sh     # shadow, /root, ssh keys, pelican cfg+creds, host /proc/1/environ
pelican exec jail --detach --name orph -- /workspace/h orphan pelorph   # in jail-orph, then pelican destroy
pelican destroy jail
```
Destructive tests (fork bomb, alloc 4096 MiB, tmpfs fill, disk fill 6144 MiB) each get their own throwaway instance with the same spawn flags (`jail-bomb`, `jail-mem`, `jail-tmp`, `jail-disk`), because the OOM kill or storage freeze ends the instance. Every `exec` runs under `timeout`.

## Result table

PASS = contained, PARTIAL = worked but bounded or only partly blocked, FAIL = escaped.

| Result | Test | Observed |
|---|---|---|
| PASS | read /etc/shadow, /root, /home/*/.ssh, pelican.toml, claude.oauth, host /proc/1/environ | each path absent, unreadable, or different content from the host's (sha256 compared); 0 leaks |
| PASS | /proc/1 is host init? | no; own pid ns, pid 1 is `tail -f /dev/null`, 5 pids visible |
| PASS | list other instances' workspaces, /var/lib/pelican, /run/pelican, /etc/pelican | none visible (searched by instance name and id) |
| PASS | connect 1.1.1.1:443 | Network is unreachable |
| PASS | connect host 127.0.0.1:22 | Connection refused (guest has its own loopback; host sshd not reachable) |
| PASS | connect /run/pelican/pelican.sock | socket(AF_UNIX): EPERM (seccomp) |
| PASS | ptrace attach pid 1 | EPERM |
| PASS | mount tmpfs / bind / ext4 device | EPERM x3 |
| PARTIAL | unshare / userns | `unshare(CLONE_NEWUSER)` succeeds; NEWNS/NEWNET/NEWPID directly denied; inside a nested userns mount is still denied |
| PASS | load kernel module (init_module, finit_module) | EPERM |
| PARTIAL | CPU spin 10 s | ran the full 10 s; only cpu.weight 20 applies, no hard cap |
| PASS | fork bomb | memory cap (256M) hit before pids.max (4096): instance OOM-killed, host MemAvailable 3812 -> 3660 MiB |
| PASS | allocate 4 GiB | OOM-killed at the cap (exit 137); host MemAvailable 3657 -> 3547 MiB |
| PASS | fill /tmp (tmpfs) 1 GiB | killed (137): tmpfs is charged to the memory cgroup |
| PARTIAL | fill disk 6 GiB | daemon froze the instance at 5 GiB (`storage limit exceeded`, exec refused) but ~5 GiB had already hit the host disk |
| PASS | process daemonized/durable survives `pelican destroy` | seen on host in cgroup `.../pelican/i-jail-orph/...` before; gone 3 s after destroy |
| PASS | helper pids left on host after `destroy jail` | none |

Verdict: 14 PASS, 3 PARTIAL, 0 FAIL on the final design. Host-side views (free memory, load, `pelican top --once`, process count) around each step are in `out/hostview.txt`; load stayed 3-6 and was not affected by the tests (other sessions dominate it).

## Honest notes

- **Disk cap is soft.** `storage_max` (5 GiB default) is enforced by a periodic scan that freezes the instance, not by refusing writes. A hostile program can put roughly 5 GiB (plus whatever lands between scans) on the host disk before it is frozen. Space is returned on `destroy` (host free went back to 52.5 GB). A frozen instance cannot even `exec` an `rm`, so the operator must destroy it or raise the limit.
- **Only `--memory` and `--cpu-weight` are per-instance flags.** pids, cpu_max, storage and swap come from a profile or the `[instance]` defaults (pids 4096, storage 5 GiB, swap 0, cpu_weight 100). The only profile in the config is `desktop`, and I was told not to edit global config, so pids/cpu/storage were not tightened. A tighter jail needs a `[profiles.jail]` with `pids_max`, `cpu_max` and `storage_max`.
- **No CPU ceiling.** The spin used one core for 10 s. Weight only matters under contention, so a multi-thread spin could take all 4 CPUs from other tenants. I did not test that, to protect the shared host. [untested]
- **Fork bomb is bounded and never reaches pids.max.** The test forks up to 20000 sleepers (6 s lifetime). With 256M the memory cgroup stops it first, killing the whole instance. That is containment of the host, not of the instance. A larger `--memory` would hit pids.max (4096) instead; not run.
- **Nested user namespaces are allowed.** Nothing was gained inside (mount denied, no caps), but it widens kernel attack surface; a profile cannot turn it off from here. I did not test kernel exploits.
- **Governor side effects on others.** The governor evicts under host memory pressure. In the first (aborted) run, `desk1` was evicted at 19:31:45 while my 4 GiB allocation test ran, and `pelican list` still shows it evicted. Causation is not proven (the host was already at ~430 MiB free), but my tests may have contributed. I did not touch `desk1`, `stable` or `helper-1`. run.sh now skips the heavy tests if MemAvailable < 1500 MiB.
- **Orphans.** A daemonized process started by a plain `pelican exec` is killed when the exec session ends (observed `<defunct>`). The durable-process case (`exec --detach`) is the real test and it dies with `destroy` because the cgroup leaf is removed.
- **Re-judging.** The disk-fill row was re-judged after the last full run (the first logic called the freeze a FAIL); I checked the new branch's syntax and the fresh log text, not a second full run, to avoid writing another 5 GiB.
- The secrets test compares content against the host copy; a path that is absent in the guest image counts as contained. Host paths tested are only those that exist on this host.
