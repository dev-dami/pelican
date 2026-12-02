# Pelican Core (codename Project Sail): v0.1 scope
Source: docs/ARCHITECTURE.md (§n = its sections). Its numbers are stretch targets, not measurements. Host facts below are from this box only (kernel 6.8, Zig 0.16.0, cgroup2 with memory+PSI, io_uring on, landlock, no criu, AppArmor limits unprivileged userns). [observed]

## (a) Pitch and problem
Pitch: one Zig binary turns part of a VPS into thousands of isolated, persistent coding-agent instances that sleep when idle (intro, §2). [observed]
Problem: a server per agent is wasteful. Idle agents should hold no RAM, and Sail must stay inside an operator-set cgroup budget (§2, §3). [observed]

## (b) What goes in v0.1 [assumed]
- Primitives: spawn, exec, read, write, emit, await, checkpoint (session and workspace only), hibernate (evict only), resume, destroy. That is 10 of the 11 in §4.
- Hibernation: Evict only. §9 makes it the default and defers full process hibernation. [observed]
- Extensions: Portable (versioned IPC) and Declarative (§6).
- Later: fork, Suspend and Hibernate levels, Native extensions, live `config reload`, more than one runtime layer, bandwidth cap, memory borrowing.

## (c) Milestones (exit check / benchmark; targets from §8)
- M0: read `[host]`, create the `sail` cgroup with a 6GiB limit, run spawn/exec/destroy. Bench: raw start warm <25ms, cold <100ms; overhead <10MiB.
- M1: read/write/checkpoint, and register 1,000 dormant instances. Bench: register <1ms, metadata <16KiB.
- M2: emit/await, journal, `[actions]` (§5). Bench: in-memory dispatch <100µs and 100k ev/s; durable throughput reported separately (20k/s [assumed]).
- M3: governor plus evict/resume. Target: 1,000 instances in 6GiB, about 23 active (§3). Bench: session resume <50ms; process restore N/A.
- M4: Portable and Declarative extensions; review→fix→test chain runs end to end. Bench: env ready <500ms; agent start vs raw start.

## (d) Isolation [assumed choice]
- Namespaces: user, pid, mount, ipc, uts, plus net with no interfaces (= `network="deny"`).
- One cgroup v2 child per instance.
- overlayfs: shared read-only layers with a writable workspace (§7).
- Landlock and a seccomp denylist (io_uring, bpf, keyctl, userfaultfd, perf).
- No Docker or KVM (§11).

Honest claim: instances share the host kernel. One kernel privilege-escalation bug means escape, and side channels and noisy neighbours remain. A VM or gVisor stops these; Sail does not. Never call it microVM-grade (§11). [observed]

## (e) Top risks
1. Zig is pre-1.0 and churns; pin the version. [assumed]
2. CRIU-style process hibernation is hard (§9), and criu is absent here. Deferred.
3. cgroup delegation without root needs systemd `Delegate=` [assumed]. This host runs as root, so rootless is [untested].
4. AppArmor's userns restriction may block rootless spawn on Ubuntu VPSes. [untested]
5. io_uring is disabled on some VPS kernels; keep the epoll fallback (§8). [assumed]
6. Storage overcommit: 1,000 × 5GiB vs a 60GiB budget (§2). Needs quotas.
7. 10,000+ instances per node and live reconcile (§2, §8). [untested]

## (f) Open questions
1. ~~Public name~~ Decided: Pelican Core; Project Sail stays the codename.
2. License (doc silent)?
3. Minimum kernel: 6.1? [assumed]
4. Pin Zig 0.16.0?
5. Does `privileged=false` mean the Sail daemon itself must run rootless?

## (g) Non-goals
VM-grade isolation; process checkpointing; multi-node (doc silent); AI framework, dashboard or DB service (§4); Docker, KVM, Firecracker or Kubernetes (§11); a stable native ABI (§6).
