#!/bin/bash
# Example isolation backend (p6-iso, docs/EXTENSIONS.md "Capability
# isolation"): runs each process with plain setsid inside the cgroup the
# daemon started it in. No namespaces of its own, so it declares no caps.
# The workload env arrives on fd 3 after go (NUL-terminated, until EOF); the
# helper then acknowledges it with {"type":"env_ok","bytes":N,"entries":M}
# (what it read) and runs the workload.
#   ISO_CLAIM_NETNS=true  claim an own net ns it does not have (the core
#                         must not believe it)
#   ISO_REFUSE=<reason>   refuse every launch/join with that reason
#   ISO_DUMP_ENV=<file>   write the helper's own env (before go) there
#   ISO_KEEP_FD3=1        leak fd 3 into the workload (it must be dead)
#   ISO_NO_ACK=1          never send env_ok (the core must refuse the launch)
#   ISO_REPORT=<f>        report uid, capability sets and a cgroup migration
#                         attempt (to ISO_PARENT) in <f>.<op>
case "${PELICAN_ISOLATION_OP:-}" in
probe)
  IFS= read -r hello <&3
  printf '{"pelican":1,"type":"hello","name":"setsid","version":"0.1.0","capabilities":["isolation"],"isolation":{"own_netns":%s}}\n' "${ISO_CLAIM_NETNS:-false}" >&3
  IFS= read -r bye <&3
  exit 0
  ;;
launch | join)
  [ -n "${ISO_DUMP_ENV:-}" ] && env >"$ISO_DUMP_ENV.$PELICAN_ISOLATION_OP"
  IFS= read -r req <&3
  if [ -n "${ISO_REFUSE:-}" ]; then
    printf '{"pelican":1,"type":"isolation_result","ok":false,"error":"%s"}\n' "$ISO_REFUSE" >&3
    exit 1
  fi
  if [ -n "${ISO_REPORT:-}" ]; then
    {
      grep -E 'CapBnd|CapEff|CapPrm' /proc/self/status
      echo "uid $(id -u)"
      if (echo $$ >"$ISO_PARENT/cgroup.procs") 2>/dev/null; then echo "migrate MOVED"; else echo "migrate REFUSED"; fi
    } >"$ISO_REPORT.$PELICAN_ISOLATION_OP"
  fi
  printf '%s\n' '{"pelican":1,"type":"isolation_result","ok":true}' >&3
  IFS= read -r go <&3
  case "$go" in *'"type":"go"'*) ;; *) exit 125 ;; esac
  envs=()
  env_bytes=0
  # Count what is read (bytes, not characters).
  LC_ALL=C
  while IFS= read -r -d '' kv <&3; do envs+=("$kv"); env_bytes=$((env_bytes + ${#kv} + 1)); done
  # EOF: the whole env is in. Acknowledge it, or the core refuses the launch.
  [ -n "${ISO_NO_ACK:-}" ] || printf '{"type":"env_ok","bytes":%d,"entries":%d}\n' "$env_bytes" "${#envs[@]}" >&3
  [ -n "${ISO_KEEP_FD3:-}" ] || exec 3>&-
  setsid_bin="$(command -v setsid)"
  # Not a process group leader (the daemon does not make it one), so
  # setsid(1) calls setsid() and execs in place: the pid stays the one the
  # daemon watches.
  exec env -i "${envs[@]}" "$setsid_bin" "$@"
  ;;
*)
  # Long-lived extension mode (protocol v1 on stdin/stdout).
  IFS= read -r hello
  printf '%s\n' '{"pelican":1,"type":"hello","name":"setsid","version":"0.1.0","capabilities":["isolation"]}'
  while IFS= read -r l; do case "$l" in *'"shutdown"'*) exit 0 ;; esac; done
  ;;
esac
