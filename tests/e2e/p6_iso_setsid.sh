#!/bin/bash
# Example isolation backend (p6-iso, docs/EXTENSIONS.md "Capability
# isolation"): runs each process with plain setsid inside the cgroup the
# daemon started it in. No namespaces of its own, so it declares no caps.
# The workload env arrives on fd 3 after go (NUL-terminated, until EOF).
#   ISO_CLAIM_NETNS=true  claim an own net ns it does not have (the core
#                         must not believe it)
#   ISO_REFUSE=<reason>   refuse every launch/join with that reason
#   ISO_DUMP_ENV=<file>   write the helper's own env (before go) there
#   ISO_KEEP_FD3=1        leak fd 3 into the workload (it must be dead)
#   ISO_PRIV_REPORT=<f>   privileged mode test: report caps, cwd and a
#                         cgroup migration attempt to ISO_PARENT, then run
#                         the workload from the request's argv[0] only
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
  if [ -n "${ISO_PRIV_REPORT:-}" ]; then
    {
      grep CapBnd /proc/self/status
      echo "cwd $(pwd)"
      echo "uid $(id -u)"
      if (echo $$ >"$ISO_PARENT/cgroup.procs") 2>/dev/null; then echo "migrate MOVED"; else echo "migrate REFUSED"; fi
      if nsenter -t 1 -C true 2>/dev/null; then echo "setns-cgroup OK"; else echo "setns-cgroup REFUSED"; fi
    } >"$ISO_PRIV_REPORT.$PELICAN_ISOLATION_OP"
  fi
  printf '%s\n' '{"pelican":1,"type":"isolation_result","ok":true}' >&3
  IFS= read -r go <&3
  case "$go" in *'"type":"go"'*) ;; *) exit 125 ;; esac
  envs=()
  while IFS= read -r -d '' kv <&3; do envs+=("$kv"); done
  [ -n "${ISO_KEEP_FD3:-}" ] || exec 3>&-
  if [ -n "${ISO_PRIV_REPORT:-}" ] && [ $# -eq 0 ]; then
    # Privileged: the workload is only in the request; this test helper
    # runs a fixed one.
    set -- sleep 1000
  fi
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
