#!/bin/sh
# Example isolation backend (p6-iso, docs/EXTENSIONS.md "Capability
# isolation"): runs each process with plain setsid inside the cgroup the
# daemon started it in. No namespaces of its own, so it declares no caps.
#   ISO_CLAIM_NETNS=true  claim an own net ns it does not have (the core
#                         must not believe it)
#   ISO_REFUSE=<reason>   refuse every launch/join with that reason
case "${PELICAN_ISOLATION_OP:-}" in
probe)
  IFS= read -r hello <&3
  printf '{"pelican":1,"type":"hello","name":"setsid","version":"0.1.0","capabilities":["isolation"],"isolation":{"own_netns":%s}}\n' "${ISO_CLAIM_NETNS:-false}" >&3
  IFS= read -r bye <&3
  exit 0
  ;;
launch | join)
  IFS= read -r req <&3
  if [ -n "${ISO_REFUSE:-}" ]; then
    printf '{"pelican":1,"type":"isolation_result","ok":false,"error":"%s"}\n' "$ISO_REFUSE" >&3
    exit 1
  fi
  printf '%s\n' '{"pelican":1,"type":"isolation_result","ok":true}' >&3
  IFS= read -r go <&3
  case "$go" in *'"type":"go"'*) ;; *) exit 125 ;; esac
  exec 3>&-
  unset PELICAN_ISOLATION_OP PELICAN_EXT_NAME PELICAN_PROTOCOL ISO_CLAIM_NETNS ISO_REFUSE
  # Not a process group leader (the daemon does not make it one), so
  # setsid(1) calls setsid() and execs in place: the pid stays the one the
  # daemon watches.
  exec setsid "$@"
  ;;
*)
  # Long-lived extension mode (protocol v1 on stdin/stdout).
  IFS= read -r hello
  printf '%s\n' '{"pelican":1,"type":"hello","name":"setsid","version":"0.1.0","capabilities":["isolation"]}'
  while IFS= read -r l; do case "$l" in *'"shutdown"'*) exit 0 ;; esac; done
  ;;
esac
