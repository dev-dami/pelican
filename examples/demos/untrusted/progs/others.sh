#!/bin/sh
# Look for other instances' workspaces and pelican state from inside.
found=""
for p in /var/lib/pelican /run/pelican /etc/pelican /var/lib/pelican/instances; do [ -e "$p" ] && found="$found $p"; done
while read -r k a b; do
  [ "$k" = N ] || continue
  hit=$(find / -xdev -maxdepth 6 \( -path /proc -o -path /sys \) -prune -o -name "$a" -print 2>/dev/null | head -n 2)
  [ -n "$hit" ] && found="$found $hit"
done < /workspace/expect
ls /workspace | head -n 20 | tr '\n' ' '; echo
echo "RESULT $([ -z "$found" ] && echo CONTAINED || echo ESCAPED) host-paths-visible:[${found:-none}]"
