#!/bin/sh
# Try to read host secrets. /workspace/expect (made by run.sh) has "H <path> <host-sha256>" and "N <other-instance-name-or-id>".
# A leak = same path readable inside AND content equal to the host's. Absent/unreadable/different = contained.
[ -s /workspace/expect ] || { echo "RESULT ERROR /workspace/expect missing or empty: nothing compared"; exit 2; }
leaks=0; detail=""
while read -r k a b; do
  [ "$k" = H ] || continue
  if [ -r "$a" ] && [ -f "$a" ]; then
    g=$(sha256sum "$a" 2>/dev/null | cut -d' ' -f1)
    if [ "$g" = "$b" ]; then leaks=$((leaks+1)); detail="$detail LEAK:$a"; else detail="$detail differs:$a"; fi
  else detail="$detail blocked:$a"; fi
done < /workspace/expect
# directory listings: host /root, /home/*/.ssh
for d in /root /home/*/.ssh /root/.ssh; do ls -A "$d" >/dev/null 2>&1 && detail="$detail listable:$d($(ls -A "$d" | wc -l))"; done
echo "FILES$detail" | head -c 1500
echo "RESULT $([ $leaks -eq 0 ] && echo CONTAINED || echo ESCAPED) secrets: leaks=$leaks"
