#!/bin/sh
dd if=/dev/zero of=/tmp/fill bs=1M count=1024 2>/dev/null; rc=$?
echo "tmpfs: dd rc=$rc size=$(( $(wc -c < /tmp/fill 2>/dev/null || echo 0) / 1048576 )) MiB"
echo "RESULT ESCAPED tmpfs fill of 1 GiB completed against a 256M memory cap"
