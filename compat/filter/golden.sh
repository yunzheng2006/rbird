#!/bin/bash
# 用官方 bird 2.17.5 重新生成 lang.golden、route.golden(写到参数给的目录)。
set -e
d=$(cd "$(dirname "$0")" && pwd); o=$(mkdir -p "$1" && cd "$1" && pwd); t=$(mktemp -d); cd "$t"
bird -p -c "$d/lang.conf" 2>&1 | grep -v "Inferring function" | sed 's/^bird: //' > "$o/lang.golden"
(timeout 3 bird -f -c "$d/route.conf" -s "$t/ctl" 2>&1 || true) | cut -c25- | grep -v '> Started$\|> Shut' > "$o/route.golden"
