#!/bin/bash
# full.sh <轮数> <程序…>:整机比收一路全表、发两个对端的开销。只在实验虚拟机里跑。
# 每次一行:程序、CPU 秒、各线程的用户态指令数(十亿)。秒数波动大,比较以指令数为准。
# PERF="程序 …" 另对它们各采样一次,写到 out/。需要 $CARGO_TARGET_DIR/release/examples/bgp_feed。
ulimit -n 65536
D=$CARGO_TARGET_DIR n=$1
shift
mkdir -p out

# 单独一个进程组,结束时只清这一组,不留残余
one() {
  local set= g t=0 r p=
  case $1 in *rbird*) set="--set shards=1,bgp-threads=1" ;; esac
  setsid unshare -n python3 compat/bench/full.py "$D/release/examples/bgp_feed" "$@" --steps one $set \
    >/tmp/full.log 2>&1 </dev/null &
  g=$!
  while kill -0 $g 2>/dev/null && [ $t -lt 1000 ]; do
    if [ -z "$p" ]; then
      p=$(pgrep -g $g -f -- '-c b.conf' | head -1)
      [ -n "$p" ] && { sleep 0.5; perf stat --per-thread -x, -e instructions:u,instructions:k -p "$p" -o /tmp/full.stat & }
    fi
    sleep 0.1
    t=$((t + 1))
  done
  if kill -0 $g 2>/dev/null; then
    kill $g; sleep 3; kill -9 -- -$g 2>/dev/null
    echo 超时 >>/tmp/full.log
    return 1
  fi
  wait $g; r=$?
  kill -9 -- -$g 2>/dev/null
  wait
  return $r
}
stat() {
  awk -F, '$2 > 1e8 || $2 ~ /^[0-9]+$/ { split($1, a, "-[0-9]+$"); k = ($4 ~ /:u/) ? "u" : "k"; v[a[1] " " k] += $2; s[k] += $2 }
    END { printf "合计 %.2f+%.2f", s["u"] / 1e9, s["k"] / 1e9
      for (i in v) if (v[i] > 1e8 && i ~ / u$/) printf " | %s%.2f", i, v[i] / 1e9; print "" }' /tmp/full.stat
}

for b in $PERF; do
  x=$(basename "$b")
  one "$b" --perf /tmp/q.data || { tail -c 3000 /tmp/full.log; exit 1; }
  perf report -i /tmp/q.data --no-children --sort comm,symbol -g none 2>/dev/null | rustfilt 2>/dev/null | grep -v '^#' | head -90 >out/self."$x"
  [ -s out/self."$x" ] || perf report -i /tmp/q.data --no-children --sort comm,symbol -g none 2>/dev/null | grep -v '^#' | head -90 >out/self."$x"
  perf report -i /tmp/q.data --no-children --comm bgp-0 --sort symbol -g caller,0.5,callee --max-stack 12 2>/dev/null | grep -v '^#' | head -400 >out/call."$x"
done
for i in $(seq "$n"); do
  for b in "$@"; do
    one "$b" || { echo "失败 $b"; tail -c 3000 /tmp/full.log; exit 1; }
    echo "$(basename "$b") $(grep -o "'cpu': [0-9.]*" /tmp/full.log | head -1) $(stat)"
  done
done
