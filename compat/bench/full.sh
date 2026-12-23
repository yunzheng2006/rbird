# full.sh <轮数> <程序…>:整机比 CPU。每次放进独立的进程组,不留残余;出错就停
ulimit -n 65536; D=$CARGO_TARGET_DIR; n=$1; shift; mkdir -p out
one() { local set=; case $1 in *rbird*) set="--set shards=1,bgp-threads=1";; esac
  setsid unshare -n python3 compat/bench/full.py $D/release/examples/bgp_feed "$@" --steps one $set > /tmp/full.log 2>&1 </dev/null & local g=$! t=0 r
  while kill -0 $g 2>/dev/null && [ $t -lt 100 ]; do sleep 1; t=$((t+1)); done
  if kill -0 $g 2>/dev/null; then kill $g; sleep 3; kill -9 -- -$g 2>/dev/null; echo "超时" >> /tmp/full.log; return 1; fi
  wait $g; r=$?; kill -9 -- -$g 2>/dev/null; return $r; }
uptime
for b in $PERF; do one $b --perf /tmp/q.data; x=$(basename $b); perf report -i /tmp/q.data --no-children --sort comm,symbol -g none 2>/dev/null | grep -v '^#' | head -70 > out/self.$x; perf report -i /tmp/q.data --children --sort comm,symbol -g none 2>/dev/null | grep -v '^#' | head -110 > out/tree.$x; done
for i in $(seq $n); do for b in "$@"; do one $b || { echo "失败 $b"; tail -c 3000 /tmp/full.log; exit 1; }; echo "$(basename $b) $(grep '^load1' /tmp/full.log)"; done; done
uptime
