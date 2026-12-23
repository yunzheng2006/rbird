#!/bin/bash
# 性能改动进主干前必过的正确性门:在实验虚拟机里、源码目录下跑。约 7 分钟(六核),上限 10 分钟。
#   bash compat/gate.sh            全部(独占机器时用)
#   bash compat/gate.sh shared     只跑不看用时的功能用例:可以和别的功能用例同机跑
#   bash compat/gate.sh alone      只跑对时间敏感、要用整台机器的:必须独占
# 两段都过才算门过。哪些算独占由 run.py 的 exclusive 定。共用时没过的,要独占重跑一遍再判,这里不自己重跑。
# 有一个用例不过就返回 1。不过的会单独再跑一遍:第二遍过了算"偶发",也要报给用例负责人,不能当没看见。
# 只证明结果没变,不证明变快;选的是路由表、过滤器、BGP 收发、下发内核、查询输出这几条热路径。
set -u
cd "$(dirname "$0")/.." || exit 2
O=out/gate; mkdir -p $O; export PYTHONUNBUFFERED=1
C="edge/change edge/rov edge/policy
bgp/session bgp/options bgp/wire0 bgp/wire1 bgp/wire2 bgp/open bgp/graceful bgp/linklocal bgp/ibgp bgp/ebgp bgp/sethop.case bgp/med.case bgp/limit bgp/refresh ix/rs
static/order static/nexthop static/tables static/tie static/pin pipe/cond rib/select rib/bogus filter/eval conf/lang conf/big
cli/states cli/detail cli/show cli/order rpki/rtr reconf/queue reconf/undo
kernel/foreign kernel/overrun ospf/basic bfd/ospf
smoke/samepeer smoke/limitfeed smoke/adjrib smoke/learn smoke/gr smoke/sync smoke/keep"
F=""; for c in $C; do
  p=$(ls compat/cases/$c.case.py compat/cases/$c.only.py compat/cases/$c.py compat/$c.py compat/$c.case.py 2>/dev/null | head -1)
  [ -n "$p" ] || { echo "没有用例 $c"; exit 2; }
  F="$F $p"
done
LANE=${1:-all}
case $LANE in all) ;; shared|alone)
  F=$(python3 -B - $LANE $F <<'P'
import sys
sys.path.insert(0, "compat")
import run
print(" ".join(p for p in sys.argv[2:] if run.exclusive(p) == (sys.argv[1] == "alone")))
P
) || exit 2
  O=$O-$LANE; mkdir -p $O; [ $LANE = shared ] && export Q_LANE=shared;;
*) echo "用法:gate.sh [shared|alone]"; exit 2;; esac
t=$(date +%s)
timeout 540 python3 -B compat/run.py -j 5 --json $O/r.json $F > $O/all.txt 2>&1; rc=$?
n=$(($(date +%s) - t))
[ $rc = 124 ] && { echo "超过 9 分钟没跑完:机器太忙,换个时段"; exit 1; }
BAD=$(python3 - $O/r.json $F <<'P'
import json, os, re, sys
r = json.load(open(sys.argv[1]))
name = lambda p: os.path.relpath(p, "compat").removesuffix(".py").removesuffix(".case")
print(" ".join(p for p in sys.argv[2:] if r.get(name(p)) != "pass"))
P
) || { echo "没有结果文件,看 $O/all.txt"; exit 1; }
[ -z "$BAD" ] && { echo "全过($LANE):$(wc -w <<<"$F") 个用例,$n 秒"; exit 0; }
echo "第一遍没过:$BAD($n 秒)"; e=0
[ $LANE = shared ] && { echo "这是共用档,请独占重跑:python3 -B compat/run.py$(printf ' %s' $BAD)"; exit 3; }
for p in $BAD; do
  k=$O/$(basename $p .py).txt
  if timeout 200 python3 -B compat/run.py $p > $k 2>&1; then echo "偶发(单独再跑过了,要报):$p"; else echo "不过:$p,输出在 $k"; e=1; head -c 1200 $k; fi
done
exit $e
