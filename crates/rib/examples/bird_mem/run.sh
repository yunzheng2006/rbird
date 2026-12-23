#!/bin/bash
# 官方 bird 收同一份路由后的常驻内存。要在独立网络命名空间里跑(需要能配地址)。
# 用法:run.sh <bgp_feed 路径> [v4 前缀数] [v6 前缀数]
set -u
G=$(dirname "$(realpath "$0")")/../../../../compat/harness/guard.py
python3 "$G" --check 2>/dev/null || exec python3 "$G" bash "$0" "$@"
F=$1; N4=${2:-1000000}; N6=${3:-200000}
D=$(mktemp -d); cd "$D" || exit 1
cat > b.conf <<'C'
router id 192.0.2.1;
protocol device { }
protocol direct { ipv4; ipv6; }
template bgp p { local 192.0.2.1 as 64496; multihop; strict bind; hold time 600;
  ipv4 { import all; export none; }; ipv6 { import all; export none; }; }
protocol bgp p0 from p { neighbor 192.0.2.10 as 64496; }
protocol bgp p1 from p { neighbor 192.0.2.11 as 64496; }
protocol bgp p2 from p { neighbor 192.0.2.12 as 64496; }
C
ip link set lo up
for a in 1 10 11 12; do ip addr add 192.0.2.$a/32 dev lo; done
ip link add d0 type dummy; ip link set d0 up
ip addr add 198.51.100.254/24 dev d0; ip addr add 2001:db8::ff/64 dev d0 nodad
for i in 0 1 2; do
  $F 192.0.2.1$i 64496 $i $N4 $N6 &
  sleep 1
done
bird -f -c b.conf -s b.ctl > b.log 2>&1 & B=$!
q() { birdc -s b.ctl "$@" | tail -n +2; }
mem() { grep -E 'VmRSS|VmHWM' /proc/$B/status | tr '\n' ' '; echo; }
echo "空载:$(mem)"
sleep 8; q show protocols; cat b.log | head -5
last=-1
for _ in $(seq 1 100); do
  sleep 3
  n=$(q show route count | awk '/^Total/ {print $4}')
  [ "$n" = "$last" ] && [ "$n" -gt 1000 ] && break
  last=$n
done
q show route count; q show memory; echo "装满:$(mem)"
head -5 b.log
kill $B $(jobs -p) 2>/dev/null
