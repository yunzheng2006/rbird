#!/bin/bash
# build.sh 入库检查的测试:该拦的都拦住,干净的放行。末尾留着旧写法,证明它在命中很多时会放行。
set -uo pipefail
cd "$(dirname "$0")"
t=$(mktemp -d) bad=0
want() { # want <拦|放> <说明> <文件>
  if bash build.sh check "$3" 2>"$t/err"; then got=放; else got=拦; fi
  [ "$got" = "$1" ] && echo "对 $got $2" || { echo "错 要$1却$got $2"; bad=1; }
}
one() { printf 'main\n_RNvNtCs1a2b_5rbird3bgp6export\n%s\n# Func Hash:\n1234\n' "$2" >"$t/x"; want "$1" "$2" "$t/x"; }

# 够多才能填满管道,让旧写法的前一截真的收到 SIGPIPE
awk 'BEGIN{for(i=0;i<60000;i++) print "/home/someone/src/file" i ".rs:func"}' >"$t/many"
want 拦 "六万行都命中" "$t/many"
awk 'BEGIN{for(i=0;i<60000;i++) print "_RNvNtCs1a2b_5rbird3bgp" i "poll"; print "/home/someone/a.rs"}' >"$t/last"
want 拦 "六万行里只有最后一行命中" "$t/last"
awk 'BEGIN{for(i=0;i<60000;i++) print "_RNvNtCs1a2b_5rbird3bgp" i "poll"}' >"$t/none"
want 放 "六万行没有命中" "$t/none"
want 拦 "文件读不了" "$t/nosuch"

for x in "/root/x.rs:f" "/var/lib/x:f" "192.0.2.1" "f(198.51.100.7)" "2001:db8::1" "x 2001:db8:0:1:2:3:4:5" "fe80::1" "fd00::" "[2001:db8::]" "router1.example.net" "$(uname -n)" "x:$(uname -n):y" "$(id -un)-suffix"; do
  [ "$x" = root-suffix ] || one 拦 "$x"
done
for x in "core::fmt::Write" "<a::b as c::d>::e" "library/core/src/fmt/mod.rs:pad" "crates/bgp/src/session.rs:poll" "alloc::vec::Vec<u8>" "_ZN4core3fmt9Formatter3pad17h0123456789abcdefE" "1.100.0" ":ir"; do one 放 "$x"; done
echo "secret-node-7" >"$t/forbid"
echo "f_secret-node-7" >"$t/y"
echo "at secret-node-7 x" >"$t/z"
FORBID=$t/forbid want 拦 "名单里的名字" "$t/z"
FORBID=$t/nolist want 拦 "名单读不了" "$t/none"

old() { if strings "$1" | grep -nE '/(home|root|Users|var|tmp)/' | head -5 | grep . >/dev/null; then return 1; fi; }
if old "$t/many"; then echo "对 旧写法在六万行都命中时放行(反证)"; else echo "错 旧写法这次拦住了,反证不成立"; bad=1; fi
exit $bad
