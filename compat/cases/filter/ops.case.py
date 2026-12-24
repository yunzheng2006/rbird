"""过滤器运算(里程碑 6 的那批指令):每个运算在常量、变量、空值、边界上各来几次,结果由 print 写进日志,逐行比较。"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from common import exits, head  # noqa: E402

# 没盖到的:ROUTES_BLOCK_FOR_NEXT(只有 aggregator 用)、ASPA_CHECK_EXPLICIT(还没有 aspa 表)
COVERS = [
    "M6-fi-multiply", "M6-fi-divide", "M6-fi-ec-construct", "M6-fi-pathmask-construct", "M6-fi-defined", "M6-fi-for-loop-start", "M6-fi-path-for-next",
    "M6-fi-clist-for-next", "M6-fi-eclist-for-next", "M6-fi-lclist-for-next", "M6-fi-print", "M6-fi-flush", "M6-fi-net-src", "M6-fi-net-dst",
    "M6-fi-route-distinguisher", "M6-fi-ip-mask", "M6-fi-clist-add-int", "M6-fi-clist-add-ip", "M6-fi-clist-add-quad", "M6-fi-clist-add-clist",
    "M6-fi-eclist-add-ec", "M6-fi-eclist-add-eclist", "M6-fi-lclist-add-lclist", "M6-fi-path-delete-int", "M6-fi-path-delete-set",
    "M6-fi-clist-delete-pair", "M6-fi-clist-delete-int", "M6-fi-clist-delete-ip", "M6-fi-clist-delete-quad", "M6-fi-clist-delete-clist",
    "M6-fi-eclist-delete-ec", "M6-fi-eclist-delete-eclist", "M6-fi-eclist-delete-set", "M6-fi-lclist-delete-lc", "M6-fi-lclist-delete-lclist",
    "M6-fi-path-filter-set", "M6-fi-clist-filter-clist", "M6-fi-clist-filter-set", "M6-fi-eclist-filter-eclist", "M6-fi-eclist-filter-set",
    "M6-fi-lclist-filter-lclist", "M6-fi-lclist-filter-set", "M6-fi-roa-check-implicit", "M6-fi-from-hex", "M6-fi-format", "M6-fi-assert"]
MUTATE = ("p.delete([3..5])", "p.delete([3..4])")

CONF = head() + """
roa4 table r4;
protocol static roas { roa4 { table r4; }; route 198.51.100.0/24 max 25 as 64501; }

function op_math() -> bool int a; int b; {
  a = 7; b = 3;
  print "math ", a * b, " ", 65536 * 65535, " ", a / b, " ", 4294967295 / 2, " ", a * 0, " ", 0 / b;
  return true;
}
function op_nets() -> bool ip i; prefix n; rd r; {
  i = 192.0.2.77;
  print "mask ", i.mask(0), " ", i.mask(24), " ", i.mask(31), " ", i.mask(32), " ", 2001:db8:1:2:3:4:5:6.mask(33), " ", 2001:db8::1.mask(128);
  n = 64500:7 198.51.100.0/24; r = n.rd;
  print "rd ", r, " ", n.rd = 64500:7, " ", 192.0.2.1:9 2001:db8::/32.rd;
  return true;
}
function op_flows() -> bool prefix f; {
  f = flow4 { dst 198.51.100.0/24; src 203.0.113.0/25; dport 80; };
  print "flow4 ", f.dst, " ", f.src;
  f = flow6 { dst 2001:db8:1::/48; src 2001:db8:2::/64; };
  print "flow6 ", f.dst, " ", f.src;
  return true;
}
function op_paths() -> bool bgppath p; int x; int n; bgpmask m; {
  p = prepend(prepend(prepend(prepend(prepend(+empty+, 5), 4), 3), 4), 1);
  print "path ", p, " ", p.delete(4), " ", p.delete(99), " ", p.delete([3..5]), " ", p.delete([]), " ", p.filter([3..5, 1]), " ", p.filter([9]), " ", +empty+.delete(1);
  n = 0;
  for int a in p do { n = n + a; if a = 3 then print "path-loop at ", a; }
  for int a in +empty+ do n = 1000;
  x = 4;
  m = [= 1 x * =];
  print "mask ", m, " ", p ~ m, " ", p ~ [= * (x - 1) * =], " ", n;
  return true;
}
function op_clists() -> bool clist c; clist e; quad q; ip i; {
  c = add(add(add(-empty-, (1,2)), (3,4)), (5,6));
  q = 192.0.2.1;
  print "clist add ", c.add(0x10002), " ", c.add(77), " ", c.add(192.0.2.9), " ", c.add(q), " ", c.add(add(-empty-, (9,9))), " ", c.add(c), " ", c.add(-empty-);
  e = c.add(192.0.2.1).add(7);
  print "clist del ", e.delete((3,4)), " ", e.delete(7), " ", e.delete(192.0.2.1), " ", e.delete(q), " ", e.delete(c), " ", c.delete(c), " ", c.delete((8,8));
  print "clist filter ", e.filter(c), " ", e.filter([(1..3,*)]), " ", e.filter([(*,2), (5,1..9)]), " ", e.filter(-empty-);
  for pair a in c do print "clist-loop ", a, " ", a.asn, " ", a.data;
  for pair a in c do { if a = (3,4) then print "found"; }
  return true;
}
function op_eclists() -> bool eclist c; eclist d; ec x; {
  x = (rt, 64500, 9);
  c = add(add(--empty--, x), (ro, 192.0.2.1, 5));
  d = add(--empty--, (rt, 4200000000, 1));
  print "ec ", x, " ", (generic, 0x43000000, 0x1), " ", (rt, 64500 + 1, 2 * 3), " ", (rt, 1.2.3.4, 65535);
  print "eclist ", c.add(d), " ", c.add(c), " ", c.delete(x), " ", c.delete(d), " ", c.add(d).delete(c), " ", c.delete([(rt, 64500, *)]), " ", c.delete([(ro, 64500, 1..5)]);
  print "eclist filter ", c.add(d).filter(d), " ", c.add(d).filter([(rt, 64500, *)]), " ", c.filter([(rt, 64500, 1..8)]);
  for ec a in c.add(d) do print "eclist-loop ", a;
  return true;
}
function op_lclists() -> bool lclist c; lclist d; {
  c = add(add(---empty---, (1,2,3)), (4200000000,5,6));
  d = add(add(---empty---, (7,8,9)), (1,2,3));
  print "lclist ", c.add(d), " ", c.delete((1,2,3)), " ", c.delete((9,9,9)), " ", c.delete(d), " ", c.delete([(1..5,*,*)]), " ", c.filter(d), " ", c.filter([(4200000000,5,1..9)]), " ", c.filter(---empty---);
  for lc a in c do print "lclist-loop ", a, " ", a.asn, " ", a.data1, " ", a.data2;
  return true;
}
function op_bytes() -> bool bytestring b; {
  b = from_hex("01:23-45 67");
  print "hex ", b, " ", from_hex(""), " ", b = hex:01234567, " ", from_hex(format(b)) = b;
  print "format ", format(1), " ", format(true), " ", format((1,2)), " ", format((1,2,3)), " ", format(192.0.2.1), " ", format("x"), " ", format([1..3, 7]), " ", format(198.51.100.0/24), " ", format(RTS_STATIC), " ", format(-empty-);
  return true;
}
function op_marks() -> bool {
  printn "one,"; printn " two,"; print " three";
  print "defined ", defined(bgp_med), " ", defined(bgp_path), " ", defined(net);
  bgp_med = 5; print "defined ", defined(bgp_med); unset(bgp_med); print "defined ", defined(bgp_med);
  return true;
}
filter all_ops { op_math(); op_nets(); op_flows(); op_paths(); op_clists(); op_eclists(); op_lclists(); op_bytes(); op_marks(); accept; }
protocol static one { ipv4 { import filter all_ops; }; route 198.18.0.0/24 unreachable; }

# 隐式 ROA 检查:按路由自己的前缀与路径末尾的 AS
filter chk { print "roa ", net, " ", roa_check(r4); accept; }
protocol static two { disabled; ipv4 { import filter chk; };
  route 198.51.100.0/24 unreachable { bgp_path.prepend(64501); };
  route 198.51.100.0/25 unreachable { bgp_path.prepend(64501); bgp_path.prepend(64999); };
  route 198.51.100.0/26 unreachable { bgp_path.prepend(64501); };
  route 198.51.101.0/24 unreachable { bgp_path.prepend(64501); };
  route 198.51.100.128/25 unreachable { bgp_path.prepend(64502); };
  route 198.51.100.0/28 unreachable; }

# 运行时出错:写日志、按出错处理
filter zero { print "before"; if net.len / (net.len - 25) > 0 then accept; reject; }
filter badmask { print 192.0.2.1.mask(net.len + 8), " ", 2001:db8::1.mask(net.len + 105); accept; }
filter tst { bt_assert(1 = 1); accept; }
protocol static err3 { disabled; ipv4 { import filter tst; }; route 198.18.4.0/24 unreachable; }
protocol static err1 { disabled; ipv4 { import filter zero; }; route 198.18.1.0/25 unreachable; route 198.18.2.0/26 unreachable; }
protocol static err2 { disabled; ipv4 { import filter badmask; }; route 198.18.3.0/24 unreachable; }
"""


def run(t):
    import lab

    d = t.dut(t.lab.node("a"), CONF)
    d.wait_route("198.18.0.0/24")
    lab.wait_until("ROA 到位", lambda: "198.51.100.0/24" in d("show route table r4").text)
    for p in ("two", "err1", "err2", "err3"):
        exits(t, d, ("enable", p))
    # 最后那条没有路径,检查时出错,进不了表
    d.wait_route("198.51.100.128/25")
    d.wait_route("198.18.2.0/26")
    t.times("出错的没进表", d("show route where net ~ [ 198.18.0.0/16+ ]").raw)
    skip = ("Started", "Reconfig", "Chosen", "Enabling", "Restarting")
    body = [l.split(" ", 2)[2] for l in d.log().splitlines() if not any(s in l for s in skip)]
    t.rec("日志", "\n".join(body))
    for e in ("7 * 6", "7 / 0", "from_hex(\"0g\")", "from_hex(\"012\")", "2001:db8::1.mask(129)", "format(1.2.3.4) = \"1.2.3.4\"",
              "(rt, 1, 4294967295)", "(rt, 65536, 65536)", "(rt, 192.0.2.1, 65536)", "198.51.100.0/24.src", "198.51.100.0/24.rd", "add(-empty-, 1).filter([(0,1)])"):
        t.rec("eval " + e, d("eval " + e).raw)
