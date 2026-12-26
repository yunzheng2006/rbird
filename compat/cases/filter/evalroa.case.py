"""eval 里的 roa_check:v4、v6 三种结果,最大长度超出,同一前缀几条 ROA,空表,隐式写法和不存在的表怎么报错;
configure 换掉 ROA 之后马上 eval,看到的必须是新结果。"""
import os
import re
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from common import head  # noqa: E402

COVERS = ["CMD-051", "FLT-028"]
MUTATE = ("define V = 64501;", "define V = 64999;")

CONF = head() + """
define V = 64501;
roa4 table r4;
roa6 table r6;
roa4 table r4empty;
protocol static roas4 { roa4 { table r4; };
  route 198.51.100.0/24 max 24 as 64501; route 198.51.100.0/24 max 24 as 65000;
%s  route 198.51.102.0/23 max %d as 64501; }
protocol static roas6 { roa6 { table r6; }; route 2001:db8:100::/40 max 48 as 64501; }
protocol static s4 { ipv4;
  route 198.51.100.0/24 unreachable { bgp_path.prepend(64501); };
  route 198.51.102.0/24 unreachable { bgp_path.prepend(64999); };
  route 203.0.113.0/24 unreachable { bgp_path.prepend(64501); }; }
"""
# 陪着一起变的两千条:要看的那条排在它们后面,改动进表要花的时间才长得量得出来
MANY = "".join(f"  route 10.{k >> 8}.{k & 255}.0/24 max %d as 64501;\n" for k in range(2000))
NEXT = "roa_check(r4, 198.51.102.0/24, 64501)"


def conf(m):
    return CONF % (MANY.replace("%d", str(m + 1)), m)


EXPR = [
    "roa_check(r4, 198.51.100.0/24, V)",
    "roa_check(r4, 198.51.100.0/24, 65000)",  # 同一前缀的另一条
    "roa_check(r4, 198.51.100.0/24, 64999)",  # 两条都不对
    "roa_check(r4, 198.51.100.128/25, V)",  # 盖得住,但超出最大长度
    NEXT,
    "roa_check(r4, 198.51.102.0/25, 64501)",
    "roa_check(r4, 203.0.113.0/24, V)",  # 没有 ROA 盖住
    "roa_check(r4empty, 198.51.100.0/24, V)",
    "roa_check(r6, 2001:db8:100::/48, V)",
    "roa_check(r6, 2001:db8:100::/48, 64999)",
    "roa_check(r6, 2001:db8:100::/49, V)",
    "roa_check(r6, 2001:db8:200::/48, V)",
    "roa_check(r4, 2001:db8:100::/48, V)",  # 表和前缀不是一类
    "roa_check(r4, 198.51.100.0/24, V) = ROA_VALID",
    "roa_check(r4, 198.51.100.0/24, 64999) = ROA_INVALID",
    "roa_check(r4, 203.0.113.0/24, V) = ROA_UNKNOWN",
]


def run(t):
    d = t.dut(t.lab.node("a"), conf(24))
    d.wait_route("table r6 2001:db8:100::/40")
    for e in EXPR:
        t.rec(e, d("eval " + e).raw)

    # 隐式写法要有路由:eval 里报错,show route where 里同样的写法能用
    t.rec("eval 里的隐式写法", d("eval roa_check(r4)").raw)
    for r in ("VALID", "INVALID", "UNKNOWN"):
        t.cmd(d, f"show route where roa_check(r4) = ROA_{r}")
        t.cmd(d, f"show route where roa_check(r4, net, bgp_path.last) = ROA_{r}")
    # 只差表名:上面 r4 的能得出结果
    # 官方末尾列的候选词,rbird 有意不列(CFG-096),只抹这一段,前半句照比
    said, n = re.subn(r"(syntax error, unexpected [^,\n]+), expecting [^\n]*", r"\1", d("eval roa_check(nosuch, 198.51.100.0/24, 64501)").raw)
    print(f"{t.impl}:抹掉 “, expecting …” {n} 处")
    t.rec("不存在的表", said)

    # 盖住它的只有一条,最大长度在 23、24 之间来回:无效、有效。改完只问一次,不等、不重试。
    # 两条命令一次发出去:另开连接再问的话,等连上时表早就更新完了
    for k in range(20):
        m = 23 + k % 2
        d.write(conf(m))
        c = d.ctl()
        c.send("configure\neval " + NEXT)
        t.rec(f"第 {k + 1} 次 configure", c.read().raw.replace(d.dir, "<目录>"))
        t.rec(f"第 {k + 1} 次换 ROA(最大长度 {m})后马上 eval", c.read().raw)
        c.close()
