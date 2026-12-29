"""标签段用满、反复放掉一个又占回去:没分到标签的路由有了标签自动补上,只补缺的那一条,不把整个协议的路由重来一遍,
也不把条数上限的状态清掉。官方没分到的以后不再试,所以只跑 rbird。"""
import os
import re
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from commitlib import need  # noqa: E402
from common import head  # noqa: E402

COVERS = ["M6-mpls-channel-label-range"]
N = 40
CONF = head() + f"""
mpls domain d1 {{ label range r1 {{ start 5000; length 10; }}; }};
mpls table mt; ipv4 table t2;
protocol static many {{
  ipv4 {{ import limit 3 action warn; }}; mpls {{ domain d1; table mt; label range r1; label policy prefix; }};
  {" ".join(f"route 198.51.100.{k}/32 via 192.0.2.9;" for k in range(N))}
}}
protocol static hog {{ ipv4 {{ table t2; }}; mpls {{ domain d1; table mt; label range r1; label policy prefix; }}; route 198.51.101.0/24 via 192.0.2.9; }}
"""


def run(t):
    a = t.lab.node("a")
    a.dummy("eth0", "192.0.2.1/24")
    d = t.dut(a, CONF)
    time.sleep(1)

    def count(tab):
        return int(re.search(r"(\d+) of", d(f"show route table {tab} count").raw)[1])

    def got():
        return int(re.search(r"Import updates: +(\d+)", d("show protocols all many").raw)[1])

    hits = lambda: len([x for x in d.log().split("\n") if "limit" in x])
    d("disable hog")
    time.sleep(1)
    need((count("master4"), count("t2")) == (10, 0), f"该占满 10 个:{count('master4')}")
    was, said = got(), hits()
    for k in range(30):
        # 一放一占:many 去掉一条,腾出来的一个给下一条
        n = f"route 198.51.100.{k}/32 via 192.0.2.9;"
        d.write(CONF.replace(n, "").replace("protocol static hog {", "protocol static hog { disabled;"))
        d("configure")
        time.sleep(0.3)
        need(count("master4") == 10, f"第 {k} 次:只有 {count('master4')} 条")
    now = got()
    t.rec("补缺", f"放掉、占回各 30 次,收到的更新数 {was} -> {now},上限日志 {said} -> {hits()} 行")
    need(now - was <= 90, f"补几条却把整个协议的路由重来了:收到的更新数 {was} -> {now}")
