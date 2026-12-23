"""v6 会话宣告的下一跳:带不带本机链路本地地址,在会话建立那一刻定;之后接口才有的不补,重建会话才带上。"""
import json
import os
import re
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from common import head, link  # noqa: E402

COVERS = ["BGP-047"]
MUTATE = ("bgp_community.add((1, 5));", "bgp_community.add((1, 6));")
STATIC = "protocol static s1 { ipv6; route 2001:db8:1::/48 unreachable { bgp_community.add((1, 5)); };%s }\n"
DUT = head() + STATIC + """protocol bgp up { local 2001:db8::1 as 64500; neighbor 2001:db8::2 as 64501; passive; hold time 90; ipv6 { import none; export where proto = "s1"; }; }
"""


def run(t):
    import lab

    a, b = t.lab.node("a"), t.lab.node("b")
    link(a, b, "eth0", "eth0", ["2001:db8::1/64"], ["2001:db8::2/64"])
    ll = a.sh(["ip", "-6", "-o", "addr", "show", "dev", "eth0", "scope", "link"]).split()[3]
    a.ip(f"addr del {ll} dev eth0")
    d = t.dut(a, DUT % "")
    caps = "010400020001" + "41040000fbf5"
    s = [{"as": 64501, "id": "192.0.2.2"}, ["mark", "没有链路本地地址时建立"], ["connect"], ["open", caps], ["ka"], ["recv", 8], ["mark", "重建"], ["close"], ["wait", 3], ["connect"], ["open", caps], ["ka"], ["recv", 4]]
    with open(f"{b.dir}/s.json", "w") as f:
        json.dump(s, f)
    raw = os.path.join(os.path.dirname(os.path.abspath(__file__)), "../rawbgp.py")
    b.ask(op="spawn", argv=["python3", "-B", raw, "2001:db8::2", "2001:db8::1", f"{b.dir}/s.json", f"{b.dir}/o"], cwd="/", output=f"{b.dir}/e")
    d.wait_proto("up")
    time.sleep(1.5)
    a.ip(f"addr add {ll} dev eth0 nodad")
    time.sleep(1.5)
    d.write(DUT % " route 2001:db8:2::/48 unreachable;")
    d("configure")

    def out():
        with open(f"{b.dir}/o") as f:
            return f.read()

    lab.wait_until("剧本跑完", lambda: "完" in out().split("\n"), 40)
    got = out()
    if got.count("UPDATE") < 4:
        raise AssertionError(got)
    # 同一批里不同前缀谁先发不作要求(RIB-011),连着的几条 UPDATE 排序后再比;各阶段的先后照比
    rows, batch = [], []
    for x in got.split("\n") + [""]:
        if " UPDATE " in x and "[-]" not in x:
            batch.append(x)
        else:
            rows += sorted(batch) + [x]
            batch = []
    t.rec("对端收到的", "\n".join(rows))
