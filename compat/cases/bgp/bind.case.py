"""监听地址:strict bind 时本机地址还没配上、配上后恢复、地址又没了;同机既有 strict bind 又有通配监听的会话。"""
import os
import re
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from common import head, link  # noqa: E402

COVERS = ["BGP-011"]
MUTATE = ("strict bind;", "")
T = "connect delay time 1; connect retry time 1; error wait time 1, 2;"
ST = "protocol static s { ipv4; route %s unreachable; }\n"


def ses(name, l, r, a, b, opt=""):
    return f"protocol bgp {name} {{ local {l} as {a}; neighbor {r} as {b}; multihop; {opt} {T} ipv4 {{ import all; export where source = RTS_STATIC; }}; }}\n"


def run(t):
    import lab

    a, b = t.lab.node("a"), t.lab.node("b")
    link(a, b, "eth0", "eth0", ["192.0.2.1/30"], ["192.0.2.2/30"])
    a.dummy("dum0")
    b.dummy("dum0", "198.18.255.2/32", "198.18.255.4/32")
    for x in (1, 3):
        b.ip(f"route add 198.18.255.{x}/32 via 192.0.2.1")
        a.ip(f"route add 198.18.255.{x + 1}/32 via 192.0.2.2")
    one = head(1) + ST % "198.51.100.0/24" + ses("x", "198.18.255.1", "198.18.255.2", 64500, 64501, "strict bind;")
    d = t.dut(a, one)
    t.peer(b, head(2) + ST % "203.0.113.0/24" + ses("x", "198.18.255.2", "198.18.255.1", 64501, 64500) + ses("y", "198.18.255.4", "198.18.255.3", 64501, 64500))
    info = lambda n: d(f"show protocols {n}").text.split("\n")[1].split()

    def snap(w):
        t.rec(w + ":监听", "\n".join(sorted({x.split()[3] for x in a.sh(["ss", "-Hltn"]).split("\n") if ":179 " in x})))
        for n in ("x", "y"):
            if n + " " in d("show protocols").text:
                i = info(n)
                t.rec(f"{w}:{n}", [i[3], *i[6:]])

    time.sleep(4)
    snap("地址还没配上")
    a.ip("addr add 198.18.255.1/32 dev dum0")
    try:
        lab.wait_until("自己恢复", lambda: info("x")[-1] == "Established", 30)
    except lab.Timeout:
        t.rec("配上地址 30 秒后", "没有自己恢复")
        d("restart x")
        time.sleep(8); raise lab.Fail(d.log()[-3000:] + d("show protocols all x").raw + a.sh(["ip", "route"]) + b.sh(["ip", "route"]) + b.sh(["ss","-tnl"]))
        lab.wait_until("手工重启后", lambda: info("x")[-1] == "Established", 20)
    snap("地址配上")
    # 再加一条不写 strict bind 的:通配监听与上面的具体地址冲突
    a.ip("addr add 198.18.255.3/32 dev dum0")
    d.write(one + ses("y", "198.18.255.3", "198.18.255.4", 64500, 64501))
    d("configure")
    time.sleep(8)
    snap("加一条通配监听的")
    d("restart x")
    time.sleep(8)
    snap("再重启 strict 的那条")
    t.rec("日志", "\n".join(sorted({re.sub(r"port \d+", "port N", x.split(" ", 2)[2]) for x in d.log().split("\n") if re.search(r"<(ERR|WARN|BUG)>", x)})))
