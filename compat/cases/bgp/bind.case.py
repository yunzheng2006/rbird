"""监听地址:strict bind 时本机地址还没配上则会话停在 down,配上后也不自己恢复,哪些命令能救回来;同机既有 strict bind 又有通配监听的会话;同一地址两条会话共用一个监听口。"""
import os
import re
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from common import head, link, settle  # noqa: E402

COVERS = ["BGP-010", "BGP-011"]
MUTATE = ("strict bind;", "")
# 原因只写官方那一遍实际记下的
EMPTY_OK = {
    "地址还没配上:监听": "官方记录:空,同时会话是 down、No listening socket",
    "地址配上 6 秒后:有没有自己恢复:监听": "官方记录:空,同时会话是 down、No listening socket",
    "共用监听:都停了,监听口": "官方记录:[]。同样的取法,官方在前两步都记下 198.18.255.1:179",
}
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
    t.peer(b, head(2) + ST % "203.0.113.0/24" + ses("x", "198.18.255.2", "198.18.255.1", 64501, 64500) + ses("y", "198.18.255.4", "198.18.255.3", 64501, 64500) + ses("z", "198.18.255.4", "198.18.255.1", 64501, 64500))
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
    time.sleep(6)
    snap("地址配上 6 秒后:有没有自己恢复")
    # 依次试哪条命令能救回来
    for cmd in ("reload x", "restart x", "enable x", "configure", "disable x", "enable x"):
        t.times(f"依次执行 {cmd}", d(cmd).raw.replace(d.dir, "<目录>"))
        time.sleep(5)
        i = info("x")
        t.rec(f"{cmd} 之后", [i[3], *i[6:]])
    snap("救回来之后")
    # 再加一条不写 strict bind 的:通配监听与上面的具体地址冲突
    a.ip("addr add 198.18.255.3/32 dev dum0")
    d.write(one + ses("y", "198.18.255.3", "198.18.255.4", 64500, 64501))
    d("configure")
    time.sleep(8)
    snap("加一条通配监听的")
    d("restart x")
    time.sleep(8)
    snap("再重启 strict 的那条")
    # 同一地址两条会话:监听口只有一个;一条走了口还在,另一条(只等人连)照样连得进来;都走了口才关
    d.write(one + ses("z", "198.18.255.1", "198.18.255.4", 64500, 64501, "strict bind; passive;"))
    d("configure")
    socks = lambda: [x.split()[3] for x in a.sh(["ss", "-Hltn"]).split("\n") if ":179 " in x]
    z = lambda: settle("z 建立", lambda: "Established" in info("z"), 20) is not None
    t.rec("共用监听:z 建立", z())
    t.rec("共用监听:两条会话,监听口", socks())
    d("disable x")
    time.sleep(1)
    t.rec("共用监听:x 停了,监听口", socks())
    d("restart z")
    time.sleep(1)
    t.rec("共用监听:x 停了,z 重新连进来", z())
    d("disable z")
    time.sleep(1)
    t.rec("共用监听:都停了,监听口", socks())
    t.rec("日志", "\n".join(sorted({re.sub(r"port \d+", "port N", x.split(" ", 2)[2]) for x in d.log().split("\n") if re.search(r"<(ERR|WARN|BUG)>", x)})))
