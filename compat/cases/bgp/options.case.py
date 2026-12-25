"""会话选项:双栈与反向承载、直连检查与 multihop 的 TTL、链路本地邻居、密码、非标端口、allow local as、扩展下一跳、计时器协商、特殊团体。"""
import os
import re
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from common import head, link  # noqa: E402

COVERS = ["BGP-001", "BGP-007", "BGP-008", "BGP-009", "BGP-012", "BGP-013", "BGP-018", "BGP-019", "SW-013"]
MUTATE = ("source = RTS_BGP;", "source = RTS_BGP && net.len < 24;")
T = "connect delay time 1; connect retry time 1; error wait time 1, 2;"
IP = {"a": "192.0.2.1", "b": "192.0.2.2"}
LL = {"a": "fe80::ff:fe00:101", "b": "fe80::ff:fe00:102"}
A4, A6 = "ipv4 { import all; export all; };", "ipv6 { import all; export all; };"


def side(me, extra=""):
    """两边写法对称;名字后面的数字对应同一条会话。"""
    o = "b" if me == "a" else "a"
    m, y = (64500, 64501) if me == "a" else (64501, 64500)
    s = "" if me == "a" else "passive;"
    v6 = {"a": "2001:db8:1::1", "b": "2001:db8:1::2"}
    f = lambda k: {"a": f"198.18.255.{k}1", "b": f"198.18.255.{k}2"}
    g = f(1)
    return f"""
protocol bgp dual {{ {s} local {IP[me]} as {m}; neighbor {IP[o]} as {y}; {T} ipv4 {{ import all; export all; }}; ipv6 {{ import all; export all; next hop address {v6[me]}; }}; }}
protocol bgp over6 {{ {s} local {v6[me]} as {m}; neighbor {v6[o]} as {y}; {T} ipv4 {{ import all; export all; next hop address {IP[me]}; }}; ipv6 {{ import all; export all; }}; }}
protocol bgp far {{ {s} local {g[me]} as {m}; neighbor {g[o]} as {y}; multihop 5; {T} {A4} }}
protocol bgp linklocal {{ {s} local {LL[me]} as {m}; neighbor {LL[o]} as {y}; interface "eth0"; {T} ipv6 {{ import all; export all; }}; ipv4 {{ import all; export all; extended next hop; }}; }}
{extra}
"""


def run(t):
    import lab

    a, b = t.lab.node("a"), t.lab.node("b")
    link(a, b, "eth0", "eth0", ["192.0.2.1/29", "2001:db8:1::1/64", "2001:db8:1::11/64"], ["192.0.2.2/29", "2001:db8:1::2/64", "2001:db8:1::12/64"])
    for n, k in ((a, 1), (b, 2)):
        n.dummy("dum0", f"198.18.255.1{k}/32", f"198.18.255.2{k}/32")
        for x in (1, 2):
            n.ip(f"route add 198.18.255.{x}{3 - k}/32 via 192.0.2.{3 - k}")
        n.ip("addr add 127.0.0.2/8 dev lo")
    st = lambda net4, net6, comm="": f"protocol static s4 {{ ipv4; route {net4} unreachable {{ {comm} }}; }}\nprotocol static s6 {{ ipv6; route {net6} unreachable; }}\n"

    def conf_a(extra="", more=""):
        return head(1) + more + st("198.51.100.0/24", "2001:db8:a::/48") + "protocol kernel k { ipv4 { export where source = RTS_BGP; }; kernel table 3100; }\n" + side("a", extra)

    def conf_b(extra=""):
        # 三条带特殊团体、一条路径里有对方 AS 两次、一条一次
        return head(2) + st("203.0.113.0/24", "2001:db8:b::/48") + """protocol static more { ipv4;
  route 198.18.1.0/24 unreachable { bgp_community.add((65535, 65281)); };
  route 198.18.2.0/24 unreachable { bgp_community.add((65535, 65282)); };
  route 198.18.3.0/24 unreachable { bgp_community.add((65535, 65283)); };
  route 198.18.4.0/24 unreachable { bgp_path.prepend(64500); };
  route 198.18.5.0/24 unreachable { bgp_path.prepend(64500); bgp_path.prepend(64500); };
}
""" + side("b", extra)

    d, p = t.dut(a, conf_a()), t.peer(b, conf_b())
    info = lambda n: (d(f"show protocols {n}").text.split("\n")[1].split()[5:] or [""])

    def up(n, w=30):
        try:
            lab.wait_until(f"{n} 建立", lambda: info(n)[-1] == "Established", w)
        except lab.Timeout:
            t.rec(f"{n} 没建立", " ".join(info(n)))
            raise

    def show(n):
        time.sleep(1.2)
        t.routes(n + ":收到", d(f"show route all protocol {n}").raw)
        t.routes(n + ":对端收到", p(f"show route all protocol {n}").raw)

    for n in ("dual", "over6", "far", "linklocal"):
        up(n)
    time.sleep(1)
    for n in ("dual", "over6", "far", "linklocal"):
        show(n)
    t.rec("内核", a.routes(3100))
    # 发出的 TTL:直连 1,multihop 5
    ttl = a.sh(["ss", "-Htni", "state", "established", "sport", "=", ":179", "or", "dport", "=", ":179"])
    t.rec("会话条数", len([x for x in ttl.split("\n") if ":179" in x]))
    d("restart dual")
    d("restart far")
    r = b.run(["sh", "-c", "timeout 5 tcpdump -lnnvi eth0 'ip and tcp port 179' 2>/dev/null | paste - - | sed -n 's/.*ttl \\([0-9]*\\),.* \\([0-9.]*\\)\\.[0-9]* > .*/\\2 ttl \\1/p' | sort -u"], timeout=20)
    t.rec("收到的报文的 TTL(只看被测一方发的)", "\n".join(x for x in r["out"].split("\n") if x.startswith(("192.0.2.1 ", "198.18.255.11 "))))
    up("dual")
    up("far")

    # 逐项加一条会话
    def pair(name, ea, eb, good, more="", wait=30):
        # 先两边都删掉 x:否则状态与应答取决于断开通知和 configure 谁先到
        for q, c in ((d, conf_a("", more)), (p, conf_b())):
            q.write(c)
            q("configure")
            lab.wait_until("x 已删", lambda: "\nx " not in q("show protocols").text and "Daemon is up" in q("configure status").text)
        d.write(conf_a(ea, more))
        p.write(conf_b(eb))
        p("configure")
        t.rec(f"{name}:应答", d("configure").text.replace(d.dir, "<目录>"))
        if good:
            # 起不来也接着做下一项:后面几项各看各的
            try:
                lab.wait_until("x 建立", lambda: info("x")[-1] == "Established", wait)
            except lab.Timeout:
                return t.rec(f"{name}:没建立", " ".join(info("x")))
            show("x")
        else:
            time.sleep(6)
            i = d("show protocols x").text.split("\n")[1].split()
            t.rec(f"{name}:状态", (i[3], i[6:]))

    def x(me, opts="", chan=A4, addr=None, asn=None, remote=None, rasn=None):
        o = "b" if me == "a" else "a"
        l4, r4 = {"a": "198.18.255.21", "b": "198.18.255.22"}[me], {"a": "198.18.255.21", "b": "198.18.255.22"}[o]
        m, y = (64500, 64501) if me == "a" else (64501, 64500)
        return f"protocol bgp x {{ {'passive;' if me == 'b' else ''} local {addr or l4} as {asn or m}; neighbor {remote or r4} as {rasn or y}; {T} {opts} {chan} }}"

    mh = "multihop 4;"
    pair("eBGP 不直连、没写 multihop", x("a"), x("b", mh), False)
    # iBGP 默认多跳,写了 direct 才要求直连
    pair("iBGP 不直连、写了 direct", x("a", "direct;", asn=64500, rasn=64500), x("b", asn=64500, rasn=64500), False)
    pair("iBGP 不直连、什么也没写", x("a", asn=64500, rasn=64500), x("b", asn=64500, rasn=64500), True)
    pair("allow local as 1", x("a", mh + "allow local as 1;"), x("b", mh), True)
    pair("allow local as(不限次数)", x("a", mh + "allow local as;"), x("b", mh), True)
    pair("不认特殊团体", x("a", mh), x("b", mh + "interpret communities off;"), True)
    pair("密码一致", x("a", mh + 'password "one";'), x("b", mh + 'password "one";'), True)
    pair("密码不一致", x("a", mh + 'password "one";'), x("b", mh + 'password "two";'), False)
    pair("只有一边有密码", x("a", mh + 'password "one";'), x("b", mh), False)
    pair("旧写法的密码", x("a", mh + 'authentication md5; password "one";'), x("b", mh + 'password "one";'), True)
    pair("对端 AS 写错", x("a", mh, rasn=64999), x("b", mh), False)
    pair("保持时间取小", x("a", mh + "hold time 30;"), x("b", mh + "hold time 12;"), True)
    t.times("保持时间取小:计时器", "\n".join(re.sub(r"[\d.]+/", "<剩余>/", y) for y in d("show protocols all x").raw.split("\n") if "timer" in y))
    pair("保持时间比对方要求的小", x("a", mh + "hold time 30; min hold time 20;"), x("b", mh + "hold time 12;"), False)
    ext = "ipv4 { import all; export all; extended next hop; };"
    pair("v4 路由配 v6 下一跳", x("a", chan=ext, addr="2001:db8:1::11", remote="2001:db8:1::12"), x("b", chan=ext, addr="2001:db8:1::12", remote="2001:db8:1::11"), True)
    t.rec("v4 路由配 v6 下一跳:内核", a.routes(3100))
    # 与本机另一个进程的会话:127.0.0.2 对 127.0.0.1 的非标端口
    lo = t.lab.nodes["a"].daemon("bird", head(3) + f"protocol static s {{ ipv4; route 198.18.77.0/24 unreachable; }}\nprotocol bgp z {{ local 127.0.0.1 port 1790 as 64500; neighbor 127.0.0.2 as 64500; passive; multihop; {T} ipv4 {{ import all; export where source = RTS_STATIC; }}; }}\n", name="local")
    d.write(conf_a(f"protocol bgp x {{ local 127.0.0.2 as 64500; neighbor 127.0.0.1 port 1790 as 64500; multihop; {T} ipv4 {{ import all; export where source = RTS_STATIC; }}; }}"))
    d("configure")
    up("x")
    time.sleep(1.5)
    t.routes("本机另一个进程:收到", d("show route all protocol x").raw)
    t.routes("本机另一个进程:对方收到", lo("show route all protocol z").raw)
    t.rec("错误日志", "\n".join(sorted({re.sub(r"port \d+", "port N", y.split(" ", 2)[2].replace(d.dir, "<目录>")) for y in d.log().split("\n") if re.search(r"<(RMT|ERR|WARN|AUTH|BUG)>", y)})))
    # BGP-007: 被测端的 interpret communities 行为
    # 加 eBGP 第三方 c (AS 64502) 和 iBGP 第三方 e (AS 64500) 做旁观者;
    # DUT 从 b 收带 NO_EXPORT / NO_ADVERTISE / NO_EXPORT_SUBCONFED 的路由,
    # 验证:eBGP 旁观者只收到无社区的路由;iBGP 旁观者收到 NO_EXPORT 和 SUBCONFED 但不收 NO_ADVERTISE;
    # 关掉 interpret communities 后两边都全收
    c = t.lab.node("c")
    e = t.lab.node("e")
    link(a, c, "eth1", "eth0", ["192.0.2.17/29"], ["192.0.2.18/29"], 4)
    link(a, e, "eth2", "eth0", ["192.0.2.25/29"], ["192.0.2.26/29"], 5)
    obs_e_proc = t.peer(c, head(4) + f"protocol bgp x {{ local 192.0.2.18 as 64502; neighbor 192.0.2.17 as 64500; passive; {T} ipv4 {{ import all; export none; }}; }}\n")
    obs_i_proc = t.peer(e, head(5) + f"protocol bgp x {{ local 192.0.2.26 as 64500; neighbor 192.0.2.25 as 64500; passive; {T} ipv4 {{ import all; export none; }}; }}\n")
    d.write(conf_a(f"""
protocol bgp obs_e {{ local 192.0.2.17 as 64500; neighbor 192.0.2.18 as 64502; {T} ipv4 {{ import none; export where source = RTS_BGP; }}; }}
protocol bgp obs_i {{ local 192.0.2.25 as 64500; neighbor 192.0.2.26 as 64500; {T} ipv4 {{ import none; export where source = RTS_BGP; }}; }}
"""))
    d("configure")
    up("obs_e")
    up("obs_i")
    lab.wait_until("eBGP 旁观者收到路由", lambda: "203.0.113" in obs_e_proc("show route").text, 20)
    # iBGP 旁观者应同时收到 NO_EXPORT 和 SUBCONFED(只有 NO_ADVERTISE 被抑制)
    lab.wait_until("iBGP 旁观者收到 NO_EXPORT", lambda: "198.18.1" in obs_i_proc("show route").text, 20)
    lab.wait_until("iBGP 旁观者收到 SUBCONFED", lambda: "198.18.3" in obs_i_proc("show route").text, 20)
    time.sleep(1.5)
    t.routes("特殊团体:eBGP 第三方收到", obs_e_proc("show route all protocol x").raw)
    t.routes("特殊团体:eBGP 的 SUBCONFED", obs_e_proc("show route 198.18.3.0/24 all protocol x").raw)
    t.routes("特殊团体:iBGP 第三方收到", obs_i_proc("show route all protocol x").raw)
    # 对照:DUT 关掉 interpret communities,两个旁观者应全收
    d.write(conf_a(f"""
protocol bgp obs_e {{ local 192.0.2.17 as 64500; neighbor 192.0.2.18 as 64502; interpret communities off; {T} ipv4 {{ import none; export where source = RTS_BGP; }}; }}
protocol bgp obs_i {{ local 192.0.2.25 as 64500; neighbor 192.0.2.26 as 64500; interpret communities off; {T} ipv4 {{ import none; export where source = RTS_BGP; }}; }}
"""))
    d("configure")
    up("obs_e")
    up("obs_i")
    # eBGP 旁观者:之前没有 NO_EXPORT 的路由,现在应该收到
    lab.wait_until("不认时 eBGP 收到 NO_EXPORT", lambda: "198.18.1" in obs_e_proc("show route").text, 20)
    # iBGP 旁观者:之前没有 NO_ADVERTISE 的路由,现在应该收到(这是唯一的新路由)
    lab.wait_until("不认时 iBGP 收到 NO_ADVERTISE", lambda: "198.18.2" in obs_i_proc("show route").text, 20)
    time.sleep(1.5)
    t.routes("不认特殊团体时:eBGP 第三方收到", obs_e_proc("show route all protocol x").raw)
    t.routes("不认特殊团体时:iBGP 第三方收到", obs_i_proc("show route all protocol x").raw)
