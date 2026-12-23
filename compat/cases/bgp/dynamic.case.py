"""动态邻居(neighbor range):谁连进来就生成一个会话;名字、列出的次序、路由归属、断开与重连、停用、重配置原地换与删掉重来。"""
import os
import re
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from common import exits, head, link, wait_from  # noqa: E402

COVERS = ["M6-bgp-dynamic-name", "M6-bgp-dynamic-name-digits"]
MUTATE = ("dynamic name digits 3;", "dynamic name digits 2;")
T = "connect delay time 1; connect retry time 1; error wait time 1, 2;"

DUT = head(1) + f"""
filter imp {{ if proto = "rs002" then bgp_local_pref = 222; bgp_community.add((64500, 1)); accept; }}
protocol static s4 {{ ipv4; route 203.0.113.0/24 unreachable; }}
protocol bgp rs {{ description "range"; debug {{ states, events }}; local 192.0.2.1 as 64500; neighbor range 192.0.2.0/28 external; dynamic name "rs"; dynamic name digits 3; password "k1"; hold time 90; {T}
  ipv4 {{ import filter imp; export where source = RTS_STATIC; import limit 10 action block; }}; }}
protocol bgp fixed {{ local 192.0.2.1 as 64500; neighbor 192.0.2.4 as 64504; passive; password "k1"; {T} ipv4 {{ import all; export none; }}; }}
protocol bgp far {{ debug {{ events }}; local 192.0.2.1 as 64500; neighbor 192.0.3.5 as 64505; direct; password "k1"; {T} ipv4 {{ import all; export none; }}; }}
protocol bgp wide {{ local 192.0.2.1 as 64500; neighbor range 192.0.3.0/24 external; multihop 2; passive; dynamic name "wide"; password "k1"; {T} ipv4 {{ import all; export none; }}; }}
protocol bgp v6 {{ local 2001:db8::1 as 64500; neighbor range 2001:db8::/64 external; passive; {T} ipv6 {{ import all; export all; }}; }}
"""


def peers():
    # 2、3 在地址段里;4 在段里但有写明的会话(钥匙装在整段上,它也得有);20 在段外
    def one(k, pw='password "k1";'):
        return f"""
protocol static r{k} {{ ipv4; route 198.18.{k}.0/24 unreachable; }}
protocol bgp p{k} {{ disabled; local 192.0.2.{k} as {64500 + k}; neighbor 192.0.2.1 as 64500; {pw} {T} ipv4 {{ import all; export where proto = "r{k}"; }}; }}"""
    v6 = f'protocol bgp q6 {{ disabled; local 2001:db8::6 as 64506; neighbor 2001:db8::1 as 64500; {T} ipv6 {{ import all; export all; }}; }}'
    v6 += f'''
protocol bgp p5 {{ disabled; local 192.0.3.5 as 64505; neighbor 192.0.2.1 as 64500; multihop 2; password "k1"; {T} ipv4 {{ import all; export none; }}; }}
protocol bgp p6 {{ disabled; local 192.0.3.6 as 64506; neighbor 192.0.2.1 as 64500; multihop 2; password "k1"; {T} ipv4 {{ import all; export none; }}; }}'''
    return head(2) + one(2) + one(3) + one(4) + one(20, "") + v6


def established(d, name):
    d.wait_proto(name)


def dyn_log(d):
    """生成、起停的日志,去掉时刻;同一个会话的行保持先后,会话之间的先后不比。"""
    keep = re.compile(r"(Adding|Removing|Restarting) protocol|(rs\d*|dynbgp\d*|v6): (Initializing|Starting|State|Connected|Incoming|Down|Shutting)|Unexpected connect")
    out = [re.sub(r"port \d+", "port N", l.split(" ", 2)[2]) for l in d.log().splitlines() if keep.search(l)]
    # 重连时谁先连上看时机;同时来的几个对端先后也不定
    out = [l for l in out if not re.search(r"rs\d+: (Connected|Incoming)", l)]
    first = {l: k for k, l in reversed(list(enumerate(out))) if "Incoming" not in l}
    # Down 由会话线程写,状态变化由主线程写,两行紧挨着时先后不定:只比条数
    return "\n".join(sorted(out, key=lambda l: (l.split(":")[0], "Incoming" in l, l.endswith(": Down"), first.get(l, 0), l)))


def run(t):
    import lab

    a, b = t.lab.node("a"), t.lab.node("b")
    link(a, b, "eth0", "eth0", ["192.0.2.1/24", "2001:db8::1/64"], ["192.0.2.2/24", "192.0.2.3/24", "192.0.2.4/24", "192.0.2.20/24", "192.0.3.5/32", "192.0.3.6/32", "2001:db8::6/64"])
    a.ip("route add 192.0.3.0/24 via 192.0.2.2")
    d, p = t.dut(a, DUT), t.peer(b, peers())
    lab.wait_until("开始监听", lambda: "Passive" in d("show protocols rs").text)
    t.cmd(d, "show protocols all rs")

    p("enable p2")
    established(d, "rs001")
    p("enable p3")
    established(d, "rs002")
    p("enable p4")
    established(d, "fixed")
    p("enable q6")
    established(d, "dynbgp1")
    p("enable p20")
    lab.wait_until("段外的被拒", lambda: "Unexpected connect from unknown address 192.0.2.20" in d.log())
    p("disable p20")
    for n, r in (("rs001", "198.18.2.0/24"), ("rs002", "198.18.3.0/24"), ("fixed", "198.18.4.0/24")):
        wait_from(d, n, r)
    t.cmd(d, "show protocols")
    t.routes("学到的", d("show route all where source = RTS_BGP").raw)
    for n in ("rs001", "dynbgp1"):
        x = d(f"show protocols all {n}").raw.split("\n")
        t.times(f"详情 {n}", "\n".join(l for l in x if not re.search("messages|elapsed|timer:|bytes", l)))
    t.routes("对端看到的", p("show route all protocol p2").raw)

    # 断开:会话还在,自己去重连;重连用的还是它
    p("disable p2")
    lab.wait_until("断开", lambda: "Established" not in d("show protocols rs001").text)
    t.rec("断开后还列着", " ".join(d("show protocols rs001").text.split("\n")[1].split()[:3]))
    p("enable p2")
    established(d, "rs001")
    t.rec("没有多出会话", "\n".join(l.split()[0] for l in d("show protocols").text.split("\n")[1:] if l.strip()))

    # 停用生成的会话:对端再连也不另生成
    exits(t, d, ("disable", "rs002"))
    time.sleep(4)
    t.rec("停用后", "\n".join(" ".join(l.split()[:4]) for l in d("show protocols").text.split("\n")[1:] if l.startswith("rs")))
    exits(t, d, ("enable", "rs002"))
    established(d, "rs002")
    # 停用写明的会话:对端还在连,地址段不能替它生成一个
    exits(t, d, ("disable", "fixed"))
    time.sleep(4)
    t.rec("停用写明的", "\n".join(" ".join(l.split()[:4]) for l in d("show protocols").text.split("\n")[1:] if l.startswith(("rs", "fixed"))))
    exits(t, d, ("enable", "fixed"))
    established(d, "fixed")
    # 写明的会话在等邻居(不在直连网段上),同一个对端从地址段里连进来:也不能替它生成一个
    p("enable p5")
    p("enable p6")
    established(d, "wide1")
    time.sleep(4)
    t.rec("等邻居的", "\n".join(" ".join(l.split()[:4]) for l in d("show protocols").text.split("\n")[1:] if l.startswith(("wide", "far"))))
    p("disable p5")
    p("disable p6")
    t.rec("等邻居时拒绝的日志", str("far: Incoming connection from 192.0.3.5" in d.log() and "far: Incoming connection from 192.0.3.5" in "\n".join(l for l in d.log().splitlines() if l.endswith("rejected"))))
    # 停用原协议不影响已经生成的
    exits(t, d, ("disable", "rs"))
    t.rec("原协议停用", "\n".join(" ".join(l.split()[:4]) for l in d("show protocols").text.split("\n")[1:] if l.startswith("rs")))
    exits(t, d, ("enable", "rs"))
    lab.wait_until("重新监听", lambda: "Passive" in d("show protocols rs").text)

    def reconf(what, text):
        d.write(text)
        t.rec(f"{what}:应答", re.sub(re.escape(d.dir), "<目录>", d("configure").raw))
        lab.wait_until("换完", lambda: "Daemon is up" in d("show status").text)

    # 换过滤器:原地生效,会话不断
    since = d("show protocols rs001").text.split("\n")[1].split()[4:6]
    one = DUT.replace("(64500, 1)", "(64500, 2)")
    reconf("换过滤器", one)
    lab.wait_until("新的团体", lambda: "(64500,2)" in d("show route all 198.18.2.0/24").text)
    t.rec("会话没断", str(d("show protocols rs001").text.split("\n")[1].split()[4:6] == since))
    # 换要重启的选项:生成的会话删掉,对端重连后从头编号
    two = one.replace("hold time 90", "hold time 60")
    reconf("换 hold time", two)
    lab.wait_until("两个都回来", lambda: len(re.findall(r"^rs\d+ .*Established", d("show protocols").text, re.M)) == 2, timeout=40)
    t.rec("从头编号", "\n".join(sorted(l.split()[0] for l in d("show protocols").text.split("\n")[1:] if l.startswith("rs0"))))
    # 不再是动态邻居:生成的都没了
    reconf("去掉原协议", re.sub(r"protocol bgp rs \{.*?\n.*?\n", "", two))
    lab.wait_until("都没了", lambda: "rs0" not in d("show protocols").text)
    t.rec("剩下的", "\n".join(l.split()[0] for l in d("show protocols").text.split("\n")[1:] if l.strip()))
    t.rec("路由也没了", d("show route where net ~ [ 198.18.2.0/23+ ]").raw)
    t.rec("日志", dyn_log(d))
    # 错误写法
    for w, x in (("位数太大", "dynamic name digits 11;"), ("名字带百分号", 'dynamic name "a%b";')):
        d.write(DUT.replace("dynamic name digits 3;", x))
        t.rec(f"{w}", re.sub(re.escape(d.dir), "<目录>", d("configure check").raw))
