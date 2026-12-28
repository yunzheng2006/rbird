"""ASPA:静态写的和 RTR 版本 2 收来的进同一张表,同一个客户 AS 的几份合起来算;aspa_check 三种写法、三种结果;
增、改、撤,整个重来;开了 import table 的 BGP 通道跟着重判;show 输出、报文跟踪、告警、配置报错。

服务器整个重来(换会话)时,旧的、没再出现的 ASPA 官方不清:它只给两张 ROA 表开始刷新,没给 ASPA 表(packets.c 的
rpki_handle_cache_response_pdu),收尾却三张都做。rbird 照 ROA 的办法清,最后一步各记各的。"""
import json
import os
import re
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, ".."))
from common import head, link, wait_from  # noqa: E402

COVERS = ["FLT-028", "RPKI-002", "M6-fi-aspa-check-explicit"]
MUTATE = ("if aspa_check_upstream(at) = ASPA_INVALID then reject;", "")
T = "connect delay time 1; connect retry time 1; error wait time 1, 2;"
MANY = list(range(65100, 65180))  # 一行放不下,show 要折行

DUT = head(1) + f"""
aspa table at;
aspa table none1;
ipv4 table other;
protocol static sa {{ aspa {{ table at; }};
  route aspa 64501 providers 64510, 64511;
  route aspa 64510 transit;
  route aspa 64511 providers 64510;
  route aspa 64520;
  route aspa 64530 providers {", ".join(map(str, MANY))};
}}
protocol static sb {{ aspa {{ table at; }}; route aspa 64501 providers 64512; route aspa 64540 providers 1 {{ aspa_providers = -empty-; }}; }}
protocol rpki rp {{ debug all; aspa {{ table at; }}; remote "192.0.2.2" port 8282; retry 2; refresh 900; expire 172800; }}
filter imp {{
    if aspa_check_upstream(at) = ASPA_INVALID then reject;
    if aspa_check_upstream(at) = ASPA_VALID then bgp_large_community.add((64500, 72, 1));
    if aspa_check_downstream(at) = ASPA_VALID then bgp_large_community.add((64500, 72, 2));
    if aspa_check(at, bgp_path, true) != aspa_check_upstream(at) then print "不一样";
    accept;
}}
protocol bgp up {{ local 192.0.2.1 as 64500; neighbor 192.0.2.2 as 64501; {T} ipv4 {{ import table on; import filter imp; export none; }}; }}
protocol bgp plain {{ local 192.0.2.1 port 1179 as 64500; neighbor 192.0.2.2 port 1179 as 64501; {T} ipv4 {{ table other; import filter imp; export none; }}; }}
"""


def route(i, *path):
    return f"route 198.51.{i}.0/24 unreachable {{ {' '.join(f'bgp_path.prepend({a});' for a in reversed(path))} }};"


# 对端是 64501,路径最前面都有它
PATHS = {100: (), 101: (64601,), 102: (64510,), 103: (64601, 64602), 104: (64530,), 105: (64601, 64601, 64601), 106: (64999,)}
PEER = head(2) + "protocol static s4 { ipv4;\n" + "\n".join(route(i, *p) for i, p in PATHS.items()) + "\n}\n" + "".join(
    f"protocol bgp {n} {{ local 192.0.2.2{p} as 64501; neighbor 192.0.2.1{p} as 64500; {T} ipv4 {{ import none; export all; }}; }}\n" for n, p in (("d", ""), ("e", " port 1179")))
EXPR = [f"aspa_check({t}, {'+empty+' + ''.join(f'.prepend({a})' for a in reversed(p))}, {up})"
        for t, p in (("at", (64501,)), ("at", (64510, 64501)), ("at", (64511, 64501)), ("at", (64512, 64501)), ("at", (64513, 64501)), ("at", (64501, 64510)),
                     ("at", (64501, 64510, 64511)), ("at", (64510, 64511, 64501)), ("at", (64599, 64501)), ("at", (64599, 64598, 64597)), ("at", (64510, 64510, 64501, 64501)),
                     ("at", (64540, 64501, 64510, 64599)), ("at", (64520, 64501)), ("at", ()), ("none1", (64510, 64501)))
        for up in ("true", "false")]


def run(t):
    import lab
    a, b = t.lab.node("a"), t.lab.node("b")
    link(a, b, "eth0", "eth0", ["192.0.2.1/30"], ["192.0.2.2/30"])

    def db(serial, aspas):
        with open(f"{b.dir}/db.new", "w") as o:
            json.dump({"serial": serial, "roas": [["203.0.113.0/24", 24, 64501]], "aspas": aspas}, o)
        os.rename(f"{b.dir}/db.new", f"{b.dir}/db")

    def serve():
        return b.ask(op="spawn", argv=["python3", "-B", os.path.join(HERE, "../rtr_server.py"), "8282", f"{b.dir}/db", "2", f"{b.dir}/log"], cwd="/", output=f"{b.dir}/err")["pid"]

    one = [[64601, [64501, 64700]], [64602, [64601]], [64603, []], [64604, list(range(65100, 65230))], [64501, [64513]]]
    db(5, one)
    pid = serve()
    d = t.dut(a, DUT)
    has = lambda n, x="": f"{n} " in d(f"show route table at {x}").text
    lab.wait_until("收齐", lambda: has(64604), 30)
    t.peer(b, PEER)
    for p in ("up", "plain"):
        wait_from(d, p, "198.51.106.0/24")

    def snap(w, ok=None):
        if ok:
            lab.wait_until(w, ok, 30)
        time.sleep(2.5)
        # 各来源几份的次序看谁先到,按内容排
        raw = d("show route table at all").raw
        t.routes(w + ":表", "\n".join(sorted(x for x in raw.split("\n"))))
        t.routes(w + ":路由", d("show route all protocol up").raw)
        t.rec(w + ":eval", [(e, d("eval " + e).text) for e in EXPR])

    snap("初始")
    t.cmd(d, "show route table at count")
    t.cmd(d, "show route table at aspa 64601 all")
    t.cmd(d, "show route table at aspa 64999")
    t.cmd(d, "show route table at where aspa_providers ~ [(0,1)]")
    t.cmd(d, "show route table at where net.type = NET_ASPA && net.len = 32 && aspa_providers.len > 50")
    t.cmd(d, "show static sa")
    t.cmd(d, "show static sb")
    skip = ("Refresh timer", "Retry timer", "Expire timer", "Last update")
    t.times("协议", "\n".join(x for x in d("show protocols all rp").raw.split("\n") if not any(s in x for s in skip)))
    t.times("静态", d("show protocols all sa").raw)

    # 101 的来源不再认 64501:VALID→INVALID,开了 import table 的自动重判,没开的留着
    two = [[64601, [64700]]] + [x for x in one[1:] if x[0] != 64603] + [[64605, [1, 2, 3]]]
    db(6, two)
    snap("改一条、撤一条、加一条", lambda: has(64605) and not has(64603))
    t.rec("没开 import table 的不重判", "198.51.101.0/24" in d("show route table other").text)
    t.cmd(d, "reload in plain")
    lab.wait_until("手工重载", lambda: "198.51.101.0/24" not in d("show route table other").text, 20)
    # 客户 AS 整条撤掉:INVALID→UNKNOWN
    db(7, two[1:])
    snap("撤掉", lambda: not has(64601))
    # 官方打印 ASPA 报文前没清缓冲区,正文前面会带一截乱字节:只比正文;一行放不下的那条截在哪儿也跟着变,不比
    log = d.log()
    got = re.findall(r"rp: Received ASPA packet .*?(\d+ transit|\d+ \(providers [^)]*\))$", log, re.M)
    t.rec("报文跟踪", sorted({x for x in got if str(MANY[50]) not in x}))
    t.rec("告警", sorted(set(re.findall(r"<WARN> (.*(?:ASPA|RPKI reload).*)", log))))
    if "不一样" in log:
        raise lab.Fail("aspa_check 的两种写法结果不同")

    # 换配置:静态的提供者改了;没变的不动
    d.write(DUT.replace("providers 64512;", "providers 64514;").replace("route aspa 64511 providers 64510;", ""))
    t.cmd(d, "configure")
    snap("换配置", lambda: not has(64511))

    # 服务器换了会话:整个重来,少了 64605
    os.kill(pid, 9)
    db(8, one)
    d("restart rp")
    time.sleep(1)
    pid = serve()
    snap("协议重启", lambda: has(64603) and not has(64605))

    # 协议不重启,服务器忘了从前的:从头再要一遍
    db(9, one + [[64606, [1]]])
    lab.wait_until("又加一条", lambda: has(64606), 30)
    os.kill(pid, 9)
    db(10, [*one, [64607, [2]]])
    time.sleep(1)
    serve()
    lab.wait_until("重新收齐", lambda: has(64607), 40)
    time.sleep(2)
    left = has(64606)
    print(f"{t.impl}:服务器整个重来以后,没再出现的那条还在:{left}")
    t.rec("整个重来:没再出现的清掉了,官方除外", t.impl == "bird" or not left)

    for x in ("protocol static x { aspa { table at; }; route aspa 5 via 192.0.2.2; }",
              "protocol static x { aspa { table at; }; route aspa 5 blackhole; }",
              "protocol static x { aspa { table at; }; route aspa 5 providers; }",
              "protocol static x { aspa { table at; }; route aspa 0 transit; }",
              "protocol static x { aspa { table at; }; route aspa 5 providers 1, 2, 2, 0; }",
              "protocol static x { aspa { table at; }; route 198.51.100.0/24 unreachable; }",
              "protocol static x { ipv4; route aspa 5 transit; }",
              "protocol static x { ipv4; route 198.51.100.0/24 transit; }",
              "protocol static x { ipv4; route 198.51.100.0/24 providers 5; }",
              "protocol static x { aspa { table master4; }; }",
              "aspa table q { trie yes; }",
              "protocol rpki x { remote 192.0.2.2; }",
              "protocol pipe x { table at; peer table none1; }",
              "protocol pipe x { table at; peer table master4; }",
              "protocol kernel x { aspa { table at; }; }",
              "function f() -> bool { return aspa_check(at, 5, true) = ASPA_VALID; }",
              "function f() -> bool { return aspa_check(at, +empty+, 5) = ASPA_VALID; }",
              "function f() -> bool { return aspa_check(master4, +empty+, true) = ASPA_VALID; }",
              "function f() -> bool { return aspa_check(at, +empty+) = ASPA_VALID; }"):
        d.write(DUT + x + "\n")
        t.rec("配置:" + x, re.sub(r", expecting .*", "", d("configure check").text.replace(d.dir, "<目录>")))
    t.rec("eval 用错表", d("eval aspa_check(master4, +empty+.prepend(1), true)").text)
