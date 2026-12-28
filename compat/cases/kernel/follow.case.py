"""单独一张表的默认路由跟随 OSPF。"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from common import head, link  # noqa: E402
from ospfnet import full, settle  # noqa: E402

EMPTY_OK = {
    "都断 → 经 c,不认:单独表(bird)": "两条直连都断、剩下的不认,本来就该一条不留;别的步骤里这张表有内容",
}
COVERS = ["SW-005", "SW-007", "CFG-079", "FLT-014", "KRN-012"]
MUTATE = ('if ifname != "p1" && ifname != "p2" then reject;', "")

LINKS = (("a", "p1", "o", "p1", 1), ("a", "p2", "o", "p2", 2), ("a", "to-c", "c", "to-a", 3), ("c", "to-o", "o", "to-c", 4))
ID = {"a": 1, "c": 3, "o": 9}


def ospf(n, ifs):
    out = head(ID[n]) + "".join(f"protocol kernel fib{v} {{ kernel table 3100; scan time 600; metric 640; ipv{v} {{ import none; export where net.len > 0; }}; }}\n" for v in (4, 6))
    for ver, v, lo in (("v2", 4, f"198.18.255.{ID[n]}/32"), ("v3", 6, f"2001:db8:ffff::{ID[n]}/128")):
        out += f"protocol ospf {ver} core{v} {{ ipv{v} {{ import all; export none; }}; area 0 {{ stubnet {lo} {{ cost 1; }};\n"
        out += "".join(f'  interface "{i}" {{ type ptp; cost {c}; hello 1; dead 4; retransmit 2; }};\n' for i, c in ifs.items()) + "}; }\n"
    return out


def follow(v):
    lo, dflt = (("198.18.255.9", "0.0.0.0/0"), ("2001:db8:ffff::9", "::/0"))[v == 6]
    return f"""ipv{v} table follow{v}_tab;
protocol static follow{v}_rt {{
    ipv{v} {{ table follow{v}_tab; }};
    igp table master{v};
    route {dflt} recursive {lo};
}}
protocol kernel follow{v}_out {{
    kernel table 3109;
    scan time 600;
    metric 35;
    ipv{v} {{
        table follow{v}_tab;
        import none;
        export filter {{
            if dest != RTD_UNICAST then reject;
            if ifname != "p1" && ifname != "p2" then reject;
            if gw = :: then ifname = ifname; else gw = gw;
            accept;
        }};
    }};
}}
"""


PIN = "protocol static fallback_v4 { ipv4 { preference 135; }; route 198.18.255.9/32 via 192.0.2.6; }\nprotocol static fallback_v6 { ipv6 { preference 135; }; route 2001:db8:ffff::9/128 via 2001:db8:1::2; }\n"


def dut(p2=200, on=True):
    return ospf("a", {"p1": 100, "p2": p2, "to-c": 400}) + PIN + (follow(4) + follow(6) if on else "")


def run(t):
    import lab
    n = {k: t.lab.node(k) for k in ID}
    for x, i, y, j, k in LINKS:
        link(n[x], n[y], i, j, [f"192.0.2.{4 * k + 1}/30", f"2001:db8:{k}::1/64"], [f"192.0.2.{4 * k + 2}/30", f"2001:db8:{k}::2/64"], k)
    a = n["a"]
    # 别的程序写的:静态默认与兜底,谁也不许动
    for f, gw in (("-4", "192.0.2.6"), ("-6", "2001:db8:1::2")):
        a.ip(f"{f} route add default via {gw} dev p1 metric 90 proto boot table 3109")
        a.ip(f"{f} route add unreachable default metric 3000000000 table 3109")
    for i in range(200):
        a.ip(f"route add throw 198.51.{i}.0/24 table 777")
    d = t.dut(a, dut())
    po = t.peer(n["o"], ospf("o", {"p1": 100, "p2": 200, "to-c": 400}))
    t.peer(n["c"], ospf("c", {"to-a": 400, "to-o": 400}))
    both = lambda k: full(d, "core4", k) and full(d, "core6", k)

    def drop(on, *ifs):
        for i in ifs:
            for x, dev in (("a", i), ("o", i)):
                a_ = n[x]
                if on:
                    a_.sh(["nft", f'add table netdev {i}; add chain netdev {i} i {{ type filter hook ingress device "{dev}" priority 0; policy drop; }}'])
                else:
                    a_.sh(["nft", "delete", "table", "netdev", i])

    def snap(w):
        import time
        time.sleep(1.5)  # 递归更新与写内核都在 OSPF 之后
        t.rec(w + ":单独表(bird)", a.routes(3109))
        t.rec(w + ":单独表(别人的)", a.routes(3109, "boot"))
        t.routes(w + ":master", d("show route table master4 198.18.255.9/32").raw + "\n" + d("show route table master6 2001:db8:ffff::9/128").raw)
        t.routes(w + ":t9", d("show route table follow4_tab").raw + "\n" + d("show route table follow6_tab").raw)

    settle(t, d, "收敛", lambda: both(3))
    snap("主用 p1")
    drop(True, "p1")
    settle(t, d, "断 p1", lambda: both(2))
    snap("断 p1 → p2")
    drop(False, "p1")
    settle(t, d, "恢复 p1", lambda: both(3))
    snap("恢复 p1")
    drop(True, "p1", "p2")
    settle(t, d, "p1 p2 都断", lambda: both(1))
    snap("都断 → 经 c,不认")
    drop(False, "p1", "p2")
    settle(t, d, "都恢复", lambda: both(3))
    # p1 断开、p2 与经 c 等价:a→o 经 p2 是 800,经 c 是 400+400
    d.write(dut(p2=800))
    d("configure")
    drop(True, "p1")
    settle(t, d, "等价", lambda: both(2) and d("show route 198.18.255.9/32 protocol core4").text.count("weight") == 2)
    snap("p2 与经 c 等价")
    drop(False, "p1")
    settle(t, d, "回主用", lambda: both(3))
    # 远端节点只退出 OSPF:135 的本机静态顶上
    po("disable core4")
    po("disable core6")
    settle(t, d, "远端节点退出 OSPF", lambda: "fallback_v4" in d("show route 198.18.255.9/32 primary").text)
    snap("远端节点退出 OSPF")
    po("enable core4")
    po("enable core6")
    settle(t, d, "回来", lambda: both(3))
    d.write(dut(on=False))
    t.rec("关掉开关", d("configure").text.replace(d.dir, "<目录>"))
    lab.wait_until("bird 的默认撤掉", lambda: not a.routes(3109))
    t.rec("关掉后别人的还在", a.routes(3109, "boot"))
    t.rec("退成全表共享扫描了吗", "scan all tables at once" in d.log())
