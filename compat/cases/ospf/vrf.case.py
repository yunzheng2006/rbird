"""写了 `vrf` 的 OSPF(v2、v3)、BFD、BGP、RPKI:只用这个 VRF 的接口,连接和监听也只在里面。VRF 设备自己带地址:属于它自己,不属于默认 VRF。
两边各一台邻居;接口搬走、搬回,VRF 设备后来才出现。"""
import json
import os
import re
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from common import head, link  # noqa: E402

COVERS = ["M6-proto-vrf"]
EMPTY_OK = {"eth1 搬到默认:red3 接口": "red 里只剩它自己,没有 IPv6 链路地址", "eth1 搬到默认:red BFD": "邻居不在 red 里了"}
MUTATE = ('red2 { vrf "red";', "red2 { vrf default;")
T = "connect delay time 1; connect retry time 1; error wait time 1, 2;"
IF = 'interface "*" { hello 1; dead 4; wait 2; type broadcast; bfd; }; '


def igp(name, vrf):
    return f"""ipv4 table {name}4; ipv6 table {name}6;
protocol bfd {name}b {{ {vrf} interface "*" {{ min rx interval 200 ms; min tx interval 200 ms; }}; }}
protocol ospf v2 {name}2 {{ {vrf} ipv4 {{ table {name}4; }}; area 0 {{ {IF} }}; }}
protocol ospf v3 {name}3 {{ {vrf} ipv6 {{ table {name}6; }}; area 0 {{ {IF} }}; }}
"""


def bgp(name, vrf, me, him):
    return f"""protocol bgp {name}g {{ {vrf} local {me} as 64500; neighbor {him} as 64501; {T} bfd; ipv4 {{ table {name}4; import all; export none; }}; }}
"""


# `redm`:邻居在 red 里,协议写的是默认 VRF,不该连上
CONF = head(1) + igp("def", "vrf default;") + igp("red", 'vrf "red";') + bgp("def", "vrf default;", "192.0.2.1", "192.0.2.2") + bgp("red", 'vrf "red";', "198.51.100.1", "198.51.100.2") + """
ipv4 table x4;
protocol static nov { ipv4 { table x4; }; route 203.0.113.192/26 via 192.0.2.2 bfd; }
protocol bgp wrong { vrf default; local 198.51.100.1 as 64500; neighbor 198.51.100.2 as 64501; ipv4 { table x4; import all; export none; }; }
protocol bgp late { vrf "blue"; local 192.0.2.129 as 64500; neighbor 192.0.2.130 as 64501; ipv4 { table x4; import all; export none; }; }
protocol ospf v2 lateo { vrf "blue"; ipv4 { table x4; }; area 0 { interface "*" { hello 1; dead 4; }; }; }
roa4 table r4; roa4 table r4d;
protocol rpki rr { vrf "red"; roa4 { table r4; }; remote 198.51.100.2 port 3323; retry keep 2; }
protocol rpki rd { vrf default; roa4 { table r4d; }; remote 198.51.100.2 port 3323; retry keep 2; }
"""


def peer(n, me, him, lan):
    return head(n) + f"""protocol direct {{ ipv4; ipv6; interface "lan"; }}
protocol bfd {{ interface "*" {{ min rx interval 200 ms; min tx interval 200 ms; }}; }}
protocol ospf v2 o2 {{ ipv4; area 0 {{ interface "eth0" {{ hello 1; dead 4; wait 2; type broadcast; bfd; }}; interface "lan" {{ stub; }}; }}; }}
protocol ospf v3 o3 {{ ipv6; area 0 {{ interface "eth0" {{ hello 1; dead 4; wait 2; type broadcast; bfd; }}; interface "lan" {{ stub; }}; }}; }}
protocol static {{ ipv4; route {lan} unreachable; }}
protocol bgp g {{ local {me} as 64501; neighbor {him} as 64500; {T} bfd; ipv4 {{ import none; export where source = RTS_STATIC; }}; }}
"""


def run(t):
    a, b, c = (t.lab.node(x) for x in "abc")
    link(a, b, "eth0", "eth0", ["192.0.2.1/30", "2001:db8::1/64"], ["192.0.2.2/30", "2001:db8::2/64"], 1)
    link(a, c, "eth1", "eth0", ["198.51.100.1/30", "2001:db8:1::1/64"], ["198.51.100.2/30", "2001:db8:1::2/64"], 2)
    a.ip("link add red type vrf table 1001")
    a.ip("link set red up")
    a.ip("addr add 203.0.113.1/32 dev red")
    a.ip("-6 addr add 2001:db8:f::1/128 dev red nodad")

    def move(dev):
        a.ip(f"link set eth1 {'master ' + dev if dev else 'nomaster'}")
        a.ip("addr replace 198.51.100.1/30 dev eth1")
        a.ip("-6 addr replace 2001:db8:1::1/64 dev eth1 nodad")

    move("red")
    b.dummy("lan", "192.0.2.65/27", "2001:db8:b::1/64")
    c.dummy("lan", "192.0.2.97/27", "2001:db8:c::1/64")
    t.peer(b, peer(2, "192.0.2.2", "192.0.2.1", "203.0.113.64/26"))
    t.peer(c, peer(3, "198.51.100.2", "198.51.100.1", "203.0.113.128/26"))
    with open(f"{c.dir}/roas", "w") as f:
        json.dump({"serial": 1, "roas": [["203.0.113.0/24", 24, 64501]], "mode": "ok"}, f)
    srv = os.path.join(os.path.dirname(os.path.abspath(__file__)), "../rtr_server.py")
    c.ask(op="spawn", argv=["python3", "-B", srv, "3323", f"{c.dir}/roas", "1", f"{c.dir}/log"], cwd="/", output=f"{c.dir}/err")
    d = t.dut(a, CONF)

    def snap(what, wait):
        time.sleep(wait)
        for k in ("def", "red"):
            for v in "23":
                x = d(f"show ospf interface {k}{v}").raw
                # 接口之间的先后不比:官方把 VRF 设备排在从属接口前面
                x = [" ".join(re.findall(r"Interface.*|Type:.*|State:.*", y)) for y in re.split(r"(?=Interface )", x)]
                t.rec(f"{what}:{k}{v} 接口", "\n".join(sorted(y for y in x if y)))
                x = d(f"show ospf neighbors {k}{v}").raw
                t.rec(f"{what}:{k}{v} 邻居", re.sub(r"\s+\d+\.\d+\s", " <时间> ", x))
            x = d(f"show bfd sessions {k}b").raw
            t.rec(f"{what}:{k} BFD", "\n".join(sorted(" ".join(y.split()[1:4]) for y in x.split("\n") if re.search(r"eth\d|---", y))))
            for f in "46":
                t.routes(f"{what}:{k}{f}", d(f"show route table {k}{f}").raw)
        t.routes(what + ":没写 VRF 的 BFD 请求", d("show route table x4").raw)
        x = d("show protocols").raw
        t.rec(what + ":协议", "\n".join(y for y in (re.sub(r"\S+ \d\d:\d\d:\d\d\S*|\d{4}-\S+", "", y) for y in x.split("\n")) if re.search("BGP|OSPF|BFD", y)))

    snap("开始", 14)
    # 服务器在 red 里:只有写了 red 的那个连得上
    for k in ("r4", "r4d"):
        t.rec("RPKI " + k, re.findall(r"(\d+) of (\d+) routes", d(f"show route table {k} count").raw))
    r = a.sh(["ss", "-Hlnu"]) + a.sh(["ss", "-Hlnt"])
    # 发送用的端口是随机的
    r = {re.sub(r":(4915[2-9]|491[6-9]\d|49[2-9]\d\d|[56]\d{4}|3\d{4}|4\d{4})$", ":<随机>", y.split()[3]) for y in r.split("\n") if y.strip()}
    t.rec("监听", "\n".join(sorted(r)))
    a.ip("link add blue type vrf table 1002")
    a.ip("link set blue up")
    snap("blue 出现", 4)
    move(None)
    snap("eth1 搬到默认", 14)
    move("red")
    snap("eth1 搬回 red", 16)
