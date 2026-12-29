"""运行中改 BGP 协议里 `mpls` 通道的导入过滤器、条数上限、标签策略:不断会话就生效,标签路由照新的来;不带标签的地址族不受影响。"""
import os
import re
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from common import head, link  # noqa: E402

COVERS = ["M6-mpls-channel-label-policy", "M6-mpls-channel-domain"]
MUTATE = ("mpls { table mt; label policy prefix;", "mpls { table mt; label policy aggregate;")
T = "connect delay time 1; connect retry time 1; error wait time 1, 2;"
BASE = "table mt; label policy prefix; import all;"
CONF = head(1) + f"""mpls domain d; mpls table mt; ipv4 table plain;
protocol direct {{ ipv4; }}
protocol bgp up {{ local 192.0.2.1 as 64500; neighbor 192.0.2.2 as 64501; {T}
  ipv4 {{ table plain; import all; export none; }}; ipv4 mpls {{ import all; export none; }}; mpls {{ {BASE} }}; }}
"""
PEER = head(2) + f"""mpls domain d; mpls table mt;
protocol direct {{ ipv4; }}
protocol static s {{ ipv4; {" ".join(f"route 198.51.100.{k}/32 mpls {200 + k} via 192.0.2.6;" for k in range(6))} mpls {{ label policy static; }}; }}
protocol bgp far {{ local 192.0.2.2 as 64501; neighbor 192.0.2.1 as 64500; {T}
  ipv4 {{ import none; export where proto = "s"; }}; ipv4 mpls {{ import none; export where proto = "s"; next hop self; }}; }}
"""


def run(t):
    a, b = t.lab.node("a"), t.lab.node("b")
    link(a, b, "eth0", "eth0", ["192.0.2.1/30"], ["192.0.2.2/30"])
    b.dummy("eth1", "192.0.2.5/30")
    t.peer(b, PEER)
    d = t.dut(a, CONF)
    d.wait_proto("up")
    since = lambda: d("show protocols up").text.strip().split("\n")[-1].split()[4:6]
    time.sleep(2)
    began = since()

    def swapped():
        """`{前缀: 出标签}`,以及每条路由的本机标签在标签表里指向同一个出标签。
        换策略时旧标签放、新标签取,两边先后不同,号码本身不比。"""
        r = d("show route table master4 all protocol up").raw
        m = d("show route table mt all").raw
        pre = re.findall(r"(\S+/32) mpls (\d+) .*\n.*mpls (\d+)", r)
        lab = dict(re.findall(r"^\S*?(\d+) +unicast.*\n.*mpls (\d+)", re.sub(r"(?m)^1007[ -]", "", m), re.M))
        return sorted((p, o) for p, _, o in pre), all(lab.get(i) == o for _, i, o in pre), len(lab), sorted(set(re.findall(r"mpls_policy: \d+", r)))

    def snap(what, routes=True):
        time.sleep(2.5)
        if what == "换策略":
            t.rec(what + ":标签怎么换", swapped())
        elif routes:
            t.routes(what + ":标签路由", d("show route table mt all").raw)
            t.routes(what + ":路由", d("show route table master4 all protocol up").raw)
        t.rec(what + ":几条", re.findall(r"(\d+) of (\d+) routes", d("show route table mt count").raw))
        t.rec(what + ":会话没断", since() == began)
        x = d("show protocols all up").raw
        t.rec(what + ":通道", "\n".join(l for l in x[x.find("Channel mpls"):].split("\n") if re.search("Channel|State|Table|Pref|filter|limit|Label|MPLS|Routes", l)))

    snap("开始")
    for what, chan, routes in [
        ("换过滤器", BASE.replace("import all", "import filter { preference = 77; accept; }"), True),
        ("过滤器全拒", BASE.replace("import all", "import none"), True),
        ("放开", BASE, True),
        ("加上限", BASE + " import limit 2 action block;", False),
        ("去掉上限", BASE, False),
        ("换策略", BASE.replace("prefix", "aggregate"), True),
    ]:
        assert BASE in CONF
        d.write(CONF.replace(BASE, chan))
        t.cmd(d, "configure")
        snap(what, routes)
    n = d.log().count("Reloading channel")
    t.rec("重载次数", n > 0)
