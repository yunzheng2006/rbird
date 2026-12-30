"""开了 debug channels 时,各类协议的通道从启动到停下的状态日志,逐个协议按行比:启动、停用、启用、重启、改配置、删掉、关进程。

不同协议之间的先后不比(取决于谁先完成),同一个协议内部的次序和行数要一样。
"""
import os
import re
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from common import head, link  # noqa: E402

COVERS = ["CMD-073"]
MUTATE = ("debug channels { states };", "debug channels { events };")
EMPTY_OK = {
    "disable live:*": "只动了它,别的协议本来就没有日志;它自己那一项有内容,证明收得到",
    "enable live:*": "只动了它,别的协议本来就没有日志;它自己那一项有内容,证明收得到",
    "restart live:*": "只动了它,别的协议本来就没有日志;它自己那一项有内容,证明收得到",
    "disable fast:*": "只动了它,别的协议本来就没有日志;它自己那一项有内容,证明收得到",
    "enable fast:*": "只动了它,别的协议本来就没有日志;它自己那一项有内容,证明收得到",
    "restart fast:*": "只动了它,别的协议本来就没有日志;它自己那一项有内容,证明收得到",
    "disable core4:*": "只动了它,别的协议本来就没有日志;它自己那一项有内容,证明收得到",
    "enable core4:*": "只动了它,别的协议本来就没有日志;它自己那一项有内容,证明收得到",
    "restart core4:*": "只动了它,别的协议本来就没有日志;它自己那一项有内容,证明收得到",
    "disable core6:*": "只动了它,别的协议本来就没有日志;它自己那一项有内容,证明收得到",
    "enable core6:*": "只动了它,别的协议本来就没有日志;它自己那一项有内容,证明收得到",
    "restart core6:*": "只动了它,别的协议本来就没有日志;它自己那一项有内容,证明收得到",
    "disable s1:*": "只动了它,别的协议本来就没有日志;它自己那一项有内容,证明收得到",
    "enable s1:*": "只动了它,别的协议本来就没有日志;它自己那一项有内容,证明收得到",
    "restart s1:*": "只动了它,别的协议本来就没有日志;它自己那一项有内容,证明收得到",
    "disable pp:*": "只动了它,别的协议本来就没有日志;它自己那一项有内容,证明收得到",
    "enable pp:*": "只动了它,别的协议本来就没有日志;它自己那一项有内容,证明收得到",
    "restart pp:*": "只动了它,别的协议本来就没有日志;它自己那一项有内容,证明收得到",
    "disable k4:*": "只动了它,别的协议本来就没有日志;它自己那一项有内容,证明收得到",
    "enable k4:*": "只动了它,别的协议本来就没有日志;它自己那一项有内容,证明收得到",
    "restart k4:*": "只动了它,别的协议本来就没有日志;它自己那一项有内容,证明收得到",
    "disable rtr:*": "只动了它,别的协议本来就没有日志;它自己那一项有内容,证明收得到",
    "enable rtr:*": "只动了它,别的协议本来就没有日志;它自己那一项有内容,证明收得到",
    "restart rtr:*": "只动了它,别的协议本来就没有日志;它自己那一项有内容,证明收得到",
    "disable wait1:*": "只动了它,别的协议本来就没有日志;它自己那一项有内容,证明收得到",
    "enable wait1:*": "只动了它,别的协议本来就没有日志;它自己那一项有内容,证明收得到",
    "restart wait1:*": "只动了它,别的协议本来就没有日志;它自己那一项有内容,证明收得到",
    "disable di:*": "只动了它,别的协议本来就没有日志;它自己那一项有内容,证明收得到",
    "enable di:*": "只动了它,别的协议本来就没有日志;它自己那一项有内容,证明收得到",
    "restart di:*": "只动了它,别的协议本来就没有日志;它自己那一项有内容,证明收得到",
    "启动:device1": "device 协议本来就不写这几类日志;同一步别的协议有内容",
    "改参数:device1": "device 协议本来就不写这几类日志;同一步别的协议有内容",
    "删掉一批:device1": "device 协议本来就不写这几类日志;同一步别的协议有内容",
    "加回来:device1": "device 协议本来就不写这几类日志;同一步别的协议有内容",
    "关进程:device1": "device 协议本来就不写这几类日志;同一步别的协议有内容",
}
T = "connect delay time 1; connect retry time 1; error wait time 1, 2;"
CONF = head() + f"""debug protocols {{ states }}; debug channels {{ states }};
ipv4 table side;
roa4 table r4;
protocol direct di {{ ipv4; interface "eth*"; }}
protocol bfd fast {{ interface "eth0" {{ min rx interval 300 ms; min tx interval 300 ms; multiplier 5; }}; neighbor 192.0.2.2 dev "eth0"; }}
protocol ospf v2 core4 {{ ipv4 {{ import all; export none; }}; area 0 {{ interface "eth0" {{ type ptp; hello 1; dead 5; }}; }}; }}
protocol ospf v3 core6 {{ ipv6 {{ import all; export none; }}; area 0 {{ interface "eth0" {{ type ptp; hello 1; dead 5; }}; }}; }}
protocol static s1 {{ ipv4; route 198.18.1.0/24 unreachable; }}
protocol pipe pp {{ table master4; peer table side; import none; export all; }}
protocol kernel k4 {{ ipv4 {{ export where source = RTS_STATIC; }}; kernel table 3100; }}
protocol rpki rtr {{ roa4 {{ table r4; }}; remote 192.0.2.9 port 8282; retry 600; }}
protocol bgp wait1 {{ local 192.0.2.1 as 64500; neighbor 192.0.2.4 as 64504; passive; ipv4 {{ import all; export none; }}; }}
protocol bgp live {{ local 192.0.2.1 as 64500; neighbor 192.0.2.2 as 64502; {T} ipv4 {{ import all; export all; }}; ipv6 {{ import all; export none; }}; }}
protocol bgp off1 {{ disabled; local 192.0.2.1 as 64500; neighbor 192.0.2.6 as 64511; ipv4 {{ import all; export none; }}; }}
"""
ALL = ("live", "di", "fast", "core4", "core6", "s1", "pp", "k4", "rtr", "wait1", "off1", "device1")


def run(t):
    import lab

    a, b = t.lab.node("a"), t.lab.node("b")
    link(a, b, "eth0", "eth0", ["192.0.2.1/24", "2001:db8::1/64"], ["192.0.2.2/24", "2001:db8::2/64"])
    t.peer(b, head(2) + f"""protocol static s {{ ipv4; route 198.18.9.0/24 unreachable; }}
protocol bgp x {{ local 192.0.2.2 as 64502; neighbor 192.0.2.1 as 64500; {T} ipv4 {{ import all; export all; }}; ipv6 {{ import all; export none; }}; }}
""")
    d = t.dut(a, CONF)
    d.wait_proto("live")
    at = [0]

    def snap(w):
        """日志 1.5 秒不再变,才把这一段收下来。"""
        seen = [None, 0.0]

        def still():
            now = d.log()
            if now != seen[0]:
                seen[:] = [now, time.monotonic()]
            return time.monotonic() - seen[1] > 1.5

        lab.wait_until(w, still, 20)
        text = d.log()
        part, at[0] = text[at[0]:].split("\n"), len(text)
        for n in ALL:
            rows = [re.sub(r"^\S+ \S+ ", "", x) for x in part if re.search(rf"> {n}(?:\.\S+)?(?: >|:)", x)]
            # RTR 连不上时每次写一条告警是有意多报的(BIRD 只写调试日志),不比
            rows = [x for x in rows if not x.startswith("<WARN> rtr: RTR server ")]
            if n == "live":
                # 连接先关完还是路由先清完,两边都不一定:`flush` 行单独比,只看有没有
                k = [x for x in rows if x.endswith("live: State changed to flush")]
                rows = [x for x in rows if x not in k] + k
            t.rec(f"{w}:{n}", "\n".join(rows))

    snap("启动")
    for n in ("live", "fast", "core4", "core6", "s1", "pp", "k4", "rtr", "wait1", "di"):
        for c in ("disable", "enable", "restart"):
            d(f"{c} {n}")
            time.sleep(0.4)
            snap(f"{c} {n}")
    d.write(CONF.replace("route 198.18.1.0/24 unreachable;", "route 198.18.1.0/24 unreachable; route 198.18.2.0/24 unreachable;").replace("multiplier 5;", "multiplier 6;").replace("hello 1; dead 5;", "hello 2; dead 9;"))
    d("configure")
    snap("改参数")
    d.write("\n".join(x for x in CONF.split("\n") if not re.match(r"protocol (?:bfd|ospf|pipe|rpki|bgp|kernel)", x)))
    d("configure")
    snap("删掉一批")
    d.write(CONF)
    d("configure")
    snap("加回来")
    d.stop()
    snap("关进程")
