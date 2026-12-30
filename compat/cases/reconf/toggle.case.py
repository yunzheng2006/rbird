"""配置里的 disabled 和命令行的 enable、disable 混着用:重载时比的是"现在开没开"和新配置,不是新旧两份配置的写法。每类协议各一个,一起走。"""
import os
import re
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from common import head, link  # noqa: E402

COVERS = ["RCF-013", "RCF-001"]
# 改坏一份:原来就开着、配置也没写关的,重载却关掉
MUTATE = ("description \"没动过\";", "description \"没动过\"; disabled yes;")
EMPTY_OK = {
    "二、去掉 disabled,现在开着": "这一步本来就不该有协议重起,也没有开关协议的日志;别的步骤里这几栏都有内容,证明量得到",
    "三、一字不改再来一次": "这一步本来就不该有协议重起,也没有开关协议的日志;别的步骤里这几栏都有内容,证明量得到",
    "四、命令关了,配置也写上 disabled": "这一步本来就不该有协议重起,也没有开关协议的日志;别的步骤里这几栏都有内容,证明量得到",
    "五、关着,一字不改再来一次": "这一步本来就不该有协议重起,也没有开关协议的日志;别的步骤里这几栏都有内容,证明量得到",
    "九、去掉 disabled,同时改描述": "这一步本来就不该有协议重起,也没有开关协议的日志;别的步骤里这几栏都有内容,证明量得到",
    "十一、soft 也一样": "这一步本来就不该有协议重起,也没有开关协议的日志;别的步骤里这几栏都有内容,证明量得到",
}

T = "connect delay time 1; connect retry time 1; error wait time 1, 2;"
ALL = {
    "st": ("static", "ipv4; route 203.0.113.0/24 unreachable;"),
    "dr": ("direct", 'ipv4; interface "dum*";'),
    "kr": ("kernel", "ipv4 { export where source = RTS_STATIC; }; kernel table 3100;"),
    "pi": ("pipe", "table master4; peer table side; import none; export where source = RTS_STATIC;"),
    "bf": ("bfd", 'interface "eth0" { min rx interval 300 ms; min tx interval 300 ms; multiplier 5; };'),
    "o4": ("ospf v2", 'ipv4 { import all; export none; }; area 0 { interface "eth0" { type ptp; cost 10; hello 1; dead 4; }; };'),
    "up": ("bgp", f"local 192.0.2.1 as 64500; neighbor 192.0.2.2 as 64501; {T} ipv4 {{ import all; export where source = RTS_STATIC; }};"),
    "rp": ("rpki", "roa4 { table r4; }; remote 192.0.2.77 port 8282; retry keep 90;"),
}
PEER = head(2) + f"""
protocol static s1 {{ ipv4; route 198.51.100.0/24 unreachable; }}
protocol ospf v2 o4 {{ ipv4 {{ import none; export none; }}; area 0 {{ interface "eth0" {{ type ptp; cost 10; hello 1; dead 4; }}; }}; }}
protocol bgp d {{ local 192.0.2.2 as 64501; neighbor 192.0.2.1 as 64500; passive; {T} ipv4 {{ import all; export where source = RTS_STATIC; }}; }}
"""
N = 120000
BIG = " ".join(f"route {20 + (i >> 16)}.{i >> 8 & 255}.{i & 255}.0/24 unreachable;" for i in range(N))


def conf(off, note="一"):
    """`off`:这些协议写不写 disabled。"""
    x = "".join(f'protocol {k} {n} {{ {"disabled yes; " if off else ""}description "{note}"; {body} }}\n' for n, (k, body) in ALL.items())
    return head() + 'ipv4 table side;\nroa4 table r4;\nprotocol static still { description "没动过"; ipv4; route 198.18.7.0/24 unreachable; }\n' + x


def big(off, extra=""):
    return head() + f'ipv4 table far;\nprotocol static heavy {{ {"disabled yes;" if off else ""} ipv4 {{ table far; }}; {BIG} {extra} }}\n'


def run(t):
    import lab

    a, b = t.lab.node("a"), t.lab.node("b")
    link(a, b, "eth0", "eth0", ["192.0.2.1/24"], ["192.0.2.2/24"])
    a.dummy("dum0", "198.18.1.1/24")
    d, p = t.dut(a, conf(True)), t.peer(b, PEER)

    def show(x):
        return {w[0]: w[3:] for w in map(str.split, x("show protocols").text.split("\n")[1:]) if len(w) > 4}

    def ready(on):
        s = show(d)
        if not on:
            return all(s[n][0] == "down" for n in ALL)
        return all(s[n][0] == "up" for n in ALL if n != "rp") and s["rp"][0] != "down" and s["up"][-1] == "Established" and "Full/" in d("show ospf neighbors o4").text and "203.0.113" in a.routes(3100) and "198.51.100" in d("show route protocol up").text

    def wait(on):
        lab.wait_until("都开好" if on else "都关好", lambda: ready(on), 40)
        time.sleep(1.2)  # Since 精确到秒:动手前至少隔一秒,重起过的一定看得出来

    def step(name, on, new=None, cmd="configure"):
        was, peer, n = show(d), show(p), len(d.log())
        if new is not None:
            d.write(new)
        first = [c for c, _ in d(cmd)]
        lab.wait_until("重配置完成", lambda: d("configure status").text.startswith("Daemon is up"), 20)
        time.sleep(1.5)
        lab.wait_until(name, lambda: ready(on), 40)
        now, npeer = show(d), show(p)
        lines = sorted({re.sub(r"^\S+ \S+ ", "", x) for x in d.log()[n:].split("\n") if re.search(r"(Enabling|Disabling|Restarting|Adding|Removing) protocol", x)})
        t.rec(name, [first, sorted(k for k in now if now[k][1:3] != was[k][1:3]), sorted(k for k in npeer if npeer[k][1:3] != peer[k][1:3]), lines])
        t.rec(name + ":之后", {k: v[0] for k, v in sorted(now.items()) if k != "rp"} | {"rp": "关着" if now["rp"][0] == "down" else "开着", "内核": a.routes(3100) or "没有路由"})
        time.sleep(1.2)

    def toggle(cmd, on):
        for n in ALL:
            d(f"{cmd} {n}")
        wait(on)

    wait(False)
    toggle("enable", True)
    step("一、配置写着 disabled,命令开了,一字不改重载", False)
    toggle("enable", True)
    step("二、去掉 disabled,现在开着", True, conf(False))
    step("三、一字不改再来一次", True)
    toggle("disable", False)
    step("四、命令关了,配置也写上 disabled", False, conf(True))
    step("五、关着,一字不改再来一次", False)
    step("六、关着,去掉 disabled", True, conf(False))
    toggle("disable", False)
    step("七、配置没写 disabled,命令关了,一字不改重载", True)
    step("八、开着,写上 disabled", False, conf(True))
    toggle("enable", True)
    step("九、去掉 disabled,同时改描述", True, conf(False, "二"))
    t.rec("九、描述换上了", sorted(re.findall(r"Description:\s+(\S+)", d("show protocols all").text)))
    step("十、undo 回到写着 disabled 的那份", False, cmd="configure undo")
    toggle("enable", True)
    step("十一、soft 也一样", True, conf(False), "configure soft")

    # 正在停的(表大,撤要一会儿)换上写着 disabled、又多一条路由的配置:停稳后一条不剩,再开是新的那份
    d.write(big(False))
    d("configure")
    count = lambda: int(re.search(r"(\d+) of", d("show route table far count").text)[1])
    lab.wait_until("大表装满", lambda: count() == N, 40)
    d.write(big(True, "route 198.18.99.0/24 unreachable;"))
    d("disable heavy")
    d("configure")
    lab.wait_until("撤干净", lambda: count() == 0, 40)
    time.sleep(2)
    t.rec("正在停时重载:之后", f"{count()} 条,{show(d)['heavy'][0]}")
    d("enable heavy")
    lab.wait_until("重新装满", lambda: count() == N + 1, 40)
    t.rec("正在停时重载:再开", count())
