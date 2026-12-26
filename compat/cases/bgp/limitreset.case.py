"""上限的状态什么时候从头算:接收、导入、导出三种上限各配四种动作,十二个会话同时跑。
超了以后照原样 configure 一次;降到以下再 configure、再超;中间夹一段不 configure 的和只用 debug 命令的作对照;最后把上限抬高。
block 的最要紧:该从头算而没算,后来的路由就一直进不来。"""
import os
import re
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from common import head, link  # noqa: E402

COVERS = ["BGP-059", "RCF-003", "M6-proto-receive-limit", "M6-proto-export-limit"]
MUTATE = ("import limit 3 action block", "import limit 30 action block")

B = "error wait time 1, 2; connect retry time 1; connect delay time 1;"
KINDS, ACTS = ("receive", "import", "export"), ("block", "warn", "disable", "restart")
ALL = [(k, a) for k in KINDS for a in ACTS]


def name(k, a):
    return f"{k}_{a}"


def at(i):
    """第 i 个会话两头的地址。0 号给导出方供路由。"""
    return f"192.0.2.{4 * i + 1}", f"192.0.2.{4 * i + 2}"


def dut(limit=3, note=""):
    me, him = at(0)
    # 导出的只认 src 学来的;它的优先级最高,别的会话收同样的前缀不影响
    out = [head(1) + note, f"protocol bgp src {{ local {me} as 64500; neighbor {him} as 64501; {B} ipv4 {{ preference 200; import all; export none; }}; }}"]
    for i, (k, a) in enumerate(ALL, 1):
        me, him = at(i)
        body = {
            "export": 'import none; export where proto = "src";',
            "import": "import all; export none;",
            # 接收上限连被过滤的一起数:多出来的四条都让过滤器拒掉
            "receive": "import keep filtered; import where net ~ [ 198.51.100.0/23+ ]; export none;",
        }[k]
        out.append(f"protocol bgp {name(k, a)} {{ local {me} as 64500; neighbor {him} as 64501; {B} ipv4 {{ {body} {k} limit {limit} action {a}; }}; }}")
    return "\n".join(out) + "\n"


def peer():
    out = [head(2), "protocol static base { ipv4; route 198.51.100.0/24 unreachable; route 198.51.101.0/24 unreachable; }",
           "protocol static more { disabled; ipv4; " + "".join(f"route 198.18.{i}.0/24 unreachable; " for i in range(1, 5)) + "}"]
    for i in range(len(ALL) + 1):
        him, me = at(i)
        out.append(f"protocol bgp p{i} {{ local {me} as 64501; neighbor {him} as 64500; {B} ipv4 {{ import none; export where source = RTS_STATIC; }}; }}")
    return "\n".join(out) + "\n"


def run(t):
    import lab

    a, b = t.lab.node("a"), t.lab.node("b")
    n = len(ALL) + 1
    link(a, b, "eth0", "eth0", [f"{at(i)[0]}/30" for i in range(n)], [f"{at(i)[1]}/30" for i in range(n)])
    d, p = t.dut(a, dut()), t.peer(b, peer())

    def count(x):
        """{"imported": 2, …};没起来是空的。"""
        m = re.search(r"Routes:\s+(.*)", d(f"show protocols all {x}").text)
        return {w: int(v) for v, w in re.findall(r"(\d+) (\w+)", m[1])} if m else {}

    def base_ready():
        """src 收齐两条,每个会话都起来、条数回到两条。"""
        def two(k, x):
            c = count(x)
            return c.get("exported" if k == "export" else "imported") == 2 and not c.get("filtered") and "Established" in d(f"show protocols {x}").text
        return two("import", "src") and all(two(k, name(k, a)) for k, a in ALL)

    def look(what, k):
        log = d.log()[k:]
        for kind, act in ALL:
            x, w = name(kind, act), f"{what}:{kind} {act}"
            hits = re.findall(rf"Protocol {x} (hits route .*)", log)
            loop = "超" in what and "抬高" not in what
            if act == "restart" and loop:
                # 在"起来、撞上、停掉"之间来回,某一刻的样子和次数都没有定数
                t.rec(f"{w}:撞过上限没有", "\n".join(sorted(set(hits))) or "没有")
                continue
            text = d(f"show protocols all {x}").text
            if act != "restart":  # 改之前那一刻有没有正好又撞一次,没有定数
                t.rec(f"{w}:日志", "\n".join(hits) or "没有")
            t.rec(f"{w}:状态", " ".join(re.findall(r"BGP state:\s+(\S+)", text)))
            t.rec(f"{w}:条数", " ".join(re.findall(r"Routes:\s+(.*)", text)) or "没有")
            t.rec(f"{w}:上限", "\n".join(re.findall(r"((?:Receive|Import|Export) limit:.*)", text)))

    def step(what, act, wait=3):
        k = len(d.log())
        act()
        time.sleep(wait)
        look(what, k)

    def over():
        p("enable more")

    def under():
        p("disable more")

    def conf(**kw):
        d.write(dut(**kw))
        d("configure")

    lab.wait_until("十二个会话都起来", base_ready, 40)
    k = len(d.log())
    look("开头", k)
    step("超", over, 5)
    step("超着、照原样 configure", conf, 5)
    k = len(d.log())
    under()
    # disable 的由 configure 重新启用
    conf()
    lab.wait_until("降下来、会话都回来", base_ready, 40)
    look("降到以下、照原样 configure", k)
    step("又超", over, 5)
    # 对照:不 configure。没停的会话状态不变,挡着的接着挡
    step("降到以下、不 configure", under, 6)
    step("不 configure 就又超", over, 5)
    under()
    time.sleep(6)
    k = len(d.log())
    for x in ALL:
        d(f"debug {name(*x)} {{ states }}")
        d(f"debug {name(*x)} off")
    over()
    time.sleep(5)
    look("debug 命令之后又超", k)
    # 改了别的、上限没动
    k = len(d.log())
    under()
    conf(note="define UNUSED = 5;\n")
    lab.wait_until("再次都回来", base_ready, 40)
    look("降到以下、改了别处再 configure", k)
    step("第三次超", over, 5)
    # 抬高:挡着的要放开。先前没收的要等对端再发
    step("超着抬高上限", lambda: conf(limit=30), 8)
    under()
    time.sleep(3)
    step("抬高之后对端撤了重发", over, 5)
