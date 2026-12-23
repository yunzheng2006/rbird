"""递归静态与普通静态经 pipe 之后:最优是哪条、内核用哪条、合并下一跳、取前几条、add-path 导出。

每组三条同前缀,递归的那条写在最前、中间、最后各一遍,优先级相同与不同各一遍。优先级相同(平局)时 bird 先到先得;启动时谁先到取决于
整份配置有多少个通道(首轮下发每圈只跑 10 个),改一行无关配置就可能换最优。rbird 不模仿这一点,改用固定规则并给警告:
所以平局组在启动与重起之后不比最优是哪条(由 static/tie.only 验固定与警告),集合、合并下一跳、对端收到的路径照比;运行中的变化之后全部照比。
"""
import os
import re
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from common import head, link, wait_from  # noqa: E402

COVERS = ["RIB-013"]
MUTATE = ("limit 2;", "limit 3;")
T = "connect delay time 1; connect retry time 1; error wait time 1, 2;"
GW = {"e1": "via 192.0.2.2", "e2": "recursive 192.0.2.6", "e3": "via 192.0.2.10", "r1": "recursive 192.0.2.2", "r2": "recursive 192.0.2.6", "r3": "recursive 192.0.2.10"}


def group(k, order, pref):
    """一组:一张源表、一条 pipe、一张目标表、三个静态、三个内核协议(只最优 / 合并 / 合并取两条)、一条 add-path 会话。"""
    s = f"ipv4 table a{k};\n" + "".join(f"ipv4 table b{k}{x};\n" for x in ("", "_1", "_2"))
    for i, e in enumerate(order):
        s += f"protocol static g{k}_{e} {{ ipv4 {{ table a{k}; preference {pref - (0 if pref == 200 else i)}; }}; igp table master4; route 198.18.{k}.0/24 {GW[e]} {{ bgp_med = {i + 1}; bgp_large_community.add((64500, {k}, {i})); }}; }}\n"
    for j, (x, m) in enumerate((("", ""), ("_1", "merge paths on;"), ("_2", "merge paths on limit 2;"))):
        s += f"protocol pipe p{k}{x} {{ table a{k}; peer table b{k}{x}; import none; export where dest = RTD_UNICAST; }}\n"
        s += f"protocol kernel k{k}_{j} {{ kernel table {3200 + 10 * k + j}; scan time 60; {m} ipv4 {{ table b{k}{x}; export all; }}; }}\n"
    n = 20 + 4 * k
    s += f"protocol bgp x{k} {{ local 192.0.2.{n + 1} as 64500; neighbor 192.0.2.{n + 2} as 64500; {T} ipv4 {{ table b{k}; import none; export all; add paths tx; next hop keep; }}; }}\n"
    return s


# 组号, 配置里的先后, 最高优先级(200 表示三条相同)
GROUPS = [(1, ("e1", "e2", "e3"), 199), (2, ("e2", "e1", "e3"), 200), (3, ("e1", "e2", "e3"), 200), (4, ("e1", "e3", "e2"), 200), (5, ("e2", "e3", "e1"), 199), (6, ("r1", "r2", "r3"), 200), (7, ("r3", "r1", "r2"), 200)]


def run(t):
    import lab

    a, b = t.lab.node("a"), t.lab.node("b")
    for i in range(3):
        link(a, b, f"eth{i}", f"eth{i}", [f"192.0.2.{4 * i + 1}/30"], [f"192.0.2.{4 * i + 2}/30"], i + 1)
    for k, _, _ in GROUPS:
        n = 20 + 4 * k
        link(a, b, f"bg{k}", f"bg{k}", [f"192.0.2.{n + 1}/30"], [f"192.0.2.{n + 2}/30"], 10 + k)
    for i in range(3):
        a.sysctl(f"net.ipv6.conf.eth{i}.keep_addr_on_down", 1)
    conf = head(1) + "debug tables { routes };\nprotocol direct { ipv4; }\n" + "".join(group(*g) for g in GROUPS)
    peer = head(2) + "".join(f"ipv4 table b{k};\nprotocol bgp x{k} {{ local 192.0.2.{22 + 4 * k} as 64500; neighbor 192.0.2.{21 + 4 * k} as 64500; {T} ipv4 {{ table b{k}; import all; export none; add paths rx; }}; }}\n" for k, _, _ in GROUPS)
    d, p = t.dut(a, conf), t.peer(b, peer)
    for k, _, _ in GROUPS:
        d.wait_proto(f"x{k}")

    def blocks(raw):
        raw = re.sub(r"\n0000 *$", "", raw.rstrip())
        """同一前缀的每条路由(连同全部属性)一块。"""
        return [x for x in re.split(r"\n(?=\d{4} (?:\S+\s+| {21})(?:unicast|unreachable|blackhole) )", raw) if "unicast" in x or "unreachable" in x]

    def snap(w):
        time.sleep(2)
        for k, order, pref in GROUPS:
            g = f"{w}:第 {k} 组({' '.join(order)},{'同优先' if pref == 200 else '不同优先'})"
            raw = d(f"show route table b{k} all").raw
            body = [re.sub(r"^\d{4} (\S+)? +", "", re.sub(r"\d{4}-\d\d-\d\d \d\d:\d\d:\d\d(\.\d+)?", "时刻", x)) for x in blocks(raw)]
            tie = pref == 200 and (w == "开始" or w.startswith("重起"))
            if tie:
                body = [x.replace("] * (", "] (", 1) for x in body]
            else:
                t.rec(g + ":最优", next((x for x in body if "] * (" in x.split("\n")[0]), "没有"))
            t.rec(g + ":全部(不比次序)", "\n==\n".join(sorted(body)))
            t.rec(g + ":内核只最优 / 合并 / 取两条", "\n".join(f"[{j}] {a.routes(3200 + 10 * k + j)}" for j in range(tie, 3)))
            got = [re.sub(r"\d{4}-\d\d-\d\d \d\d:\d\d:\d\d(\.\d+)?", "时刻", x) for x in blocks(p(f"show route table b{k} all").raw)]
            t.rec(g + ":对端收到的全部路径", "\n==\n".join(sorted(re.sub(r"^\d{4} (\S+)? +", "", re.sub(r"\] \*? ?\(", "] (", re.sub(r"\{\d+\}|path id \d+", "", x))) for x in got)))
            t.routes(g + ":源表", d(f"show route table a{k}").raw)

    snap("开始")
    for i in (1, 0, 2):  # 递归那条、第一条、第三条的线各断一次
        a.ip(f"link set eth{i} down")
        snap(f"eth{i} 断")
        a.ip(f"link set eth{i} up")
        snap(f"eth{i} 恢复")
    for e in ("?2", "?1"):
        d(f'disable "g*_{e}"')
        snap(f"停用 {e}")
        d(f'enable "g*_{e}"')
        snap(f"启用 {e}")
    ready = lambda: lab.wait_until("会话都在", lambda: all("Established" in d(f"show protocols x{k}").text for k, _, _ in GROUPS), 40)
    ready()
    # 重配置:无关的改动、配置里换次序、改优先级再改回、去掉一条再加回
    base = conf
    for w, c in (("加一条无关静态", base + "protocol static other { ipv4; route 203.0.113.0/24 unreachable; }\n"),
                 ("静态协议倒着写", head(1) + "protocol direct { ipv4; }\n" + "".join(group(k, o[::-1], p) for k, o, p in GROUPS)),
                 ("恢复原样", base),
                 ("第二条提高优先", re.sub(r"(protocol static g\d_[er]2 \{ ipv4 \{ table a\d; preference )\d+", r"\g<1>210", base)),
                 ("优先级改回", base),
                 ("去掉每组第一条", re.sub(r"protocol static g\d_[er]1 .*\n", "", base)),
                 ("加回第一条", base)):
        d.write(c)
        d("configure")
        snap("重配置:" + w)
        ready()
    # 递归解析的依据变了:更长的前缀指到别的网关,再撤掉
    for w, x in (("e2 的网关改走第一条线", "route 192.0.2.6/32 via 192.0.2.2;"), ("r1 的网关变不可达", "route 192.0.2.2/32 unreachable;")):
        d.write(base + f"protocol static nh {{ ipv4 {{ preference 245; }}; {x} }}\n")
        d("configure")
        snap("下一跳变化:" + w)
        d.write(base)
        d("configure")
        snap("下一跳变化:撤掉," + w)
    # 重起:正常与强杀各两次,结果每次都要一样
    for w, stop in (("正常", d.stop), ("强杀", d.kill), ("正常第二次", d.stop), ("强杀第二次", d.kill)):
        stop()
        lab.wait_until("没了", lambda: d.pid() is None)
        d.start()
        ready()
        snap("重起:" + w)
