"""LSA 满 30 分钟自己刷新:每条恰好刷新一次、在 1800 秒那一刻,期间邻居不断、内核路由一条不动。

看的是对端(官方)库里的副本:被测自己生成的每条,序号什么时候加一、加之前老到多少秒。对端自己的也一起看,作对照。
单遍要三十二分钟以上,两种程序各用各的节点同时跑(PAIR)。不占 CPU。
"""
import os
import re
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from common import every, head, link  # noqa: E402
from ospfcap import must  # noqa: E402
from ospfnet import KERN, full  # noqa: E402

import lab  # noqa: E402
import routemon  # noqa: E402

COVERS = ["OSPF-011"]
PAIR = True
MUTATE = ("route 198.18.100.0/24 unreachable;", "route 198.18.99.0/24 unreachable;")
EMPTY_OK = {
    "都在 1800 秒上下刷新": "列的是不在界内的;每条都刷新过由上一项核对",
    "期间内核里动过的路由": "一条不动才对;结尾故意加一条,旁听看不到就报错",
    "被测期间邻居状态变化": "不该变;日志有效另有一项核对",
    "对端期间邻居状态变化": "不该变;日志有效另有一项核对",
}
PROOF = "203.0.113.0/24"
IDS = {"被测": "192.0.2.1", "对端": "192.0.2.2"}


def conf(n):
    x = 100 + n - 1
    out = head(n) + KERN + "debug protocols { states, events };\n"
    out += f"protocol static s4 {{ ipv4; route 198.18.{x}.0/24 unreachable; }}\nprotocol static s6 {{ ipv6; route 2001:db8:{x}::/48 unreachable; }}\n"
    for ver, v, lo in (("v2", 4, f"198.18.255.{n}/32"), ("v3", 6, f"2001:db8:ffff::{n}/128")):
        out += f'protocol ospf {ver} core{v} {{ ipv{v} {{ import all; export where proto = "s{v}"; }}; area 0 {{ stubnet {lo}; interface "eth0" {{ type ptp; cost 10; }}; }}; }}\n'
    return out


def run(t):
    a, b = t.lab.node("a"), t.lab.node("b")
    link(a, b, "eth0", "eth0", ["192.0.2.1/30", "2001:db8:1::1/64"], ["192.0.2.2/30", "2001:db8:1::2/64"], 1)
    p = t.peer(b, conf(2))
    d = t.dut(a, conf(1))

    def lsas():
        """{(谁生成的, 实例, 类型, 编号): (序号, 老化时间)}"""
        out = {}
        for who, rid in IDS.items():
            for i in ("core4", "core6"):
                for x in p(f"show ospf lsadb {i} router {rid}").text.split("\n"):
                    f = x.split()
                    if len(f) == 6 and f[2] == rid and re.fullmatch("[0-9a-f]{8}", f[3]):
                        out[who, i, f[0], f[1]] = (int(f[3], 16), int(f[4]))
        return out

    lab.wait_until("邻居都到 Full", lambda: all(full(q, i, 1) for q in (d, p) for i in ("core4", "core6")), 90, 0.5)
    # 起来时的几次重发过去:连着 15 秒序号都没变
    last, since = None, time.monotonic()
    while time.monotonic() - since < 15:
        now = {k: v[0] for k, v in lsas().items()}
        if now != last:
            last, since = now, time.monotonic()
        time.sleep(1)
    kinds = sorted({(k[0], k[1], k[2]) for k in last})
    t.rec("看的 LSA", sorted(last))
    # v2:router、外部;v3:router、link、prefix、外部。被测和对端各一套
    must(t, "种类齐", len(kinds), 12)
    t.rec("开始时的内核", kernel := a.routes(3100))
    logs = [len(x.log()) for x in (d, p)]
    mon = routemon.Mon(a)
    seen, old = {}, lsas()
    # 最后一条生成至多在 15 秒加若干秒前;全部刷新过之后再看 60 秒有没有多刷
    end, extra = time.monotonic() + 1900, None
    while time.monotonic() < end and (extra is None or time.monotonic() < extra):
        now = lsas()
        for k in sorted(set(old) | set(now)):
            if k not in now or k not in old:
                seen.setdefault(k, []).append("没了" if k not in now else "多出来")
            elif now[k][0] != old[k][0]:
                seen.setdefault(k, []).append((now[k][0] - old[k][0], old[k][1]))
        old = now
        if extra is None and set(seen) >= set(last):
            extra = time.monotonic() + 60
        time.sleep(0.5 if any(v[1] > 1780 for v in now.values()) else 5)
    for k, v in sorted(seen.items()):
        print(f"{t.impl} {k}:(序号加多少, 加之前最后看到的秒数) {v}", flush=True)
    # 排好再比:谁先被看到,每遍不一样
    must(t, "每条恰好刷新一次,序号加一", sorted((k, [x if isinstance(x, str) else x[0] for x in v]) for k, v in seen.items()), sorted((k, [1]) for k in last))
    # 每 0.5 秒看一次,外加一秒一次的调度:正常看到的是 1799 到 1801
    must(t, "都在 1800 秒上下刷新", sorted(k for k, v in seen.items() if not every(v, lambda x: not isinstance(x, str) and 1797 <= x[1] <= 1802, 1)), [])
    must(t, "结束时的内核与开始时相同", a.routes(3100) == kernel, True)
    # 正对照:这时加一条,旁听必须看得到
    a.ip(f"route add unreachable {PROOF} table 3100")
    time.sleep(1)
    moved = [f"{e.op} {e.net}" for e in mon.stop().pick(table=3100)]
    if not any(PROOF in x for x in moved):
        raise lab.Fail(f"没测到:故意加的那条旁听没看见:{moved}")
    must(t, "期间内核里动过的路由", [x for x in moved if PROOF not in x], [])
    for x, n, who in zip((d, p), logs, IDS):
        full_log = x.log()
        # 反证:启动阶段必有到 Full 的记录,没有就是日志没开
        must(t, f"{who}的日志有效", bool(re.search(r"changed state from \S+ to Full", full_log[:n])), True)
        must(t, f"{who}期间邻居状态变化", re.findall(r"Neighbor .* changed state .*", full_log[n:]), [])
