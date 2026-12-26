"""一个静态协议里几万条路由,换一次配置全部改掉:用时不能按条数的平方涨,这期间主线程也不能被占住太久。
带附加语句的和不带的各一组;带一个对外的 BGP 邻居,属性检查(`fresh.rs`)才会真的走到。"""
import os
import re
import sys
import threading
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from common import head  # noqa: E402

COVERS = ["CFG-099", "RCF-003"]
# 30.0.9.0/24 那条:换过去的内容错了要看得出来
MUTATE = ("bgp_med = 100011;", "bgp_med = 7;")
SIZES = (15000, 60000)


def conf(n, tag, own):
    kind = "unreachable" if tag % 2 or own else "blackhole"
    body = (lambda i: f" {{ bgp_med = {i + tag}; bgp_path.prepend({i + 1}); }}") if own else (lambda i: "")
    rows = "\n".join(f"route {30 + (i >> 16)}.{i >> 8 & 255}.{i & 255}.0/24 {kind}{body(i)};" for i in range(n))
    return head() + f"""protocol static s {{ ipv4;
{rows}
}}
protocol bgp out {{ local 192.0.2.1 as 64500; neighbor 192.0.2.2 as 64501; passive; ipv4 {{ import none; export all; }}; }}
"""


def cpu(pid):
    """各线程的 (名字, 用掉的 CPU 秒)。"""
    out = {}
    for t in os.listdir(f"/proc/{pid}/task"):
        try:
            x = open(f"/proc/{pid}/task/{t}/stat").read()
        except OSError:
            continue
        v = x[x.rindex(")") + 2:].split()
        out[t] = (x[x.index("(") + 1:x.rindex(")")], (int(v[11]) + int(v[12])) / os.sysconf("SC_CLK_TCK"))
    return out


def run(t):
    d = t.dut(t.lab.node("a"), conf(10, 1, False))

    def change(text):
        """换一次配置:总用时;另开一条连接不停地问,最长一次等了多久;各线程的 CPU。"""
        if t.mutate and t.mutate[0] in text:
            text, t.mutated = text.replace(*t.mutate), True
        d.write(text)
        was, slow, stop = cpu(d.pid()), [0.0], threading.Event()

        def ask():
            while not stop.is_set():
                t0 = time.monotonic()
                d("show protocols out")
                slow[0] = max(slow[0], time.monotonic() - t0)
                time.sleep(0.002)

        th = threading.Thread(target=ask)
        th.start()
        t0 = time.monotonic()
        d("configure")
        while "up and running" not in d("configure status").text:
            time.sleep(0.01)
        took = time.monotonic() - t0
        stop.set()
        th.join()
        now = cpu(d.pid())
        use = sorted(((v[1] - was.get(k, v)[1], v[0]) for k, v in now.items()), reverse=True)[:3]
        return took, slow[0], use

    for own in (True, False):
        w, took = "各带附加语句" if own else "不带", {}
        for n in SIZES:
            for tag in (100001, 100002):
                took[n], slow, use = change(conf(n, tag, own))
            time.sleep(1)
            # 改完以后表里确实是新的
            t.rec(f"{w} {n} 条:条数", d("show route count").raw)
            one = d("show route 30.0.9.0/24 all").text
            t.rec(f"{w} {n} 条:改成了新的", "\n".join(re.findall(r"blackhole|unreachable|BGP\.med: \d+|bgp_med: \d+", one, re.I)))
            print(f"{t.impl} {w} {n} 条全改:{took[n]:.2f} 秒;这期间一次查询最长等 {slow:.2f} 秒;CPU " + "、".join(f"{x[1]} {x[0]:.2f}" for x in use), file=sys.stderr, flush=True)
        a, b = (took[n] for n in SIZES)
        # 条数四倍:线性约四倍,平方是十六倍。不足 0.2 秒的看不出倍数
        t.rec(f"{w}:没有按平方变慢", b < 0.2 or b / a < 9)
