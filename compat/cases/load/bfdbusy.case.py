"""忙的时候 BFD 不误报断线(BFD-007):灌全表、整表查询、改过滤器后整表重来,全程有两个程序在同一个核上抢。

BFD 100 毫秒 × 3。两头的日志都数;最后真断一次,证明数得到。BUSY_ROUTES 只供试跑,少于 100 万条的不算数。
"""
import json
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, ".."))
from common import head, link  # noqa: E402

COVERS = ["BFD-007", "OVL-001"]
EMPTY_OK = {
    "灌全表:断过几次": "要的就是一次不断;同一个核确实被抢,先查过才记",
    "整表查询三遍:断过几次": "要的就是一次不断;同一个核确实被抢,先查过才记",
    "改过滤器,整表重来:断过几次": "要的就是一次不断;同一个核确实被抢,先查过才记",
    "灌表会话断过几次": "要的就是一次不断;同一个核确实被抢,先查过才记",
}
MUTATE = ("bfd yes;", "bfd no;")
ROUTES = int(os.environ.get("BUSY_ROUTES", 1000000))
IGP = """debug protocols {{ states, events }};
protocol bfd {{ interface "*" {{ min rx interval 100 ms; min tx interval 100 ms; multiplier 3; }}; }}
protocol ospf v2 o {{ ipv4 {{ import all; export none; }}; area 0 {{ stubnet 198.18.255.{0}/32 {{ cost 1; }}; interface "o0" {{ type ptp; cost 10; bfd yes; }}; }}; }}
"""
DUT = head(1) + IGP.format(1) + """filter imp { if bgp_path ~ [= * 64500 * =] then reject; bgp_local_pref = 100; accept; }
protocol bgp full { local 192.0.2.5 as 64500; neighbor 192.0.2.6 as 64501; hold time 240; ipv4 { import filter imp; export none; }; }
"""


def run(t):
    import re

    import lab

    a, p, f = (t.lab.node(x) for x in "apf")
    link(a, p, "o0", "o0", ["192.0.2.1/30"], ["192.0.2.2/30"], 1)
    link(a, f, "f0", "f0", ["192.0.2.5/30"], ["192.0.2.6/30"], 2)
    dp = t.peer(p, head(2) + IGP.format(2))
    # 先绑核再启动:线程数按启动时可用的核数定
    core, whole = {min(os.sched_getaffinity(0))}, os.sched_getaffinity(a.p.pid)
    os.sched_setaffinity(a.p.pid, core)
    d = t.dut(a, DUT)
    os.sched_setaffinity(a.p.pid, whole)
    pid = d.pid()

    def ask(cmd):
        c = d.ctl()
        c.s.settimeout(300)
        try:
            return c(cmd).text
        finally:
            c.close()

    lab.wait_until("OSPF 与 BFD", lambda: "Full/" in ask("show ospf neighbors") and " Up " in ask("show bfd sessions"), 60, 0.3)
    time.sleep(3)
    fell = lambda: {w: {k: len(re.findall(rf"changed state from {s} to", x.log())) for k, s in (("OSPF", "Full"), ("BFD", "Up"))} for w, x in (("本端", d), ("对端", dp))}
    if any(n for x in fell().values() for n in x.values()):
        raise AssertionError(f"还没加压就断过:{fell()}")

    def sched():
        """各线程一共用了几秒 CPU、排队等核等了几秒。"""
        s = [0, 0]
        for th in os.listdir(f"/proc/{pid}/task"):
            try:
                with open(f"/proc/{pid}/task/{th}/schedstat") as fh:
                    s = [x + int(y) / 1e9 for x, y in zip(s, fh.read().split())]
            except OSError:
                pass
        return s

    for _ in range(2):
        a.ask(op="spawn", argv=["taskset", "-c", str(min(core)), "python3", "-c", "while 1: pass"], cwd="/", output="/dev/null")
    state = f"{f.dir}/inj"
    with open(state + ".cmd", "w") as fh:
        fh.write("quiet")

    def inj():
        try:
            with open(state) as fh:
                return json.load(fh)
        except (OSError, ValueError):
            return {}

    full = lambda pref: ask(f'show route where proto = "full" && bgp_local_pref = {pref} count').startswith(f"{ROUTES} of")

    def load():
        f.ask(op="spawn", argv=["python3", "-B", os.path.join(HERE, "inject.py"), "192.0.2.6", "64501", "192.0.2.5", str(ROUTES), state], cwd="/", output=f"{f.dir}/err")
        lab.wait_until("灌完", lambda: inj().get("phase") == "quiet" and full(100), 600, 2)

    def query():
        for _ in range(3):
            n = int(a.sh(["sh", "-c", f"{lab.BIRDC} -s {d.sock} show route all | wc -l"], timeout=600))
            if n < ROUTES:
                raise AssertionError(f"没测到:整表只列出 {n} 行")

    def refilter():
        d.write(DUT.replace("bgp_local_pref = 100", "bgp_local_pref = 110"))
        ask("configure")
        lab.wait_until("整表重来", lambda: full(110), 600, 2)

    for w, act in (("灌全表", load), ("整表查询三遍", query), ("改过滤器,整表重来", refilter)):
        was, t0, q0 = fell(), time.monotonic(), sched()
        act()
        time.sleep(1)
        took, (cpu, q) = time.monotonic() - t0, (y - x for x, y in zip(q0, sched()))
        print(f"{t.impl} {w}:{took:.1f} 秒,用 CPU {cpu:.1f} 秒,等核 {q:.1f} 秒", flush=True)
        # 两个程序来抢,公平分的话等的是用的两倍
        if q < cpu * 0.5:
            raise AssertionError(f"没测到:{w}途中没怎么被抢 CPU(用 {cpu:.1f} 秒,等 {q:.1f} 秒)")
        now = fell()
        t.rec(w + ":断过几次", {x: {k: now[x][k] - was[x][k] for k in now[x]} for x in now})
    t.rec("灌表会话断过几次", inj().get("drops"))
    t.rec("进程还是原来那个", d.pid() == pid)

    was = fell()
    for n in (a, p):
        n.sh(["nft", 'add table netdev f; add chain netdev f i { type filter hook ingress device "o0" priority 0; policy drop; }'])
    try:
        lab.wait_until("真断", lambda: all(fell()[x]["BFD"] > was[x]["BFD"] for x in was), 10, 0.1)
    except lab.Timeout:
        raise AssertionError(f"真断了却数不到:{fell()}") from None
    t.rec("真断一次,两头都数得到", True)
