"""进程没了再起,BGP 学来的路由在内核里删不删:停的时候删几条、起来之后删几条、重写几条、最多同时缺几条,逐格与官方比。

停法四种:kill -9、被 OOM 杀、`graceful restart` 命令、`down`;每种起来时带 `-R` 和不带各一次。静态路由一起来就齐,
测不出这个,所以路由全由对端灌入(kernel/restart 测的是静态的)。官方的行为:`down` 停的时候就清空;其余三种停的时候
不删,起来时不带 `-R` 就全清掉重学,带 `-R`(kernel 和 BGP 都写了 graceful restart on,对端很快连上)一条不动。
补齐用时只打印,不判:这里只有一个对端、同一台机器,比真实环境短得多。
"""
import importlib.util
import os
import signal
import sys
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, ".."))
from common import head, link  # noqa: E402

COVERS = ["KRN-024", "M6-krt-graceful-restart"]
# 没有它,带 -R 也得先清再学:带 -R 的那几格必须比出差异
MUTATE = ("graceful restart on;", "")
N, SCAN = 2000, 10
CONF = head() + f"""protocol bgp up {{ local 192.0.2.1 as 64500; neighbor 192.0.2.2 as 64501; graceful restart on; ipv4 {{ import all; export none; }}; }}
protocol kernel k4 {{ kernel table 3100; metric 640; scan time {SCAN}; graceful restart on; ipv4 {{ export where source = RTS_BGP; }}; }}
"""
PEER = head(2) + """protocol static s { ipv4;
include "routes.inc";
}
protocol bgp d { local 192.0.2.2 as 64501; neighbor 192.0.2.1 as 64500; connect delay time 1; connect retry time 1; error wait time 1, 2; graceful restart on; ipv4 { import none; export all; next hop self; }; }
"""
HOWS = ("kill -9", "OOM", "graceful restart", "down")
WANT = {f"{20 + (i >> 16)}.{i >> 8 & 255}.{i & 255}.0/24" for i in range(N)}


def one(t, oom, a, b, g, how, flag):
    import lab
    import routemon

    d = g.start(a, lambda: t.dut(a, CONF))
    t.peer(b, PEER, files={"routes.inc": "".join(f"route {x} unreachable;\n" for x in sorted(WANT))})
    kern = lambda: {x.split()[0] for x in a.sh(["ip", "-4", "route", "show", "table", "3100"], check=False).split("\n") if x}
    lab.wait_until("写齐", lambda: kern() == WANT, 60, 0.5)
    time.sleep(2)
    mon, pid = routemon.Mon(a), d.pid()
    if how == "kill -9":
        os.kill(pid, signal.SIGKILL)
    elif how == "OOM":
        n, end = g.kills(), time.monotonic() + 60
        g.put("memory.max", str(int(g.get("memory.current")) // 2))
        while oom.alive(pid) and time.monotonic() < end:
            try:
                d("show route all")
            except (OSError, lab.Fail):
                pass
        assert g.kills() > n, "没有真的被 OOM 杀掉,这次不算"
    else:
        d(how)
    lab.wait_until("退出", lambda: not oom.alive(pid), 60)
    g.put("memory.max", "max")
    time.sleep(1)
    up = mon.mark()
    d.args = ["-R"] if flag else []
    g.start(a, d.start)
    # 过一轮扫描,看扫描删不删
    time.sleep(SCAN + 5)
    lab.wait_until("补齐", lambda: kern() == WANT, 60, 0.5)
    r = mon.stop()
    count = lambda **kw: sum(r.gone(table=3100, nets=WANT, **kw).values())
    wrote = len(r.pick(("add", "replace", "append"), table=3100, since=up, nets=WANT))
    worst, first, last = r.short(WANT, 3100, since=up)
    d.stop()
    return (f"停的时候删 {count(until=up)},起来之后删 {count(since=up)},重写 {wrote},起来之后最多同时缺 {worst}",
            "没缺过" if first is None else f"起来后 {last - up:.1f} 秒补齐")


def run(t):
    sp = importlib.util.spec_from_file_location("oomcase", os.path.join(HERE, "../load/oom.case.py"))
    oom = importlib.util.module_from_spec(sp)
    sp.loader.exec_module(oom)
    jobs, out, err = [], {}, []
    for how in HOWS:
        for flag in (False, True):
            k = len(jobs)
            a, b = t.lab.node(f"a{k}"), t.lab.node(f"b{k}")
            link(a, b, "eth0", "eth0", ["192.0.2.1/24"], ["192.0.2.2/24"])
            jobs.append((f"{how},起来{'带' if flag else '不带'} -R", a, b, oom.Group(f"rs{k}"), how, flag))

    def go(name, a, b, g, how, flag):
        try:
            out[name] = one(t, oom, a, b, g, how, flag)
        except BaseException as e:
            err.append(f"{name}:{e!r}")
        finally:
            for x in g.get("cgroup.procs").split():
                os.kill(int(x), 9)
            g.close()

    ts = [threading.Thread(target=go, args=j) for j in jobs]
    [x.start() for x in ts]
    [x.join() for x in ts]
    assert not err, err
    for j in jobs:
        text, took = out[j[0]]
        t.rec(j[0], text)
        print(f"{t.impl} {j[0]}:{text};{took}")
