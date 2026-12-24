"""整个停下来时(birdc graceful restart、down),不能把别的协议的撤销发给还没断的 BGP 对端。

协议是一个一个停的:先停的一清自己的路由,后停的会话就可能把这些撤销转发出去。平滑重启时对端靠会话断开那一刻手里
有什么来保留路由,多收一条撤销就真的删一条。来路两种:另一条会话学来的整张表;内核协议学来的(`learn`),它比会话停得早。
中间隔着一千条不通的会话,让"先停"和"后停"之间有一段真实的时间;转发的那条排在最后。
最后单独停掉来源会话:这时必须收到全部撤销,证明数得到。
"""
import json
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, ".."))
from common import head, link  # noqa: E402

COVERS = ["BGP-057"]
MUTATE = ("export all;", "export where net !~ [ 1.0.0.0/8+ ];")
N, LEARN, IDLE, REPS = 120000, 3000, 1000, 3
T = "connect delay time 1; connect retry time 1; error wait time 1, 2; error forget time 1;"


def dut(src):
    idle = "".join(f"protocol bgp m{i} {{ local 192.0.2.1 as 64500; neighbor 10.1.{i >> 8}.{i & 255} as 64503; multihop; passive; graceful restart yes; {T} ipv4 {{ import all; export all; }}; }}\n" for i in range(IDLE))
    one = {"会话": f"protocol bgp src {{ local 198.51.100.1 as 64500; neighbor 198.51.100.2 as 64501; passive; graceful restart yes; {T} ipv4 {{ import all; export none; }}; }}\n",
           "内核": "protocol kernel src { learn; scan time 1000; kernel table 3200; ipv4 { import all; export none; }; }\n"}[src]
    return head(1) + one + idle + f"protocol bgp out {{ local 192.0.2.1 as 64500; neighbor 192.0.2.2 as 64502; passive; graceful restart yes; {T} ipv4 {{ import none; export all; }}; }}\n"


def read(f):
    try:
        with open(f) as x:
            return json.load(x)
    except (OSError, ValueError):
        return {}


def run(t):
    import lab

    a, b, f = (t.lab.node(x) for x in "abf")
    link(a, b, "eth0", "eth0", ["192.0.2.1/24"], ["192.0.2.2/24"], 1)
    link(a, f, "eth1", "eth0", ["198.51.100.1/30"], ["198.51.100.2/30"], 2)
    with open(f"{a.dir}/routes", "w") as x:
        x.writelines(f"route add unreachable 100.{64 + (i >> 8)}.{i & 255}.0/24 table 3200 proto static\n" for i in range(LEARN))
    a.sh(["ip", "-batch", f"{a.dir}/routes"])
    inj = f"{f.dir}/inj"
    with open(inj + ".cmd", "w") as x:
        x.write("quiet")
    f.ask(op="spawn", argv=["python3", "-B", os.path.join(HERE, "../load/inject.py"), "198.51.100.2", "64501", "198.51.100.1", str(N), inj], cwd="/", output=inj + ".err")
    d, runs = None, [0]

    def up(src, threads):
        """起被测,等转发的那个对端收齐。"""
        nonlocal d
        if d is None:
            d = t.dut(a, dut(src), start=False)
        else:
            conf = dut(src)
            d.write(conf.replace(*t.mutate) if t.mutate else conf)
        if t.impl == "rbird":
            d.write(f"state-dir = {d.dir}/state\nbgp-threads = {threads}\n", "rbird.limits")
        d.start()
        n = N if src == "会话" else LEARN
        lab.wait_until("表齐了", lambda: d("show route protocol src count").text.startswith(f"{n} of "), 90, 0.2)
        runs[0] += 1
        out = f"{b.dir}/sink{runs[0]}"
        b.ask(op="spawn", argv=["python3", "-B", os.path.join(HERE, "../slowsink.py"), "192.0.2.2", "64502", "192.0.2.1", str(1 << 27), out, "gr"], cwd="/", output=out + ".err")
        if not t.mutate:
            lab.wait_until("对端收齐", lambda: read(out).get("ann") == n, 60, 0.1)
        time.sleep(1)
        return out, n

    for threads in (1, 4):
        for src in ("会话", "内核"):
            for how in ("graceful restart", "down"):
                got = []
                for _ in range(REPS):
                    out, n = up(src, threads)
                    d(how)
                    lab.wait_until("退出", lambda: d.pid() is None, 60, 0.1)
                    lab.wait_until("对端看到断开", lambda: read(out).get("closed"), 15, 0.1)
                    got.append(read(out)["wd"])
                name = f"{threads} 个会话线程,来路 {src},{how}"
                print(f"{t.impl}:{name}:断开前收到撤销 {got} 条(共 {n} 条路由)", flush=True)
                t.rec(f"{name}:断开前收到过撤销吗", [x > 0 for x in got])
    out, n = up("会话", 1)
    d("disable src")
    lab.wait_until("撤销都到了", lambda: read(out).get("wd") == n or t.mutate, 30, 0.2)
    t.rec("单独停掉来源会话,对端收到的撤销", read(out).get("wd"))
