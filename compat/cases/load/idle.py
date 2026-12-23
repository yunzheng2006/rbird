"""全表在位、什么都不发生时,守护进程自己用掉多少:指令数(用户态、内核态)、线程切换、CPU 秒,按线程分。

  python3 -B compat/cases/load/idle.py --impl bird|rbird [--routes 1000000] [--secs 90]
带 OSPF 加 BFD 的邻居各一个(两边同样的报文量),灌表对端保持安静,只有保活。要用 perf;没有硬件计数器时指令数显示为不支持。
"""
import argparse
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [HERE, os.path.join(HERE, "../../harness"), os.path.join(HERE, "..")]
import lab  # noqa: E402
from common import head, link  # noqa: E402
from stress import DUT  # noqa: E402

PEER = head(2) + """
protocol bfd { interface "*" { min rx interval 200 ms; min tx interval 200 ms; multiplier 5; }; }
protocol ospf v2 o { ipv4 { import all; export none; }; area 0 { stubnet 198.18.255.2/32 { cost 1; }; interface "o0" { type ptp; cost 10; bfd yes; }; }; }
"""


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--impl", required=True)
    ap.add_argument("--routes", type=int, default=1000000)
    ap.add_argument("--secs", type=int, default=90)
    ap.add_argument("--cpus", type=int, default=2)
    ap.add_argument("--quiet", action="store_true", help="不要 OSPF 与 BFD:连报文也没有")
    o = ap.parse_args()
    conf = DUT
    if o.quiet:
        conf = "\n".join(x for x in DUT.split("\n") if not x.startswith(("protocol bfd", "protocol ospf")))
    with lab.Lab() as l:
        a, p, f = (l.node(x) for x in "apf")
        link(a, p, "o0", "o0", ["192.0.2.1/30"], ["192.0.2.2/30"], 1)
        link(a, f, "f0", "f0", ["192.0.2.5/30"], ["192.0.2.6/30"], 2)
        if not o.quiet:
            p.daemon("bird", PEER)
        whole = os.sched_getaffinity(a.p.pid)
        os.sched_setaffinity(a.p.pid, sorted(whole)[: o.cpus])  # 先绑核再启动:线程数按启动时可用的核数定
        d = a.daemon(o.impl, conf)
        os.sched_setaffinity(a.p.pid, whole)
        with open(f"{f.dir}/inj.cmd", "w") as fh:
            fh.write("quiet")
        f.ask(op="spawn", argv=["python3", "-B", f"{HERE}/inject.py", "192.0.2.6", "64501", "192.0.2.5", str(o.routes), f"{f.dir}/inj"], cwd="/", output=f"{f.dir}/err")
        lab.wait_until("灌完", lambda: d("show route protocol full count").text.startswith(f"{o.routes} of"), 200, 1)
        time.sleep(30)  # 收尾的活、归还内存都做完
        c0 = d.cpu_seconds()
        r = a.run(["perf", "stat", "--per-thread", "-x", ",", "-p", str(d.pid()), "-e", "instructions:u,instructions:k,context-switches,task-clock", "sleep", str(o.secs)], timeout=o.secs + 30)
        cpu = d.cpu_seconds() - c0
        rows, tot = {}, {}
        for x in (r["err"] + r["out"]).split("\n"):
            w = x.split(",")
            if len(w) > 4:
                v = float(w[1]) if w[1].replace(".", "").isdigit() else None
                rows.setdefault(w[0].rsplit("-", 1)[0], {}).setdefault(w[3], []).append(v)
        print(f"{o.impl} {o.cpus} 核 {'只有保活' if o.quiet else '带 OSPF、BFD'},{o.secs} 秒,进程 CPU 秒 {cpu:.2f}(刻度 0.01)")
        for n, ev in rows.items():
            s = {k: None if None in v else sum(v) for k, v in ev.items()}
            for k, v in s.items():
                tot[k] = None if v is None or tot.get(k, 0) is None else tot.get(k, 0) + v
            print(f"  {n:20s}", {k: "不支持" if v is None else round(v / o.secs, 1) for k, v in s.items()}, "每秒")
        print("  合计每秒", {k: "不支持" if v is None else round(v / o.secs, 1) for k, v in tot.items()})
        if not rows:
            print(r["err"][-500:])


if __name__ == "__main__":
    main()
