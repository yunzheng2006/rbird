"""被 OOM 杀掉之后:内核里的路由原样留着,重启后对账,相同的不删不重写。只在自己的 cgroup 里触发,不影响整机。

  python3 -B compat/cases/load/oom.py --impl bird|rbird [--routes 20000]
做法:进程从启动起就在自己的 cgroup 里(内存才会记在这个组上),禁止换页;写完内核后把上限压到用量的一半,由内核把它杀掉。
"""
import argparse
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [os.path.join(HERE, "../../harness"), os.path.join(HERE, "..")]
import lab  # noqa: E402
from common import head  # noqa: E402


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--impl", required=True)
    ap.add_argument("--routes", type=int, default=20000)
    o = ap.parse_args()
    many = " ".join(f"route 198.{18 + (i >> 16)}.{i >> 8 & 255}.{i & 255}/32 via 192.0.2.2;" for i in range(o.routes))
    conf = head() + f"protocol static s {{ ipv4; {many} }}\nprotocol kernel k {{ ipv4 {{ export all; }}; kernel table 3100; scan time 10; }}\n"
    cg = f"/sys/fs/cgroup/compat-oom-{os.getpid()}"
    bad = []
    began = time.time()
    with lab.Lab() as l:
        a = l.node("a")
        a.dummy("eth0", "192.0.2.1/24")
        os.mkdir(cg)
        put = lambda k, v, g=cg: open(f"{g}/{k}", "w").write(v)
        put("memory.swap.max", "0")
        with open(f"/proc/{a.p.pid}/cgroup") as f:
            home = "/sys/fs/cgroup" + f.read().strip().split("::", 1)[1]
        put("cgroup.procs", str(a.p.pid))  # 起进程的助手先进组,子进程随它;起完再搬出去
        d = a.daemon(o.impl, conf)
        put("cgroup.procs", str(a.p.pid), home)
        kern = lambda: a.routes(3100)
        lab.wait_until("写完", lambda: kern().count("\n") + 1 == o.routes, 60, 0.5)
        time.sleep(2)
        before, pid, rss = kern(), d.pid(), d.rss_kb() >> 10
        try:
            used = int(open(f"{cg}/memory.current").read())
            put("memory.max", str(used // 2))
            t0 = time.monotonic()
            while d.pid() == pid and time.monotonic() - t0 < 40:
                try:
                    d("show route all")
                    d("configure")
                except (OSError, lab.Fail):
                    pass
            ev = dict(x.split() for x in open(f"{cg}/memory.events"))
            print("OOM 记录:", lab.oom_report(cg, began), flush=True)
            print(f"{o.impl}:原用量 {rss} MB,{time.monotonic() - t0:.1f} 秒后被杀,cgroup 记的 OOM 次数 {ev.get('oom_kill')}")
            if d.pid() == pid or int(ev.get("oom_kill", 0)) < 1:
                d.kill()
                sys.exit("没有真的被 OOM 杀掉,这次不算")
        finally:
            for _ in range(50):
                try:
                    os.rmdir(cg)
                    break
                except OSError:
                    time.sleep(0.1)
        time.sleep(1)
        if kern() != before:
            bad.append("被杀之后内核路由变了")
        mon = f"{a.dir}/mon"
        w = a.ask(op="spawn", argv=["ip", "monitor", "route"], cwd="/", output=mon)["pid"]
        time.sleep(0.5)
        t0 = time.monotonic()
        d.start()
        lab.wait_until("重启后收齐", lambda: d("show route count").text.startswith(f"{o.routes} of"), 60)
        time.sleep(15)  # 过一次扫描
        os.kill(w, 9)
        gone = [x for x in open(mon) if x.startswith("Deleted") and "198." in x]
        moved = sum("198." in x for x in open(mon))
        if gone:
            bad.append(f"重启对账时删过 {len(gone)} 条:{gone[:3]}")
        if kern() != before:
            bad.append("重启后内核路由与被杀前不同")
        print(f"{o.impl}:重启后内核里动过 {moved} 次,删 {len(gone)} 次")
    print("\n".join(bad) or f"{o.impl}:达标 [OVL-019]")
    sys.stdout.flush()
    os._exit(bool(bad))


main()
